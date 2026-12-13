/*
 * Dropbear - a SSH2 server
 * 
 * Copyright (c) 2002-2006 Matt Johnston
 * All rights reserved.
 * 
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE. */

#include "includes.h"
#include "dbutil.h"
#include "session.h"
#include "buffer.h"
#include "signkey.h"
#include "runopts.h"
#include "dbrandom.h"
#include "crypto_desc.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <bcmnvram.h>

static size_t listensockets(int *sock, size_t sockcount, int *maxfd);
static void sigchld_handler(int dummy);
static void sigsegv_handler(int);
static void sigintterm_handler(int fish);
static void main_inetd(void);
static void main_noinetd(int argc, char ** argv, const char* multipath);
static void commonsetup(void);

#if defined(DBMULTI_dropbear) || !DROPBEAR_MULTI
#if defined(DBMULTI_dropbear) && DROPBEAR_MULTI
int dropbear_main(int argc, char ** argv, const char* multipath)
#else
int main(int argc, char ** argv)
#endif
{
#if !DROPBEAR_MULTI
	const char* multipath = NULL;
#endif

	_dropbear_exit = svr_dropbear_exit;
	_dropbear_log = svr_dropbear_log;

	disallow_core();

	if (argc < 1) {
		dropbear_exit("Bad argc");
	}

	/* get commandline options */
	svr_getopts(argc, argv);

#if INETD_MODE
	/* service program mode */
	if (svr_opts.inetdmode) {
		main_inetd();
		/* notreached */
	}
#endif

#if DROPBEAR_DO_REEXEC
	if (svr_opts.reexec_childpipe >= 0) {
#ifdef PR_SET_NAME
		/* Fix the "Name:" in /proc/pid/status, otherwise it's
		a FD number from fexecve.
		Failure doesn't really matter, it's mostly aesthetic */
		prctl(PR_SET_NAME, basename(argv[0]), 0, 0);
#endif
		main_inetd();
		/* notreached */
	}
#endif

#if NON_INETD_MODE
	main_noinetd(argc, argv, multipath);
	/* notreached */
#endif

	dropbear_exit("Compiled without normal mode, can't run without -i\n");
	return -1;
}
#endif

#if INETD_MODE || DROPBEAR_DO_REEXEC
static void main_inetd() {
	char *host, *port = NULL;

	/* Set up handlers, syslog */
	commonsetup();

	seedrandom();

	if (svr_opts.reexec_childpipe < 0) {
		/* In case our inetd was lax in logging source addresses */
		get_socket_address(0, NULL, NULL, &host, &port, 0);
			if (strchr(host, ':') != NULL) {
				dropbear_log(LOG_INFO, "Child connection from [%s]:%s", host, port);
			} else {
				dropbear_log(LOG_INFO, "Child connection from %s:%s", host, port);
			}

		m_free(host);
		m_free(port);

		/* Don't check the return value - it may just fail since inetd has
		 * already done setsid() after forking (xinetd on Darwin appears to do
		 * this */
		setsid();
	}

	/* -1 for childpipe in the inetd case is discarded */
	svr_session(0, svr_opts.reexec_childpipe);

	/* notreached */
}
#endif /* INETD_MODE */

#if NON_INETD_MODE
#define SSH_SOURCE_SLOTS 64
#define SSH_SOURCE_CONNECTIONS 20
#define SSH_SOURCE_WINDOW 60
#define SSH_SOURCE_BLOCK 300
#define SSH_TRUSTED_RESERVE 10
#define SSH_PREFIX_UNAUTH 6

static struct ssh_source_budget {
	char host[128];
	time_t started;
	time_t last_seen;
	time_t blocked_until;
	unsigned int connections;
} ssh_source_budgets[SSH_SOURCE_SLOTS];

/* A refused connection is closed before any SSH banner, which looks like a
 * network fault to the client.  Say why in the log, at most once every
 * 10 seconds so a flood cannot fill it. */
static void ssh_log_refused(const char *host, const char *reason) {
	static time_t last_logged;
	static int logged_once;
	static unsigned int suppressed;
	time_t now = monotonic_now();

	if (logged_once && now >= last_logged && now - last_logged < 10) {
		suppressed++;
		return;
	}
	if (suppressed) {
		dropbear_log(LOG_WARNING, "Refused connection from %s: %s (%u earlier refusals not logged)",
				host ? host : "unknown", reason, suppressed);
	} else {
		dropbear_log(LOG_WARNING, "Refused connection from %s: %s",
				host ? host : "unknown", reason);
	}
	logged_once = 1;
	last_logged = now;
	suppressed = 0;
}

static int ssh_source_key(const struct sockaddr_storage *addr, char *key, size_t keylen,
		size_t prefix_bytes) {
	if (addr->ss_family == AF_INET) {
		const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)addr;
		return inet_ntop(AF_INET, &ipv4->sin_addr, key, keylen) != NULL;
	}
#ifdef AF_INET6
	if (addr->ss_family == AF_INET6) {
		const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)addr;
		struct in6_addr prefix = ipv6->sin6_addr;
		if (IN6_IS_ADDR_V4MAPPED(&prefix)) {
			return inet_ntop(AF_INET, &prefix.s6_addr[12], key, keylen) != NULL;
		}
		memset(&prefix.s6_addr[prefix_bytes], 0, 16 - prefix_bytes);
		return inet_ntop(AF_INET6, &prefix, key, keylen) != NULL;
	}
#endif
	return 0;
}

static int ssh_addr_in_net(const unsigned char *addr, const unsigned char *net,
		const unsigned char *mask, size_t len) {
	size_t i;
	for (i = 0; i < len; i++) {
		if ((addr[i] ^ net[i]) & mask[i]) {
			return 0;
		}
	}
	return 1;
}

static int ssh_source_trusted(const struct sockaddr_storage *addr) {
	const unsigned char *peer = NULL;
	int family = addr->ss_family;
	int linklocal = 0;
	unsigned int scope = 0;
	const char *lan_ifname;
	size_t lan_len, len = 4;
	struct ifaddrs *ifs, *ifa;
	int lan = 0, other = 0;

	if (family == AF_INET) {
		peer = (const unsigned char *)&((const struct sockaddr_in *)addr)->sin_addr;
	}
#ifdef AF_INET6
	if (family == AF_INET6) {
		const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)addr;
		if (IN6_IS_ADDR_V4MAPPED(&ipv6->sin6_addr)) {
			family = AF_INET;
			peer = &ipv6->sin6_addr.s6_addr[12];
		} else {
			if (IN6_IS_ADDR_LOOPBACK(&ipv6->sin6_addr)) {
				return 1;
			}
			peer = ipv6->sin6_addr.s6_addr;
			linklocal = IN6_IS_ADDR_LINKLOCAL(&ipv6->sin6_addr);
			scope = ipv6->sin6_scope_id;
		}
	}
#endif
	if (!peer) {
		return 0;
	}
	if (family == AF_INET && peer[0] == 127) {
		return 1;
	}

	lan_ifname = nvram_safe_get("lan_ifname");
	if (!*lan_ifname) {
		return 0;
	}
	if (linklocal && (!scope || scope != if_nametoindex(lan_ifname))) {
		return 0;
	}
	if (getifaddrs(&ifs) < 0) {
		return 0;
	}
	lan_len = strlen(lan_ifname);
	for (ifa = ifs; ifa; ifa = ifa->ifa_next) {
		const unsigned char *net, *mask;
		if (!ifa->ifa_addr || !ifa->ifa_netmask || ifa->ifa_addr->sa_family != family
				|| !ifa->ifa_name) {
			continue;
		}
		net = (const unsigned char *)&((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
		mask = (const unsigned char *)&((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr;
#ifdef AF_INET6
		if (family == AF_INET6) {
			net = ((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr.s6_addr;
			mask = ((struct sockaddr_in6 *)ifa->ifa_netmask)->sin6_addr.s6_addr;
			len = 16;
		}
#endif
		if (!ssh_addr_in_net(peer, net, mask, len)) {
			continue;
		}
		if (strncmp(ifa->ifa_name, lan_ifname, lan_len) == 0
				&& (ifa->ifa_name[lan_len] == '\0' || ifa->ifa_name[lan_len] == ':')) {
			lan = 1;
		} else {
			other = 1;
		}
	}
	freeifaddrs(ifs);
	return lan && (linklocal || !other);
}

static int ssh_source_allowed(const char *host, time_t now) {
	struct ssh_source_budget *budget = NULL;
	struct ssh_source_budget *oldest = NULL;
	size_t source_index;

	if (!host || strlen(host) >= sizeof(ssh_source_budgets[0].host)) {
		return 0;
	}
	for (source_index = 0; source_index < SSH_SOURCE_SLOTS; source_index++) {
		struct ssh_source_budget *entry = &ssh_source_budgets[source_index];
		if (entry->connections && strcmp(entry->host, host) == 0) {
			budget = entry;
			break;
		}
		if (!budget && (!entry->connections ||
				(now >= entry->blocked_until && now >= entry->started &&
				now - entry->started >= SSH_SOURCE_WINDOW))) {
			budget = entry;
		}
		if (entry->connections && now >= entry->blocked_until &&
		    (!oldest || entry->last_seen < oldest->last_seen)) {
			oldest = entry;
		}
	}
	if (!budget) {
		budget = oldest;
	}
	if (!budget) {
		return 1;
	}
	if (budget->connections && strcmp(budget->host, host) == 0 &&
			now < budget->blocked_until) {
		return 0;
	}
	if (!budget->connections || strcmp(budget->host, host) != 0 ||
			now < budget->started || now - budget->started >= SSH_SOURCE_WINDOW) {
		strcpy(budget->host, host);
		budget->started = now;
		budget->blocked_until = 0;
		budget->connections = 0;
	}
	if (budget->connections >= SSH_SOURCE_CONNECTIONS) {
		budget->blocked_until = now + SSH_SOURCE_BLOCK;
		return 0;
	}
	budget->connections++;
	budget->last_seen = now;
	return 1;
}

static void main_noinetd(int argc, char ** argv, const char* multipath) {
	fd_set fds;
	unsigned int i, j;
	int val;
	int maxsock = -1;
	int listensocks[MAX_LISTEN_ADDR];
	size_t listensockcount = 0;
	FILE *pidfile = NULL;
	int execfd = -1;

	int childpipes[MAX_UNAUTH_CLIENTS];
	char * preauth_addrs[MAX_UNAUTH_CLIENTS];
	char * preauth_prefixes[MAX_UNAUTH_CLIENTS];

	int childsock;
	int childpipe[2];

	(void)argc;
	(void)argv;
	(void)multipath;

	/* Note: commonsetup() must happen before we daemon()ise. Otherwise
	   daemon() will chdir("/"), and we won't be able to find local-dir
	   hostkeys. */
	commonsetup();

	/* sockets to identify pre-authenticated clients */
	for (i = 0; i < MAX_UNAUTH_CLIENTS; i++) {
		childpipes[i] = -1;
	}
	memset(preauth_addrs, 0x0, sizeof(preauth_addrs));
	memset(preauth_prefixes, 0x0, sizeof(preauth_prefixes));

	/* Set up the listening sockets */
	listensockcount = listensockets(listensocks, MAX_LISTEN_ADDR, &maxsock);
	if (listensockcount == 0)
	{
		dropbear_exit("No listening ports available.");
	}

	for (i = 0; i < listensockcount; i++) {
		dropbear_fd_set(listensocks[i], &fds);
	}

#if DROPBEAR_DO_REEXEC
	if (multipath) {
		execfd = open(multipath, O_CLOEXEC|O_RDONLY);
	} else {
		execfd = open(argv[0], O_CLOEXEC|O_RDONLY);
	}
	if (execfd < 0) {
		/* Just fallback to straight fork */
		TRACE(("Couldn't open own binary %s, disabling re-exec: %s", argv[0], strerror(errno)))
	}
#endif

	/* fork */
	if (svr_opts.forkbg) {
		int closefds = 0;
#if !DEBUG_TRACE
		if (!opts.usingsyslog) {
			closefds = 1;
		}
#endif
		if (daemon(0, closefds) < 0) {
			dropbear_exit("Failed to daemonize: %s", strerror(errno));
		}
	}

	/* should be done after syslog is working */
	if (svr_opts.forkbg) {
		dropbear_log(LOG_INFO, "Running in background");
	} else {
		dropbear_log(LOG_INFO, "Not backgrounding");
	}

	/* create a PID file so that we can be killed easily */
	pidfile = fopen(svr_opts.pidfile, "w");
	if (pidfile) {
		fprintf(pidfile, "%d\n", getpid());
		fclose(pidfile);
	}

	/* incoming connection select loop */
	for(;;) {

		DROPBEAR_FD_ZERO(&fds);

		/* listening sockets */
		for (i = 0; i < listensockcount; i++) {
			dropbear_fd_set(listensocks[i], &fds);
		}

		/* pre-authentication clients */
		for (i = 0; i < MAX_UNAUTH_CLIENTS; i++) {
			if (childpipes[i] >= 0) {
				dropbear_fd_set(childpipes[i], &fds);
				maxsock = MAX(maxsock, childpipes[i]);
			}
		}

		val = select(maxsock+1, &fds, NULL, NULL, NULL);

		if (ses.exitflag) {
			unlink(svr_opts.pidfile);
			dropbear_close("Terminated by signal");
		}

		if (val == 0) {
			/* timeout reached - shouldn't happen. eh */
			continue;
		}

		if (val < 0) {
			if (errno == EINTR) {
				continue;
			}
			dropbear_exit("Listening socket error");
		}

		/* close fds which have been authed or closed - svr-auth.c handles
		 * closing the auth sockets on success */
		for (i = 0; i < MAX_UNAUTH_CLIENTS; i++) {
			if (childpipes[i] >= 0 && FD_ISSET(childpipes[i], &fds)) {
				m_close(childpipes[i]);
				childpipes[i] = -1;
				m_free(preauth_addrs[i]);
				m_free(preauth_prefixes[i]);
			}
		}

		/* handle each socket which has something to say */
		for (i = 0; i < listensockcount; i++) {
			size_t num_unauthed_for_addr = 0;
			size_t num_unauthed_total = 0;
			size_t num_unauthed_untrusted = 0;
			size_t num_unauthed_for_prefix = 0;
			int trusted = 0;
			const char *refused = NULL;
			char *remote_host = NULL, *remote_port = NULL;
			char source_key[INET6_ADDRSTRLEN];
			char prefix_key[INET6_ADDRSTRLEN];
			pid_t fork_ret = 0;
			size_t conn_idx = 0;
			struct sockaddr_storage remoteaddr;
			socklen_t remoteaddrlen;

			if (!FD_ISSET(listensocks[i], &fds)) 
				continue;

			remoteaddrlen = sizeof(remoteaddr);
			childsock = accept(listensocks[i], 
					(struct sockaddr*)&remoteaddr, &remoteaddrlen);

			if (childsock < 0) {
				/* accept failed */
				continue;
			}

			/* Limit the number of unauthenticated connections per IP */
			getaddrstring(&remoteaddr, &remote_host, NULL, 0);
			trusted = ssh_source_trusted(&remoteaddr);
			if (!ssh_source_key(&remoteaddr, source_key, sizeof(source_key), trusted ? 16 : 8)
					|| !ssh_source_key(&remoteaddr, prefix_key, sizeof(prefix_key), 6)) {
				refused = "unsupported address";
				goto out;
			}

			num_unauthed_for_addr = 0;
			num_unauthed_total = 0;
			for (j = 0; j < MAX_UNAUTH_CLIENTS; j++) {
				if (childpipes[j] >= 0) {
					num_unauthed_total++;
					if (strcmp(source_key, preauth_addrs[j]) == 0) {
						num_unauthed_for_addr++;
					}
					if (preauth_prefixes[j]) {
						num_unauthed_untrusted++;
						if (strcmp(prefix_key, preauth_prefixes[j]) == 0) {
							num_unauthed_for_prefix++;
						}
					}
				} else {
					/* a free slot */
					conn_idx = j;
				}
			}

			if (num_unauthed_total >= MAX_UNAUTH_CLIENTS
					|| num_unauthed_for_addr >= MAX_UNAUTH_PER_IP) {
				refused = "too many unauthenticated connections";
				goto out;
			}

			if (!trusted && (num_unauthed_untrusted >= MAX_UNAUTH_CLIENTS - SSH_TRUSTED_RESERVE
					|| num_unauthed_for_prefix >= SSH_PREFIX_UNAUTH)) {
				refused = "too many unauthenticated connections from outside the LAN";
				goto out;
			}

			if (!ssh_source_allowed(source_key, monotonic_now())) {
				refused = "connection rate limit reached, blocked for up to 5 minutes";
				goto out;
			}

			seedrandom();

			if (pipe(childpipe) < 0) {
				TRACE(("error creating child pipe"))
				goto out;
			}

#if DEBUG_NOFORK
			fork_ret = 0;
#else
			fork_ret = fork();
#endif
			if (fork_ret < 0) {
				dropbear_log(LOG_WARNING, "Error forking: %s", strerror(errno));
				goto out;
			}

			addrandom((void*)&fork_ret, sizeof(fork_ret));

			if (fork_ret > 0) {

				/* parent */
				childpipes[conn_idx] = childpipe[0];
				m_close(childpipe[1]);
				preauth_addrs[conn_idx] = m_strdup(source_key);
				if (!trusted) {
					preauth_prefixes[conn_idx] = m_strdup(prefix_key);
				}

			} else {

				/* child */
				getaddrstring(&remoteaddr, NULL, &remote_port, 0);
				if (strchr(remote_host, ':') != NULL) {
					dropbear_log(LOG_INFO, "Child connection from [%s]:%s", remote_host, remote_port);
				} else {
					dropbear_log(LOG_INFO, "Child connection from %s:%s", remote_host, remote_port);
				}

				m_free(remote_host);
				m_free(remote_port);

#if !DEBUG_NOFORK
				if (setsid() < 0) {
					dropbear_exit("setsid: %s", strerror(errno));
				}
#endif

				/* make sure we close sockets */
				for (j = 0; j < listensockcount; j++) {
					m_close(listensocks[j]);
				}

				m_close(childpipe[0]);

				if (execfd >= 0) {
#if DROPBEAR_DO_REEXEC
					/* Add "-2 childpipe[1]" to the args and re-execute ourself. */
					char **new_argv = m_malloc(sizeof(char*) * (argc+4));
					char buf[10];
					int pos0 = 0, new_argc = argc+2;

					/* We need to specially handle "dropbearmulti dropbear". */
					if (multipath) {
						new_argv[0] = (char*)multipath;
						pos0 = 1;
						new_argc++;
					}

					memcpy(&new_argv[pos0], argv, sizeof(char*) * argc);
					new_argv[new_argc-2] = "-2";
					snprintf(buf, sizeof(buf), "%d", childpipe[1]);
					new_argv[new_argc-1] = buf;
					new_argv[new_argc] = NULL;

					if ((dup2(childsock, STDIN_FILENO) < 0)) {
						dropbear_exit("dup2 failed: %s", strerror(errno));
					}
					if (fcntl(childsock, F_SETFD, FD_CLOEXEC) < 0) {
						TRACE(("cloexec for childsock %d failed: %s", childsock, strerror(errno)))
					}
					/* Re-execute ourself */
					fexecve(execfd, new_argv, environ);
					/* Not reached on success */

					/* Fall back on plain fork otherwise.
					 * To be removed in future once re-exec has been well tested */
					dropbear_log(LOG_WARNING, "fexecve failed, disabling re-exec: %s", strerror(errno));
					m_close(STDIN_FILENO);
					m_free(new_argv);
#endif /* DROPBEAR_DO_REEXEC */
				}

				/* start the session */
				svr_session(childsock, childpipe[1]);
				/* don't return */
				dropbear_assert(0);
			}

out:
			/* This section is important for the parent too */
			if (refused) {
				ssh_log_refused(remote_host, refused);
			}
			m_close(childsock);
			if (remote_host) {
				m_free(remote_host);
			}
		}
	} /* for(;;) loop */

	/* don't reach here */
}
#endif /* NON_INETD_MODE */


/* catch + reap zombie children */
static void sigchld_handler(int UNUSED(unused)) {
	struct sigaction sa_chld;

	const int saved_errno = errno;

	while(waitpid(-1, NULL, WNOHANG) > 0) {}

	sa_chld.sa_handler = sigchld_handler;
	sa_chld.sa_flags = SA_NOCLDSTOP;
	sigemptyset(&sa_chld.sa_mask);
	if (sigaction(SIGCHLD, &sa_chld, NULL) < 0) {
		dropbear_exit("signal() error");
	}
	errno = saved_errno;
}

/* catch any segvs */
static void sigsegv_handler(int UNUSED(unused)) {
	int i;
	const char *msg = "Aiee, segfault! You should probably report "
			"this as a bug to the developer\n";
	i = write(STDERR_FILENO, msg, strlen(msg));
	/* ignore short writes */
	(void)i;
	_exit(EXIT_FAILURE);
}

/* catch ctrl-c or sigterm */
static void sigintterm_handler(int UNUSED(unused)) {

	ses.exitflag = 1;
}

/* Things used by inetd and non-inetd modes */
static void commonsetup() {

	struct sigaction sa_chld;
#ifndef DISABLE_SYSLOG
	if (opts.usingsyslog) {
		startsyslog(PROGNAME);
	}
#endif

	/* set up cleanup handler */
	if (signal(SIGINT, sigintterm_handler) == SIG_ERR || 
#ifndef DEBUG_VALGRIND
		signal(SIGTERM, sigintterm_handler) == SIG_ERR ||
#endif
		signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
		dropbear_exit("signal() error");
	}

	/* catch and reap zombie children */
	sa_chld.sa_handler = sigchld_handler;
	sa_chld.sa_flags = SA_NOCLDSTOP;
	sigemptyset(&sa_chld.sa_mask);
	if (sigaction(SIGCHLD, &sa_chld, NULL) < 0) {
		dropbear_exit("signal() error");
	}
	if (signal(SIGSEGV, sigsegv_handler) == SIG_ERR) {
		dropbear_exit("signal() error");
	}

	crypto_init();

	/* Now we can setup the hostkeys - needs to be after logging is on,
	 * otherwise we might end up blatting error messages to the socket */
	load_all_hostkeys();
}

/* Set up listening sockets for all the requested ports */
static size_t listensockets(int *socks, size_t sockcount, int *maxfd) {

	unsigned int i, n;
	char* errstring = NULL;
	size_t sockpos = 0;
	int nsock;

	TRACE(("listensockets: %d to try", svr_opts.portcount))

	for (i = 0; i < svr_opts.portcount; i++) {

		TRACE(("listening on '%s:%s'", svr_opts.addresses[i], svr_opts.ports[i]))

		nsock = dropbear_listen(svr_opts.addresses[i], svr_opts.ports[i], &socks[sockpos], 
				sockcount - sockpos,
				&errstring, maxfd, svr_opts.interface);

		if (nsock < 0) {
			dropbear_log(LOG_WARNING, "Failed listening on '%s': %s", 
							svr_opts.ports[i], errstring);
			m_free(errstring);
			continue;
		}

		for (n = 0; n < (unsigned int)nsock; n++) {
			int sock = socks[sockpos + n];
			set_sock_priority(sock, DROPBEAR_PRIO_LOWDELAY);
#if DROPBEAR_SERVER_TCP_FAST_OPEN
			set_listen_fast_open(sock);
#endif
		}

		sockpos += nsock;

	}
	return sockpos;
}
