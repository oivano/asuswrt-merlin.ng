/*
 * FRR (Free Range Routing) service control
 * Copyright (C) 2026 AsusWRT-Merlin
 */

#include "rc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <limits.h>
#include <pwd.h>
#include <grp.h>
#include <fcntl.h>
#include <frr_ui_config.h>

#define FRR_RUN_DIR		"/var/run/frr"
#define FRR_RUNTIME_CONFIG_DIR	"/etc"
#define FRR_CONFIG_DIR_DEFAULT	"/jffs/configs/frr"
#define FRR_SCRIPT		"/usr/sbin/frr"
#define FRR_INIT_SCRIPT		"/usr/sbin/frrinit.sh"
#define FRR_RUNTIME_DAEMONS	FRR_RUNTIME_CONFIG_DIR "/daemons"
#define FRR_RUNTIME_CONF	FRR_RUNTIME_CONFIG_DIR "/frr.conf"
#define FRR_DAEMON_USER		"nobody"
#define FRR_DAEMON_GROUP	"nobody"

/*
 * These markers delimit protocol-specific WebUI-managed blocks inside frr.conf.
 * - Content between START and AUTO_END is auto-generated and will be replaced on UI Apply
 * - Content between AUTO_END and END is user hand-edits within the block (preserved unless force_regen=1)
 * - Everything outside markers is always preserved across UI applies
 */
#define FRR_BGP_BLOCK_START	"! ### ASUSWRT-MERLIN-BGP-START ###"
#define FRR_BGP_AUTO_END	"! ### ASUSWRT-MERLIN-BGP-AUTO-END ###"
#define FRR_BGP_BLOCK_END	"! ### ASUSWRT-MERLIN-BGP-END ###"

#define FRR_OSPF_BLOCK_START	"! ### ASUSWRT-MERLIN-OSPF-START ###"
#define FRR_OSPF_AUTO_END	"! ### ASUSWRT-MERLIN-OSPF-AUTO-END ###"
#define FRR_OSPF_BLOCK_END	"! ### ASUSWRT-MERLIN-OSPF-END ###"

#define FRR_BFD_BLOCK_START	"! ### ASUSWRT-MERLIN-BFD-START ###"
#define FRR_BFD_AUTO_END	"! ### ASUSWRT-MERLIN-BFD-AUTO-END ###"
#define FRR_BFD_BLOCK_END	"! ### ASUSWRT-MERLIN-BFD-END ###"

#define FRR_ACL_BLOCK_START	"! ### ASUSWRT-MERLIN-ACL-START ###"
#define FRR_ACL_AUTO_END	"! ### ASUSWRT-MERLIN-ACL-AUTO-END ###"
#define FRR_ACL_BLOCK_END	"! ### ASUSWRT-MERLIN-ACL-END ###"

static const char *frr_get_config_dir(char *buf, size_t len);

static int frr_config_dir_trusted(const char *path)
{
	char checked[PATH_MAX];
	char *cursor;
	struct stat st;
	size_t length;

	if (!path || path[0] != '/' || !strcmp(path, "/"))
		return 0;

	length = strlcpy(checked, path, sizeof(checked));
	if (length >= sizeof(checked))
		return 0;

	for (cursor = checked + 1; ; cursor++) {
		int final_component;
		char separator;

		if (*cursor != '/' && *cursor != '\0')
			continue;

		separator = *cursor;
		final_component = separator == '\0';
		*cursor = '\0';
		if (lstat(checked, &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
		    ((st.st_mode & 0022) && (final_component || !(st.st_mode & S_ISVTX))))
			return 0;
		*cursor = separator;
		if (final_component)
			break;
	}

	return 1;
}

static int frr_daemons_file_trusted(const char *cfg_dir)
{
	char path[PATH_MAX];
	struct stat st;

	if (snprintf(path, sizeof(path), "%s/daemons", cfg_dir) >= sizeof(path))
		return 0;
	if (lstat(path, &st) < 0)
		return errno == ENOENT;

	return S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 0022);
}

static FILE *frr_open_stderr_capture(void)
{
	char path[] = "/tmp/frr-stderr-XXXXXX";
	struct stat st;
	FILE *fp;
	int fd;

	fd = mkstemp(path);
	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
	    st.st_nlink != 1 || (st.st_mode & 0077) ||
	    fcntl(fd, F_SETFL, O_APPEND) < 0) {
		unlink(path);
		close(fd);
		return NULL;
	}
	if (unlink(path) < 0) {
		close(fd);
		return NULL;
	}
	fp = fdopen(fd, "r+");
	if (!fp)
		close(fd);
	return fp;
}

static int frr_exec_script_capture_stderr(const char *script, const char *action,
		FILE *stderr_log)
{
	int fd;
	pid_t pid;
	int status = 0;

	if (!script || !*script || !action || !*action || !stderr_log)
		return -1;

	fd = fileno(stderr_log);
	if (fd < 0)
		return -1;

	pid = fork();
	if (pid < 0)
		return -1;

	if (pid == 0) {
		if (dup2(fd, STDERR_FILENO) < 0)
			_exit(127);
		if (fd != STDERR_FILENO)
			close(fd);
		execl(script, script, action, (char *)NULL);
		_exit(127);
	}

	if (waitpid(pid, &status, 0) < 0)
		return -1;

	if (WIFEXITED(status))
		return WEXITSTATUS(status);

	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);

	return -1;
}

static void frr_log_captured_stderr(FILE *fp)
{
	char line[256];
	int count = 0;

	if (!fp)
		return;
	rewind(fp);

	while (fgets(line, sizeof(line), fp) != NULL) {
		size_t n = strlen(line);
		if (n > 0 && line[n - 1] == '\n')
			line[n - 1] = '\0';
		if (!line[0])
			continue;

		logmessage("FRR", "script stderr: %s", line);
		if (++count >= 50) {
			logmessage("FRR", "script stderr: ... truncated after 50 lines");
			break;
		}
	}

}

static int frr_invoke_script(const char *action)
{
	char cfg_dir[PATH_MAX];
	char saved_cfg_dir[PATH_MAX];
	const char *old_cfg_dir;
	int had_old_cfg_dir = 0;
	int ret;

	if (!action || !*action)
		return -1;

	old_cfg_dir = getenv("FRR_CONFIG_DIR");
	if (old_cfg_dir && *old_cfg_dir) {
		strlcpy(saved_cfg_dir, old_cfg_dir, sizeof(saved_cfg_dir));
		had_old_cfg_dir = 1;
	}

	setenv("FRR_CONFIG_DIR", frr_get_config_dir(cfg_dir, sizeof(cfg_dir)), 1);

	/* Prefer the init script: /usr/sbin/frr can be a no-op on some targets. */
	if (f_exists(FRR_INIT_SCRIPT))
		ret = eval(FRR_INIT_SCRIPT, action);
	else if (f_exists(FRR_SCRIPT))
		ret = eval(FRR_SCRIPT, action);
	else {
		logmessage("FRR", "Init script not found: %s or %s", FRR_SCRIPT, FRR_INIT_SCRIPT);
		_dprintf("FRR init script not found: %s or %s\n", FRR_SCRIPT, FRR_INIT_SCRIPT);
		ret = -1;
	}

	if (had_old_cfg_dir)
		setenv("FRR_CONFIG_DIR", saved_cfg_dir, 1);
	else
		unsetenv("FRR_CONFIG_DIR");

	return ret;
}

static int frr_invoke_script_capture(const char *action, FILE *stderr_log)
{
	char cfg_dir[PATH_MAX];
	char saved_cfg_dir[PATH_MAX];
	const char *old_cfg_dir;
	int had_old_cfg_dir = 0;
	int ret;

	if (!action || !*action)
		return -1;

	old_cfg_dir = getenv("FRR_CONFIG_DIR");
	if (old_cfg_dir && *old_cfg_dir) {
		strlcpy(saved_cfg_dir, old_cfg_dir, sizeof(saved_cfg_dir));
		had_old_cfg_dir = 1;
	}

	setenv("FRR_CONFIG_DIR", frr_get_config_dir(cfg_dir, sizeof(cfg_dir)), 1);

	/* Prefer the init script: /usr/sbin/frr can be a no-op on some targets. */
	if (f_exists(FRR_INIT_SCRIPT))
		ret = frr_exec_script_capture_stderr(FRR_INIT_SCRIPT, action, stderr_log);
	else if (f_exists(FRR_SCRIPT))
		ret = frr_exec_script_capture_stderr(FRR_SCRIPT, action, stderr_log);
	else {
		logmessage("FRR", "Init script not found: %s or %s", FRR_SCRIPT, FRR_INIT_SCRIPT);
		_dprintf("FRR init script not found: %s or %s\n", FRR_SCRIPT, FRR_INIT_SCRIPT);
		ret = -1;
	}

	if (had_old_cfg_dir)
		setenv("FRR_CONFIG_DIR", saved_cfg_dir, 1);
	else
		unsetenv("FRR_CONFIG_DIR");

	return ret;
}

static void frr_force_stop_daemons(void)
{
	/* Last-resort stop path if init script cannot stop FRR stack. */
	logmessage("FRR", "Force-stopping FRR daemons (watchfrr/bgpd/ospfd/bfdd/staticd/zebra)");
	killall_tk("watchfrr");
	killall_tk("bgpd");
	killall_tk("ospfd");
	killall_tk("bfdd");
	killall_tk("staticd");
	killall_tk("zebra");
}

static const char *frr_get_config_dir(char *buf, size_t len)
{
	const char *cfg_dir;
	size_t n;

	if (!buf || len == 0)
		return FRR_CONFIG_DIR_DEFAULT;

	cfg_dir = nvram_safe_get("frr_config_dir");
	if (!cfg_dir || !*cfg_dir || cfg_dir[0] != '/' || strstr(cfg_dir, "..")) {
		strlcpy(buf, FRR_CONFIG_DIR_DEFAULT, len);
		return buf;
	}

	strlcpy(buf, cfg_dir, len);
	n = strlen(buf);
	while (n > 1 && (buf[n - 1] == '/' || buf[n - 1] == '.')) {
		/* Handle accidental trailing dot from UI/NVRAM path entry. */
		buf[n - 1] = '\0';
		n--;
	}

	if (!strcmp(buf, "/") || !strcmp(buf, FRR_RUNTIME_CONFIG_DIR) ||
	    !frr_config_dir_trusted(buf) || !frr_daemons_file_trusted(buf))
		strlcpy(buf, FRR_CONFIG_DIR_DEFAULT, len);

	return buf;
}

static void frr_get_config_paths(char *cfg_dir, size_t cfg_dir_len,
		char *daemons_path, size_t daemons_path_len,
		char *conf_path, size_t conf_path_len)
{
	frr_get_config_dir(cfg_dir, cfg_dir_len);
	snprintf(daemons_path, daemons_path_len, "%s/daemons", cfg_dir);
	snprintf(conf_path, conf_path_len, "%s/frr.conf", cfg_dir);
}

static int frr_copy_file(const char *src, const char *dst)
{
	FILE *in = NULL;
	FILE *out = NULL;
	char buf[1024];
	char temporary[PATH_MAX] = "";
	size_t n;
	int fd = -1;
	int ok = 0;

	in = fopen(src, "r");
	if (!in)
		goto done;

	if (snprintf(temporary, sizeof(temporary), "%s.tmp-XXXXXX", dst) >= sizeof(temporary))
		goto done;
	fd = mkstemp(temporary);
	if (fd < 0 || fchmod(fd, 0600) < 0)
		goto done;
	out = fdopen(fd, "w");
	if (!out)
		goto done;
	fd = -1;

	while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
		if (fwrite(buf, 1, n, out) != n)
			goto done;
	}

	if (ferror(in) || fflush(out) || fsync(fileno(out)))
		goto done;
	if (fclose(out)) {
		out = NULL;
		goto done;
	}
	out = NULL;
	if (rename(temporary, dst))
		goto done;

	ok = 1;

done:
	if (out)
		fclose(out);
	if (fd >= 0)
		close(fd);
	if (!ok && temporary[0])
		unlink(temporary);
	if (in)
		fclose(in);

	return ok;
}

static int frr_should_regenerate_file(const char *path, int force_regen)
{
	struct stat st;

	if (force_regen)
		return 1;

	if (!path || !*path)
		return 1;

	return (stat(path, &st) != 0);
}

static void frr_sync_runtime_config(const char *cfg_dir,
		const char *daemons_path,
		const char *conf_path)
{
	if (!cfg_dir || !*cfg_dir)
		return;

	if (!strcmp(cfg_dir, FRR_RUNTIME_CONFIG_DIR))
		return;

	if (f_exists(daemons_path)) {
		if (frr_copy_file(daemons_path, FRR_RUNTIME_DAEMONS))
			chmod(FRR_RUNTIME_DAEMONS, 0600);
	}

	if (f_exists(conf_path)) {
		if (frr_copy_file(conf_path, FRR_RUNTIME_CONF))
			chmod(FRR_RUNTIME_CONF, 0600);
	}
}

/* Check if FRR is enabled in NVRAM */
static int is_frr_enabled(void)
{
	/* Check routing mode and FRR enable flag */
	if (!is_routing_enabled()) {
		_dprintf("FRR: Routing is not enabled\n");
		return 0;
	}
	
	return nvram_match("frr_enable", "1");
}

static int frr_secure_config_file(const char *path)
{
	struct stat st;
	int fd, ok = 0;

	fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return errno == ENOENT;
	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
	    fchown(fd, 0, 0) == 0 && fchmod(fd, 0600) == 0 &&
	    fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
	    st.st_gid == 0 && st.st_nlink == 1 && !(st.st_mode & 0077))
		ok = 1;
	close(fd);
	return ok;
}

static int frr_create_dirs(void)
{
	char cfg_dir[PATH_MAX];
	char daemons_path[PATH_MAX];
	char conf_path[PATH_MAX];

	frr_get_config_paths(cfg_dir, sizeof(cfg_dir),
		daemons_path, sizeof(daemons_path), conf_path, sizeof(conf_path));

	mkdir_if_none(cfg_dir);
	if (chmod(cfg_dir, 0700) < 0 ||
	    !frr_secure_config_file(daemons_path) ||
	    !frr_secure_config_file(conf_path))
		return 0;
	return 1;
}

/*
 * Write the auto-generated BGP configuration block.
 * Content between START and AUTO_END is replaced on every UI Apply.
 * User can add custom BGP config after AUTO_END, within the block.
 */
static void frr_write_bgp_block(FILE *fp, const char *lan_ip)
{
	fprintf(fp, "%s\n", FRR_BGP_BLOCK_START);
	fprintf(fp, "!\n");

	if (nvram_match("frr_bgp_enable", "1")) {
		char *bgp_as        = nvram_safe_get("frr_bgp_as");
		char *bgp_neighbor  = nvram_safe_get("frr_bgp_neighbor");
		char *bgp_neighbor_as   = nvram_safe_get("frr_bgp_neighbor_as");
		char *bgp_neighbor_desc = nvram_safe_get("frr_bgp_neighbor_desc");
		char *bgp_neighbor_src = nvram_safe_get("frr_bgp_neighbor_src");
		char *bgp_networks  = nvram_safe_get("frr_bgp_networks");

		if (*bgp_as) {
			char *neighbor_list = NULL, *neighbor_as_list = NULL;
			char *neighbor_desc_list = NULL, *neighbor_src_list = NULL, *activate_list = NULL;

			fprintf(fp, "router bgp %s\n", bgp_as);
			fprintf(fp, " bgp router-id %s\n", lan_ip);

			if (*bgp_neighbor && *bgp_neighbor_as) {
				char *n_cur, *a_cur, *d_cur, *s_cur;
				char *tok_ip, *tok_as, *tok_desc, *tok_src;

				fprintf(fp, " !\n");
				neighbor_list      = strdup(bgp_neighbor);
				neighbor_as_list   = strdup(bgp_neighbor_as);
				neighbor_desc_list = strdup(bgp_neighbor_desc);
				neighbor_src_list = strdup(bgp_neighbor_src);

				if (neighbor_list && neighbor_as_list) {
					n_cur = neighbor_list;
					a_cur = neighbor_as_list;
					d_cur = neighbor_desc_list;
					s_cur = neighbor_src_list;

					while ((tok_ip = strsep(&n_cur, ">")) != NULL &&
					       (tok_as = strsep(&a_cur, ">")) != NULL) {
						tok_desc = d_cur ? strsep(&d_cur, ">") : NULL;
						tok_src = s_cur ? strsep(&s_cur, ">") : NULL;
						if (!*tok_ip || !*tok_as)
							continue;
						fprintf(fp, " neighbor %s remote-as %s\n", tok_ip, tok_as);
						if (tok_desc && *tok_desc)
							fprintf(fp, " neighbor %s description %s\n", tok_ip, tok_desc);
						if (tok_src && *tok_src)
							fprintf(fp, " neighbor %s update-source %s\n", tok_ip, tok_src);
					}
				}

			}
				fprintf(fp, " !\n");
				fprintf(fp, " address-family ipv4 unicast\n");

				if (*bgp_networks) {
					char *netlist = strdup(bgp_networks);
					char *nc = netlist, *net;
					while (nc && (net = strsep(&nc, " \t\r\n")) != NULL) {
						if (*net) fprintf(fp, "  network %s\n", net);
					}
					free(netlist);
				}

				activate_list = strdup(bgp_neighbor);
				if (activate_list) {
					char *ac = activate_list, *aip;
					while ((aip = strsep(&ac, ">")) != NULL) {
						if (*aip) fprintf(fp, "  neighbor %s activate\n", aip);
					}
					free(activate_list);
				}

				fprintf(fp, " exit-address-family\n");
				free(neighbor_list);
				free(neighbor_as_list);
				free(neighbor_desc_list);
				free(neighbor_src_list);
			fprintf(fp, "!\n");
		}
	}

	fprintf(fp, "%s\n", FRR_BGP_AUTO_END);
	fprintf(fp, "! User custom BGP config can be added here\n");
	fprintf(fp, "%s\n", FRR_BGP_BLOCK_END);
	fprintf(fp, "!\n");
}

/*
 * Write the auto-generated OSPF configuration block.
 */
static void frr_write_ospf_block(FILE *fp, const char *lan_ip, const char *wan_if)
{
	fprintf(fp, "%s\n", FRR_OSPF_BLOCK_START);
	fprintf(fp, "!\n");

	if (nvram_match("frr_ospf_enable", "1")) {
		char *ospf_area     = nvram_safe_get("frr_ospf_area");
		char *ospf_networks = nvram_safe_get("frr_ospf_networks");

		if (!*ospf_area) ospf_area = "0";

		fprintf(fp, "router ospf\n");
		fprintf(fp, " ospf router-id %s\n", lan_ip);
		fprintf(fp, " log-adjacency-changes\n");
		fprintf(fp, " passive-interface br0\n");
		fprintf(fp, " !\n");

		if (*ospf_networks) {
			char *nl = strdup(ospf_networks), *nc = nl, *net;
			while (nc && (net = strsep(&nc, " \t\r\n>")) != NULL) {
				if (*net) fprintf(fp, " network %s area %s\n", net, ospf_area);
			}
			free(nl);
		}

		fprintf(fp, " !\n");
#if !defined(BLUECAVE)
		fprintf(fp, " passive-interface vlan2\n");
		fprintf(fp, " passive-interface vlan3\n");
#else
		fprintf(fp, " passive-interface eth1.2\n");
		fprintf(fp, " passive-interface eth1.3\n");
#endif
		if (wan_if && *wan_if)
			fprintf(fp, " passive-interface %s\n", wan_if);
		fprintf(fp, "!\n");
	}

	fprintf(fp, "%s\n", FRR_OSPF_AUTO_END);
	fprintf(fp, "! User custom OSPF config can be added here\n");
	fprintf(fp, "%s\n", FRR_OSPF_BLOCK_END);
	fprintf(fp, "!\n");
}

/*
 * Write the auto-generated BFD configuration block.
 */
static void frr_write_bfd_block(FILE *fp)
{
	fprintf(fp, "%s\n", FRR_BFD_BLOCK_START);
	fprintf(fp, "!\n");

	if (nvram_match("frr_bfd_enable", "1")) {
		char *bfd_peer = nvram_safe_get("frr_bfd_peer");
		char *bfd_tx   = nvram_safe_get("frr_bfd_tx");
		char *bfd_rx   = nvram_safe_get("frr_bfd_rx");

		fprintf(fp, "bfd\n");
		if (*bfd_peer) {
			char *peers = strdup(bfd_peer), *tx = strdup(bfd_tx), *rx = strdup(bfd_rx);
			char *peer_cursor = peers, *tx_cursor = tx, *rx_cursor = rx;
			char *peer, *tx_value, *rx_value;
			while (peer_cursor && (peer = strsep(&peer_cursor, ">")) != NULL) {
				tx_value = tx_cursor ? strsep(&tx_cursor, ">") : NULL;
				rx_value = rx_cursor ? strsep(&rx_cursor, ">") : NULL;
				if (!*peer) continue;
				fprintf(fp, " peer %s\n", peer);
				fprintf(fp, "  receive-interval %d\n", rx_value && *rx_value ? atoi(rx_value) : 300);
				fprintf(fp, "  transmit-interval %d\n", tx_value && *tx_value ? atoi(tx_value) : 300);
				fprintf(fp, " exit\n");
			}
			free(peers);
			free(tx);
			free(rx);
		}
		fprintf(fp, "!\n");
	}

	fprintf(fp, "%s\n", FRR_BFD_AUTO_END);
	fprintf(fp, "! User custom BFD config can be added here\n");
	fprintf(fp, "%s\n", FRR_BFD_BLOCK_END);
	fprintf(fp, "!\n");
}

static int frr_lan_network_prefix(const char *ip, const char *netmask,
				  char *network, size_t network_len)
{
	struct in_addr ip_addr, mask_addr, network_addr;
	unsigned int mask;
	int prefix = 0, saw_zero = 0, bit;

	if (inet_pton(AF_INET, ip, &ip_addr) != 1 ||
	    inet_pton(AF_INET, netmask, &mask_addr) != 1)
		return -1;

	mask = ntohl(mask_addr.s_addr);
	for (bit = 31; bit >= 0; bit--) {
		if (mask & (1U << bit)) {
			if (saw_zero)
				return -1;
			prefix++;
		} else {
			saw_zero = 1;
		}
	}
	if (prefix == 0)
		return -1;

	network_addr.s_addr = htonl(ntohl(ip_addr.s_addr) & mask);
	if (!inet_ntop(AF_INET, &network_addr, network, network_len))
		return -1;
	return prefix;
}

/* Write the auto-generated ACL and line vty configuration block. */
static void frr_write_acl_block(FILE *fp)
{
	fprintf(fp, "%s\n", FRR_ACL_BLOCK_START);
	fprintf(fp, "!\n");
	fprintf(fp, "access-list vty permit 127.0.0.0/8\n");
	if (nvram_match("frr_allow_lan", "1")) {
		char *lip = nvram_safe_get("lan_ipaddr");
		char *lnm = nvram_safe_get("lan_netmask");
		char network[INET_ADDRSTRLEN];
		int prefix = frr_lan_network_prefix(lip, lnm, network,
						    sizeof(network));
		if (prefix > 0)
			fprintf(fp, "access-list vty permit %s/%d\n", network,
				prefix);
	}
	fprintf(fp, "access-list vty deny any\n");
	fprintf(fp, "line vty\n");
	fprintf(fp, " access-class vty\n");
	fprintf(fp, " exec-timeout 0 0\n");
	fprintf(fp, "!\n");
	fprintf(fp, "%s\n", FRR_ACL_AUTO_END);
	fprintf(fp, "! User custom ACL rules can be added here\n");
	fprintf(fp, "%s\n", FRR_ACL_BLOCK_END);
	fprintf(fp, "!\n");
}

/*
 * Merge multi-block UI-managed sections into conf_path.
 *
 * Protocol blocks (BGP, OSPF, BFD, ACL) each have three sections:
 * - START marker: beginning of block
 * - AUTO_END marker: end of auto-generated section
 * - END marker: end of block
 *
 * On normal Apply (force_regen=0):
 *   - Replace auto-generated section (between START and AUTO_END)
 *   - Preserve user additions (between AUTO_END and END)
 * On Force Regen (force_regen=1):
 *   - Replace entire block (between START and END)
 * If block doesn't exist:
 *   - Append new block
 *
 * Everything outside blocks is always preserved.
 */
static int frr_merge_daemon_settings(const char *path)
{
	char *original = frr_ui_read_file(path);
	char temporary[PATH_MAX];
	json_object *config;
	FILE *out;
	int fd, ok;
	if (!original) return errno == ENOENT ? 0 : -1;
	config = json_object_new_object();
	if (!config) { free(original); return -1; }
	frr_ui_set(config, "frr_bgp_enable", nvram_safe_get("frr_bgp_enable"));
	frr_ui_set(config, "frr_ospf_enable", nvram_safe_get("frr_ospf_enable"));
	frr_ui_set(config, "frr_bfd_enable", nvram_safe_get("frr_bfd_enable"));
	if (snprintf(temporary, sizeof(temporary), "%s.ui-XXXXXX", path) >= sizeof(temporary)) { free(original); json_object_put(config); return -1; }
	fd = mkstemp(temporary);
	if (fd < 0) { free(original); json_object_put(config); return -1; }
	out = fdopen(fd, "w");
	if (!out) { close(fd); unlink(temporary); free(original); json_object_put(config); return -1; }
	ok = frr_ui_merge_daemons(out, original, config);
	if (fflush(out) || ferror(out) || fsync(fd) || fchmod(fd, 0600)) ok = 0;
	if (fclose(out)) ok = 0;
	if (ok && rename(temporary, path)) ok = 0;
	if (!ok) unlink(temporary);
	free(original);
	json_object_put(config);
	return ok ? 1 : -1;
}

static int frr_merge_settings_into_conf(const char *conf_path,
		const char *lan_ip, const char *wan_if, const char *password,
		const char *enable_password, const char *hostname,
		int passwords_rotated)
{
	FILE *desired = tmpfile();
	FILE *out = NULL;
	char *original = NULL;
	char *generated = NULL;
	char path[PATH_MAX];
	long length;
	int fd = -1;
	int ok = 0;
	json_object *request = NULL;
	if (!desired) return 0;
	original = frr_ui_read_file(conf_path);
	if (!original && errno == ENOENT) original = frr_ui_read_file(FRR_RUNTIME_CONF);
	if (!original && errno != ENOENT) goto done;
	if (*nvram_safe_get("frr_ui_request")) {
		json_object *existing;
		request = json_tokener_parse(nvram_safe_get("frr_ui_request"));
		if (!request || !json_object_is_type(request, json_type_object)) goto done;
		existing = frr_ui_parse(original ? original : "");
		if (!existing) goto done;
		frr_ui_set(request, "frr_passwd", passwords_rotated || !strcmp(frr_ui_string(request, "frr_passwd_changed"), "1") ? password : frr_ui_string(existing, "frr_passwd"));
		frr_ui_set(request, "frr_enpasswd", passwords_rotated || !strcmp(frr_ui_string(request, "frr_enpasswd_changed"), "1") ? enable_password : frr_ui_string(existing, "frr_enpasswd"));
		json_object_put(existing);
		if (!frr_ui_generate(desired, request, lan_ip, hostname)) goto done;
	} else {
	fprintf(desired, "frr version 8.1\nfrr defaults traditional\nhostname %s\n", hostname);
	fprintf(desired, "password %s\nenable password %s\nlog syslog informational\nservice integrated-vtysh-config\n!\n", password, enable_password);
	frr_write_bgp_block(desired, lan_ip);
	frr_write_ospf_block(desired, lan_ip, wan_if);
	frr_write_bfd_block(desired);
	}
	frr_write_acl_block(desired);
	if (fflush(desired) || ferror(desired) || (length = ftell(desired)) < 0 || length > FRR_UI_MAX_CONFIG) goto done;
	generated = malloc(length + 1);
	if (!generated) goto done;
	rewind(desired);
	if (fread(generated, 1, length, desired) != (size_t)length) goto done;
	generated[length] = '\0';
	if (snprintf(path, sizeof(path), "%s.ui-XXXXXX", conf_path) >= sizeof(path)) goto done;
	fd = mkstemp(path);
	if (fd < 0) goto done;
	out = fdopen(fd, "w");
	if (!out) { close(fd); unlink(path); goto done; }
	if (original && *original) ok = frr_ui_merge(out, original, generated);
	else ok = fputs(generated, out) >= 0;
	if (ok) append_custom_config("frr.conf", out);
	if (fflush(out) || ferror(out) || fsync(fd) || fchmod(fd, 0600)) ok = 0;
	if (fclose(out)) ok = 0;
	out = NULL;
	if (ok && rename(path, conf_path)) ok = 0;
	if (!ok) unlink(path);
done:
	if (out) fclose(out);
	fclose(desired);
	free(original);
	free(generated);
	if (request) json_object_put(request);
	return ok;
}

static int frr_generate_password(char *password, size_t password_len)
{
	static const char hex[] = "0123456789abcdef";
	unsigned char bytes[16];
	size_t offset = 0, index;
	ssize_t count;
	int fd;

	if (password_len < sizeof(bytes) * 2 + 1)
		return 0;
	fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0)
		return 0;
	while (offset < sizeof(bytes)) {
		count = read(fd, bytes + offset, sizeof(bytes) - offset);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			close(fd);
			return 0;
		}
		offset += count;
	}
	close(fd);
	for (index = 0; index < sizeof(bytes); index++) {
		password[index * 2] = hex[bytes[index] >> 4];
		password[index * 2 + 1] = hex[bytes[index] & 0x0f];
	}
	password[sizeof(bytes) * 2] = '\0';
	return 1;
}

static int frr_store_password(const char *key, const char *password)
{
#ifdef RTCONFIG_NVRAM_ENCRYPT
	char *encrypted;
	int length = pw_enc_blen(password) + 1;
	int result;

	if (length <= 1)
		return 0;
	encrypted = malloc(length);
	if (!encrypted)
		return 0;
	memset(encrypted, 0, length);
	pw_enc(password, encrypted, 1);
	result = nvram_set(key, encrypted);
	free(encrypted);
	return result == 0;
#else
	return nvram_set(key, password) == 0;
#endif
}

static int frr_runtime_passwords_match(const char *password,
				      const char *enable_password)
{
	char *contents = frr_ui_read_file(FRR_RUNTIME_CONF);
	json_object *config = contents ? frr_ui_parse(contents) : NULL;
	int matches = config &&
		!strcmp(frr_ui_string(config, "frr_passwd"), password) &&
		!strcmp(frr_ui_string(config, "frr_enpasswd"), enable_password);

	if (config)
		json_object_put(config);
	free(contents);
	return matches;
}

/* Write/merge configuration files on start and UI apply */
static void frr_write_default_config(void)
{
	FILE *fp;
	int force_regen;
	char *frr_passwd, *frr_enpasswd;
	char *hostname;
	char *lan_ip, *wan_if;
	char random_passwd[33], random_enpasswd[33];
	int replace_passwd, replace_enpasswd, passwords_rotated = 0;
	int lan_vty_requested = 0;
	const char *vty_addr = "127.0.0.1";
	struct in_addr lan_addr;
	char cfg_dir[PATH_MAX];
	char daemons_path[PATH_MAX];
	char conf_path[PATH_MAX];
	setenv("FRR_VTY_BIND_ADDRESS", "127.0.0.1", 1);

	frr_get_config_paths(cfg_dir, sizeof(cfg_dir),
		daemons_path, sizeof(daemons_path),
		conf_path, sizeof(conf_path));
	force_regen = nvram_match("frr_force_regen", "1");

	lan_ip  = nvram_safe_get("lan_ipaddr");
	wan_if  = get_wan_ifname(wan_primary_ifunit());
	
	/* Get passwords from NVRAM (compatible with old zebra_passwd) */
	frr_passwd = nvram_safe_get("frr_passwd");
	if (!*frr_passwd)
		frr_passwd = nvram_safe_get("zebra_passwd"); /* Fallback for Quagga migration */
	if (!*frr_passwd)
		frr_passwd = "zebra"; /* Default */
	
	frr_enpasswd = nvram_safe_get("frr_enpasswd");
	if (!*frr_enpasswd)
		frr_enpasswd = nvram_safe_get("zebra_enpasswd"); /* Fallback for Quagga migration */
	if (!*frr_enpasswd)
		frr_enpasswd = "zebra"; /* Default */
	
	hostname = nvram_safe_get("productid");
	if (!*hostname)
		hostname = "FRR";

#ifdef RTCONFIG_NVRAM_ENCRYPT
	/* Decrypt passwords if encryption is enabled */
	int declen = strlen(frr_passwd);
	char *dec_passwd = NULL;
	if (declen > 0) {
		dec_passwd = malloc(declen + 1);
		if (dec_passwd) {
			memset(dec_passwd, 0, declen + 1);
			if (pw_dec(frr_passwd, dec_passwd, declen, 1) > 0)
				frr_passwd = dec_passwd;
		}
	}
	
	int declen2 = strlen(frr_enpasswd);
	char *dec_enpasswd = NULL;
	if (declen2 > 0) {
		dec_enpasswd = malloc(declen2 + 1);
		if (dec_enpasswd) {
			memset(dec_enpasswd, 0, declen2 + 1);
			if (pw_dec(frr_enpasswd, dec_enpasswd, declen2, 1) > 0)
				frr_enpasswd = dec_enpasswd;
		}
	}
#endif
	replace_passwd = !*frr_passwd || !strcmp(frr_passwd, "zebra");
	replace_enpasswd = !*frr_enpasswd || !strcmp(frr_enpasswd, "zebra");
	if ((replace_passwd && !frr_generate_password(random_passwd, sizeof(random_passwd))) ||
	    (replace_enpasswd && !frr_generate_password(random_enpasswd, sizeof(random_enpasswd)))) {
		logmessage("FRR", "Unable to generate unique VTY passwords");
	} else if ((replace_passwd && !frr_store_password("frr_passwd", random_passwd)) ||
		   (replace_enpasswd && !frr_store_password("frr_enpasswd", random_enpasswd))) {
		logmessage("FRR", "Unable to persist unique VTY passwords");
	} else if (replace_passwd || replace_enpasswd) {
		if (replace_passwd)
			frr_passwd = random_passwd;
		if (replace_enpasswd)
			frr_enpasswd = random_enpasswd;
		nvram_commit();
		passwords_rotated = 1;
	}
	if (nvram_match("frr_allow_lan", "1")) {
		if (*frr_passwd && strcmp(frr_passwd, "zebra") &&
		    *frr_enpasswd && strcmp(frr_enpasswd, "zebra") &&
		    inet_pton(AF_INET, lan_ip, &lan_addr) == 1)
			lan_vty_requested = 1;
		else
			logmessage("FRR", "LAN VTY access requires valid LAN IPv4 and custom login and enable passwords");
	}
	
	/*
	 * Preserve an existing external daemons file unless the user explicitly
	 * requests regeneration. This lets a JFFS-hosted integrated FRR config set
	 * remain authoritative across reboots.
	 */
	if (frr_should_regenerate_file(daemons_path, force_regen || nvram_match("frr_force_regen", "2") ||
					 nvram_match("frr_force_regen", "3"))) {
		int merged = frr_merge_daemon_settings(daemons_path);
		if (merged < 0) {
			logmessage("FRR", "UI daemon settings merge failed; original daemon settings preserved");
			return;
		}
		if (!merged) {
		fp = fopen(daemons_path, "w");
		if (fp) {
		fprintf(fp, "# FRR daemons configuration\n");
		fprintf(fp, "# Generated by AsusWRT\n");
		fprintf(fp, "#\n");
		fprintf(fp, "zebra=yes\n");
		fprintf(fp, "bgpd=%s\n", nvram_match("frr_bgp_enable", "1") ? "yes" : "no");
		fprintf(fp, "ospfd=%s\n", nvram_match("frr_ospf_enable", "1") ? "yes" : "no");
		fprintf(fp, "staticd=yes\n");
		fprintf(fp, "bfdd=%s\n", nvram_match("frr_bfd_enable", "1") ? "yes" : "no");
		fprintf(fp, "#\n");
		fprintf(fp, "vtysh_enable=yes\n");
		fprintf(fp, "watchfrr_options=\"-T 60 --min-restart-interval 30 -s '/usr/sbin/watchfrr.sh start %%s' -r '/usr/sbin/watchfrr.sh restart %%s' -k '/usr/sbin/watchfrr.sh stop %%s'\"\n");
		fprintf(fp, "zebra_options=\" -s 90000000 --daemon\"\n");
		fprintf(fp, "bgpd_options=\" --daemon\"\n");
		fprintf(fp, "ospfd_options=\" --daemon\"\n");
		fprintf(fp, "staticd_options=\" --daemon\"\n");
		fprintf(fp, "bfdd_options=\" --daemon\"\n");

			/* Support for custom config additions */
			append_custom_config("frr_daemons", fp);
			fclose(fp);

			/* Allow custom config replacement */
			use_custom_config("frr_daemons", daemons_path);
			run_postconf("frr_daemons", daemons_path);
		}
		}
	}
	
	/*
	 * Preserve an existing external frr.conf unless the user explicitly
	 * requests regeneration. This avoids rewriting/appending on normal starts
	 * while still allowing initial creation and explicit refresh.
	 */
	if (frr_should_regenerate_file(conf_path, passwords_rotated || force_regen || nvram_match("frr_force_regen", "2") ||
					 nvram_match("frr_force_regen", "3"))) {
		/*
		 * Merge UI settings into frr.conf. The merge function replaces only the
		 * auto-generated portions (between START and AUTO_END markers) and leaves
		 * user additions untouched unless force_regen=1.
		 */
		if (!frr_merge_settings_into_conf(conf_path, lan_ip, wan_if,
					  frr_passwd, frr_enpasswd, hostname,
					  passwords_rotated)) {
			logmessage("FRR", "UI configuration merge failed; original configuration preserved");
			return;
		}

		/*
		 * Allow a full config override: if /jffs/configs/frr.conf exists it
		 * replaces the merged file entirely. run_postconf fires afterward.
		 */
		if (!*nvram_safe_get("frr_ui_request")) use_custom_config("frr.conf", conf_path);
		run_postconf("frr.conf", conf_path);
	}

	if (!frr_secure_config_file(daemons_path) || !frr_secure_config_file(conf_path)) {
		logmessage("FRR", "Unable to secure persistent FRR configuration files");
		return;
	}
	frr_sync_runtime_config(cfg_dir, daemons_path, conf_path);
	if (lan_vty_requested && frr_runtime_passwords_match(frr_passwd,
									 frr_enpasswd))
		vty_addr = lan_ip;
	else if (lan_vty_requested)
		logmessage("FRR", "LAN VTY access remains disabled because runtime passwords do not match NVRAM");
	setenv("FRR_VTY_BIND_ADDRESS", vty_addr, 1);
	nvram_unset("frr_force_regen");
	nvram_unset("frr_ui_request");

#ifdef RTCONFIG_NVRAM_ENCRYPT
	/* Free decrypted passwords */
	if (dec_passwd) free(dec_passwd);
	if (dec_enpasswd) free(dec_enpasswd);
#endif
}

void start_frr(void)
{
	FILE *stderr_log;
	int running = 0;
	int have_stderr = 0;
	int lock = -1;
	pid_t pid = -1;

	if (!is_frr_enabled()) {
		_dprintf("FRR is not enabled\n");
		return;
	}

	if (!nvram_get_int("ntp_ready")) {
		logmessage("FRR", "deferring startup until NTP initial clock set");
		_dprintf("FRR startup deferred: waiting for NTP initial clock set\n");
		return;
	}

	running = (pidof("watchfrr") > 0);
	
	_dprintf("Starting FRR routing services...\n");
	
	/* Create directories and default configs */
	if (!frr_create_dirs()) {
		logmessage("FRR", "Unable to secure FRR configuration files");
		return;
	}
	frr_write_default_config();

	/*
	 * Keep start idempotent: WAN/PPP link events can call start_frr() while
	 * FRR is healthy, and forcing a full stop/start there destabilizes peers.
	 */
	if (running) {
		logmessage("FRR", "watchfrr already running, leaving daemons untouched");
		_dprintf("FRR watchfrr already running - no restart required\n");
		return;
	}

	/*
	 * "frrinit.sh start" returns only once watchfrr has brought every daemon
	 * up, 25-35 s on this CPU. Called from rc's event loop (ntpd_synced) or
	 * from ip-up, that held up everything behind it, and rc dropped events
	 * queued meanwhile ("skip the event": restart_dnsmasq, restart_nasapps,
	 * ipsec_clock_set). Start in the background; the lock and the second
	 * watchfrr check keep two starts from overlapping.
	 */
	pid = fork();
	if (pid < 0) {
		logmessage("FRR", "cannot fork, starting in the foreground");
	}
	else if (pid > 0)
		return;
	else {
		lock = file_lock("frr-start");
		if (pidof("watchfrr") > 0) {
			file_unlock(lock);
			_exit(0);
		}
	}
	{
		stderr_log = frr_open_stderr_capture();
		if (frr_invoke_script_capture("start", stderr_log) != 0) {
			have_stderr = 1;
			_dprintf("FRR start via init script failed\n");
			logmessage("FRR", "start command failed");
		}
		else {
			have_stderr = 1;
		}
	}

	if (pidof("watchfrr") > 0) {
		logmessage("FRR", "start completed successfully");
		_dprintf("FRR started\n");
	}
	else {
		logmessage("FRR", "start completed but watchfrr is not running");
		if (have_stderr)
			frr_log_captured_stderr(stderr_log);
		_dprintf("FRR start failed\n");
	}
	if (stderr_log)
		fclose(stderr_log);
	if (pid == 0) {
		file_unlock(lock);
		_exit(0);
	}
}

void stop_frr(void)
{
	FILE *stderr_log;
	int have_stderr = 0;

	_dprintf("Stopping FRR routing services...\n");
	stderr_log = frr_open_stderr_capture();

	/* Stop FRR using init script; if it fails, force-stop daemon processes. */
	if (frr_invoke_script_capture("stop", stderr_log) != 0) {
		have_stderr = 1;
		logmessage("FRR", "stop command failed, forcing daemon stop fallback");
		frr_force_stop_daemons();
	}
	else {
		have_stderr = 1;
	}

	if (pidof("watchfrr") <= 0) {
		logmessage("FRR", "stop completed successfully");
		_dprintf("FRR stopped\n");
	}
	else {
		logmessage("FRR", "stop: watchfrr still running after stop command, forcing daemon stop");
		frr_force_stop_daemons();

		if (pidof("watchfrr") <= 0) {
			logmessage("FRR", "stop completed successfully after forced daemon stop");
			_dprintf("FRR stopped after forced daemon stop\n");
			if (stderr_log)
				fclose(stderr_log);
			return;
		}

		logmessage("FRR", "stop completed but watchfrr is still running");
		if (have_stderr)
			frr_log_captured_stderr(stderr_log);
		_dprintf("FRR stop incomplete\n");
	}
	if (stderr_log)
		fclose(stderr_log);
}

static int frr_apply_peer_states_live(json_object *request)
{
	json_object *bgp = NULL;
	json_object *bfd = NULL;
	json_object *peers;
	char path[] = "/tmp/frr-peer-state-XXXXXX";
	const char *asn;
	FILE *fp;
	int fd;
	int has_bgp;
	int has_bfd;
	int file_error;
	int result;

	if (!frr_ui_request_valid(request))
		return 0;
	json_object_object_get_ex(request, "bgp_peers", &bgp);
	json_object_object_get_ex(request, "bfd_peers", &bfd);
	has_bgp = !strcmp(frr_ui_string(request, "frr_bgp_enable"), "1") &&
		bgp && json_object_object_length(bgp) > 0;
	has_bfd = !strcmp(frr_ui_string(request, "frr_bfd_enable"), "1") &&
		bfd && json_object_object_length(bfd) > 0;
	if (!has_bgp && !has_bfd)
		return 0;
	if ((has_bgp && pidof("bgpd") <= 0) || (has_bfd && pidof("bfdd") <= 0))
		return 0;

	fd = mkstemp(path);
	if (fd < 0)
		return 0;
	fp = fdopen(fd, "w");
	if (!fp) {
		close(fd);
		unlink(path);
		return 0;
	}
	if (has_bgp) {
		asn = frr_ui_string(request, "frr_bgp_as");
		fprintf(fp, "configure terminal\nrouter bgp %s\n", asn);
		json_object_object_foreach(bgp, address, peer) {
			fprintf(fp, " neighbor %s %sshutdown\n", address,
				!strcmp(frr_ui_string(peer, "enabled"), "0") ? "" : "no ");
		}
		fprintf(fp, "exit\n");
	}
	if (has_bfd) {
		fprintf(fp, "configure terminal\nbfd\n");
		json_object_object_foreach(bfd, address, peer) {
			fprintf(fp, " peer %s\n  %sshutdown\n exit\n", address,
				!strcmp(frr_ui_string(peer, "enabled"), "0") ? "" : "no ");
		}
		fprintf(fp, "exit\n");
	}
	file_error = fflush(fp) != 0 || ferror(fp);
	if (fclose(fp) != 0)
		file_error = 1;
	if (file_error) {
		unlink(path);
		return 0;
	}
	result = eval("/usr/bin/vtysh", "-f", path, NULL);
	unlink(path);
	return result == 0;
}

void restart_frr(void)
{
	FILE *stderr_log;
	int was_running;
	int have_stderr = 0;
	int peer_state_apply = nvram_match("frr_force_regen", "3");
	json_object *peer_request = NULL;

	if (!is_frr_enabled()) {
		_dprintf("FRR restart requested while disabled - stopping daemons\n");
		logmessage("FRR", "restart requested while disabled; stopping FRR daemons");
		stop_frr();
		return;
	}

	was_running = (pidof("watchfrr") > 0);
	if (peer_state_apply) {
		peer_request = json_tokener_parse(nvram_safe_get("frr_ui_request"));
		if (peer_request) {
			if (!frr_create_dirs()) {
				json_object_put(peer_request);
				logmessage("FRR", "Unable to secure FRR configuration files");
				return;
			}
			frr_write_default_config();
			if (!nvram_match("frr_force_regen", "3") && frr_apply_peer_states_live(peer_request)) {
				json_object_put(peer_request);
				logmessage("FRR", "BGP/BFD peer state applied without restarting services");
				return;
			}
			json_object_put(peer_request);
		}
	}

	/*
	 * Apply UI configuration updates only when explicitly requested:
	 * - Only update config files if force_regen=1 (user clicked Apply on FRR page)
	 * - Never update on daemon crashes (watchfrr restart) - use existing config
	 * - Preserve existing config outside UI block if present
	 *
	 * This prevents unintended regeneration when watchfrr restarts a crashed daemon,
	 * while ensuring UI changes (new BGP neighbors, etc.) are applied when users
	 * explicitly click Apply on the FRR configuration page.
	 */
	if (!frr_create_dirs()) {
		logmessage("FRR", "Unable to secure FRR configuration files");
		return;
	}
	
	if (nvram_match("frr_force_regen", "1") || nvram_match("frr_force_regen", "2") ||
	    nvram_match("frr_force_regen", "3")) {
		/* User explicitly requested config update via UI Apply */
		frr_write_default_config();
	}

	/*
	 * Use an explicit stop/start cycle for deterministic restart behavior.
	 * Some init script restart implementations can be a no-op in practice.
	 */
	stderr_log = frr_open_stderr_capture();
	if (was_running) {
		if (frr_invoke_script_capture("stop", stderr_log) != 0) {
			have_stderr = 1;
			logmessage("FRR", "restart: stop command failed, forcing daemon stop fallback");
			frr_force_stop_daemons();
		}
		else {
			have_stderr = 1;
		}

		if (pidof("watchfrr") > 0) {
			logmessage("FRR", "restart: watchfrr still running after stop, forcing daemon stop");
			frr_force_stop_daemons();
		}
	}

	sleep(1);

	if (frr_invoke_script_capture("start", stderr_log) != 0) {
		have_stderr = 1;
		logmessage("FRR", "restart: start command failed, retrying after forced stop");
		frr_force_stop_daemons();
		sleep(1);
		if (frr_invoke_script_capture("start", stderr_log) != 0)
			have_stderr = 1;
	}
	else {
		have_stderr = 1;
	}

	if (pidof("watchfrr") > 0)
		logmessage("FRR", "restart completed successfully");
	else {
		logmessage("FRR", "restart failed: watchfrr is not running after stop/start cycle");
		if (have_stderr)
			frr_log_captured_stderr(stderr_log);
	}
	if (stderr_log)
		fclose(stderr_log);
}
