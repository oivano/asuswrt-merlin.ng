/*
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of
 * the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston,
 * MA 02111-1307 USA
 *
 */

/*
 * OpenVPN utility library for Asuswrt-Merlin
 * Provides some of the functions found in Asuswrt's
 * proprietary libvpn, either re-implemented, or
 * implemented as wrappers around AM's functions.
 * Also includes additional functions developed
 * for Asuswrt-Merlin.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>

#include <shutils.h>
#include <shared.h>
#include "openvpn_config.h"
#include "openvpn_control.h"
#include "openvpn_setup.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>


static int _ovpn_route_has_dev(char **route_args, int route_argc, const char *iface)
{
	int i;

	if (!iface)
		return 0;
	for (i = 0; i + 1 < route_argc; i++) {
		if (!strcmp(route_args[i], "dev") && !strcmp(route_args[i + 1], iface))
			return 1;
	}
	return 0;
}

static int _ovpn_env_ipv4(const char *value, char *address, size_t size)
{
	struct in_addr parsed;

	return value && inet_pton(AF_INET, value, &parsed) == 1 &&
	       inet_ntop(AF_INET, &parsed, address, size) != NULL;
}

static int _ovpn_valid_route_metric(const char *metric)
{
	if (!metric || !*metric)
		return 0;
	while (*metric) {
		if (!isdigit((unsigned char)*metric++))
			return 0;
	}
	return 1;
}

static int _ovpn_route_has_wan_dev(char **route_args, int route_argc)
{
	int unit;
	char *wan_ifname;

	for (unit = WAN_UNIT_FIRST; unit < WAN_UNIT_MAX; unit++) {
		wan_ifname = get_wan_ifname(unit);
		if (wan_ifname && *wan_ifname &&
		    _ovpn_route_has_dev(route_args, route_argc, wan_ifname))
			return 1;
	}

	return 0;
}

static void _ovpn_apply_route_listing(FILE *fp, int unit, const char *action,
		const char *iface, int exclude_wan, int verbose)
{
	char line[512], log_line[512], table[16];
	char *route_args[64], *argv[70], *saveptr, *token;
	int route_argc, argc, i;

	snprintf(table, sizeof(table), "ovpnc%d", unit);
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (!strchr(line, '\n') && !feof(fp)) {
			int ch;
			while ((ch = fgetc(fp)) != '\n' && ch != EOF)
				;
			continue;
		}
		line[strcspn(line, "\r\n")] = '\0';
		strlcpy(log_line, line, sizeof(log_line));
		route_argc = 0;
		token = strtok_r(line, " \t", &saveptr);
		while (token && route_argc < (int)(sizeof(route_args) / sizeof(route_args[0]))) {
			route_args[route_argc++] = token;
			token = strtok_r(NULL, " \t", &saveptr);
		}
		if (token || route_argc == 0 ||
		    (iface && !_ovpn_route_has_dev(route_args, route_argc, iface)) ||
		    (exclude_wan && _ovpn_route_has_wan_dev(route_args, route_argc)))
			continue;

		argc = 0;
		argv[argc++] = "/usr/sbin/ip";
		argv[argc++] = "route";
		argv[argc++] = (char *)action;
		for (i = 0; i < route_argc; i++)
			argv[argc++] = route_args[i];
		argv[argc++] = "table";
		argv[argc++] = table;
		argv[argc] = NULL;
		_eval(argv, NULL, 0, NULL);
		if (verbose >= 6)
			logmessage("openvpn-routing", "Copy main table route: %s", log_line);
	}
}

#define OVPN_LOCAL_PREFIX_MAX 64

static int _ovpn_protect_local_routes(const char *table, in_addr_t *nets, in_addr_t *masks)
{
	FILE *fp;
	char line[512], gateway[INET_ADDRSTRLEN], *args[64], *saveptr, *token, *slash, *end;
	char *wan_ifname;
	int argc, i, kernel, unit, count = 0;
	long len;
	struct in_addr addr;

	for (unit = WAN_UNIT_FIRST; unit < WAN_UNIT_MAX; unit++) {
		snprintf(line, sizeof(line), "wan%d_gateway", unit);
		wan_ifname = get_wan_ifname(unit);
		if (is_wan_connect(unit) && wan_ifname && *wan_ifname &&
		    _ovpn_env_ipv4(nvram_get(line), gateway, sizeof(gateway)) &&
		    strcmp(gateway, "0.0.0.0"))
			eval("/usr/sbin/ip", "route", "add", gateway, "dev", wan_ifname, "table", (char *)table);
	}

	fp = popen("/usr/sbin/ip route show table main", "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp) != NULL && count < OVPN_LOCAL_PREFIX_MAX) {
		if (!strchr(line, '\n') && !feof(fp)) {
			int ch;
			while ((ch = fgetc(fp)) != '\n' && ch != EOF)
				;
			continue;
		}
		argc = 0;
		token = strtok_r(line, " \t\r\n", &saveptr);
		while (token && argc < (int)(sizeof(args) / sizeof(args[0]))) {
			args[argc++] = token;
			token = strtok_r(NULL, " \t\r\n", &saveptr);
		}
		kernel = 0;
		for (i = 1; i + 1 < argc; i++) {
			if (!strcmp(args[i], "proto") && !strcmp(args[i + 1], "kernel"))
				kernel = 1;
		}
		if (!kernel || _ovpn_route_has_wan_dev(args, argc))
			continue;
		len = 32;
		if ((slash = strchr(args[0], '/')) != NULL) {
			*slash++ = '\0';
			len = strtol(slash, &end, 10);
			if (end == slash || *end || len < 0 || len > 32)
				continue;
		}
		if (inet_pton(AF_INET, args[0], &addr) != 1)
			continue;
		masks[count] = len ? htonl(0xffffffffU << (32 - len)) : 0;
		nets[count] = addr.s_addr & masks[count];
		count++;
	}
	pclose(fp);
	return count;
}

static int _ovpn_route_is_local(const char *network, const char *netmask,
		const in_addr_t *nets, const in_addr_t *masks, int count)
{
	struct in_addr net, mask;
	int i;

	if (inet_pton(AF_INET, network, &net) != 1 || inet_pton(AF_INET, netmask, &mask) != 1)
		return 1;
	for (i = 0; i < count; i++) {
		if ((mask.s_addr & masks[i]) == masks[i] && (net.s_addr & masks[i]) == nets[i])
			return 1;
	}
	return 0;
}


int ovpn_skip_dnsmasq() {
	int unit;
	char filename[40], varname[32];

	for (unit = 1; unit <= OVPN_CLIENT_MAX; unit++ ) {
		sprintf(filename, "/etc/openvpn/client%d/client.resolv", unit);
		if (f_exists(filename)) {
			sprintf(varname, "vpn_client%d_", unit);

			// Skip DNS setup if we have a running client that uses exclusive mode and not VPN Director
			if ((nvram_pf_get_int(varname, "rgw") == OVPN_RGW_ALL) &&
			    (nvram_pf_get_int(varname, "adns") == OVPN_DNSMODE_EXCLUSIVE) &&
			    (nvram_pf_get_int(varname, "state") > OVPN_STS_STOP))	// Include OVPN_STS_INIT/STOPPING
				return 1;
		}
	}
	return 0;
}


// Any running client using strict mode (which requires restarting dnsmasq)?
int ovpn_need_dnsmasq_restart() {
	int unit;
	char filename[40], varname[32];

	for (unit = 1; unit <= OVPN_CLIENT_MAX; unit++ ) {
		sprintf(filename, "/etc/openvpn/client%d/client.resolv", unit);
		if (f_exists(filename)) {
			sprintf(varname, "vpn_client%d_", unit);
			if ((nvram_pf_get_int(varname, "adns") == OVPN_DNSMODE_STRICT) &&
			    (nvram_pf_get_int(varname, "state") > OVPN_STS_STOP))
				return 1;
		}
	}
	return 0;
}


int _check_ovpn_enabled(int unit, ovpn_type_t type){
	char tmp[2];
	char* varname = NULL;

	switch (type) {
		case OVPN_TYPE_SERVER:
			if (unit <= OVPN_SERVER_MAX)
				varname = "vpn_serverx_start";
			break;
		case OVPN_TYPE_CLIENT:
			if (unit <= OVPN_CLIENT_MAX)
				varname = "vpn_clientx_eas";
			break;
	}

	if (varname) {
		sprintf(tmp,"%d", unit);
		if (strstr(nvram_safe_get(varname), tmp)) return 1;
	}

	return 0;
}

int check_ovpn_server_enabled(int unit) {
	return _check_ovpn_enabled(unit, OVPN_TYPE_SERVER);
}

int check_ovpn_client_enabled(int unit) {
	return _check_ovpn_enabled(unit, OVPN_TYPE_CLIENT);
}


void ovpn_write_nat_rules(FILE *fp)
{
	int unit, port;
	char prefix[32];
	const char *proto;

	for (unit = 1; unit <= OVPN_SERVER_MAX; unit++) {
		snprintf(prefix, sizeof(prefix), "vpn_server%d_", unit);
		proto = nvram_pf_safe_get(prefix, "proto");
		port = nvram_pf_get_int(prefix, "port");
		if (port < 1 || port > 65535 ||
		    (strcmp(proto, "tcp") && strcmp(proto, "udp")))
			continue;

		fprintf(fp, "-A PREROUTING -p %s --dport %d -j ACCEPT\n", proto, port);
	}
}


int ovpn_run_instance(ovpn_type_t type, int unit){
	char buffer[64], buffer2[64], cpulist[8];
	char *instanceType;
	int cpuCores;

	if (type == OVPN_TYPE_SERVER)
		instanceType = "server";
	else
		instanceType = "client";

//	logmessage("openvpn", "Starting OpenVPN %s %d...", instanceType, unit);

	// Start the VPN instance
	sprintf(buffer, "/etc/openvpn/vpn%s%d", instanceType, unit);
	sprintf(buffer2, "/etc/openvpn/%s%d", instanceType, unit);

	// Spread instances on cpu 1,0 or 1,2,3,0 (in that order)
	cpuCores = sysconf(_SC_NPROCESSORS_CONF) - 1;
	if (cpuCores < 0) cpuCores = 0;
	snprintf(cpulist, sizeof(cpulist), "%d", (unit & cpuCores));

	if (cpu_eval(NULL, cpulist, buffer, "--cd", buffer2, "--config", "config.ovpn")) {
		return -1;
	}

	return 0;
}


void ovpn_run_fw_scripts(){
	char buffer[64];
	int unit;

	for (unit = 1; unit <= OVPN_SERVER_MAX; unit++) {
		snprintf(buffer, sizeof(buffer), "/etc/openvpn/server%d/fw.sh", unit);
		if (f_exists(buffer))
			eval(buffer);
	}

	// Reverse order because of DNSVPN rules
	for (unit = OVPN_CLIENT_MAX; unit > 0; unit--) {
		snprintf(buffer, sizeof(buffer), "/etc/openvpn/client%d/fw.sh", unit);
		if (f_exists(buffer))
			eval(buffer);

		snprintf(buffer, sizeof(buffer), "/etc/openvpn/client%d/dns.sh", unit);
		if (f_exists(buffer))
			eval(buffer);
	}
}

void update_ovpn_status(ovpn_type_t type, int unit, ovpn_status_t status_type, ovpn_errno_t err_no)
{
	char varname[32];

	sprintf(varname, "vpn_%s%d_state", (type == OVPN_TYPE_SERVER ? "server" : "client"), unit);
	nvram_set_int(varname, status_type);

        sprintf(varname, "vpn_%s%d_errno", (type == OVPN_TYPE_SERVER ? "server" : "client"), unit);
        nvram_set_int(varname, err_no);

	if (type == OVPN_TYPE_CLIENT && (status_type == OVPN_STS_INIT || status_type == OVPN_STS_STOP)) {
		sprintf(varname, "vpn_client%d_rip", unit);
		nvram_set(varname, "");
	}
}

ovpn_status_t get_ovpn_status(ovpn_type_t type, int unit)
{
	char varname[32];

	sprintf(varname, "vpn_%s%d_state", (type == OVPN_TYPE_SERVER ? "server" : "client"), unit);
	return nvram_get_int(varname);
}

ovpn_errno_t get_ovpn_errno(ovpn_type_t type, int unit)
{
	char varname[32];

	sprintf(varname, "vpn_%s%d_errno", (type == OVPN_TYPE_SERVER ? "server" : "client"), unit);
	return nvram_get_int(varname);
}

void ovpn_server_up_handler(int unit)
{
	_ovpn_run_event_script();
}

void ovpn_server_down_handler(int unit)
{
	_ovpn_run_event_script();
}

void ovpn_client_route_up_handler()
{
	ovpn_reapply_routing_rules();
        _ovpn_run_event_script();
}

void ovpn_client_route_pre_down_handler()
{
        _ovpn_run_event_script();
}


void ovpn_client_down_handler(int unit)
{
	char buffer[64];
	char dirname[64];

	if ((unit < 1) || (unit > OVPN_CLIENT_MAX))
		return;

	ovpn_set_killswitch(unit);
	_flush_routing_cache();

	ovpn_clear_exclusive_dns(unit);

	sprintf(dirname, "/etc/openvpn/client%d", unit);

	snprintf(buffer, sizeof(buffer), "%s/client.resolv", dirname);
	if (f_exists(buffer))
		unlink(buffer);

	snprintf(buffer, sizeof(buffer), "%s/client.conf", dirname);
	if (f_exists(buffer))
		unlink(buffer);
}


void ovpn_clear_exclusive_dns(int unit)
{
	char buffer[32];

	sprintf(buffer, "DNSVPN%d", unit);
	eval("/usr/sbin/iptables", "-t", "nat", "-D", "PREROUTING", "-p", "udp", "-m", "udp", "--dport", "53", "-j", buffer);
	eval("/usr/sbin/iptables", "-t", "nat", "-D", "PREROUTING", "-p", "tcp", "-m", "tcp", "--dport", "53", "-j", buffer);
	eval("/usr/sbin/iptables", "-t", "nat", "-F", buffer);
	eval("/usr/sbin/iptables", "-t", "nat", "-X", buffer);

	sprintf(buffer, "/etc/openvpn/client%d/dns.sh", unit);
	if (f_exists(buffer))
		unlink(buffer);
}


// Recreate the port 53 PREROUTING rules to ensure they are in the correct order (OVPN1 first, OVPN5 last)
void ovpn_update_exclusive_dns_rules()
{
	int unit;
	char buffer[100];

	for (unit = OVPN_CLIENT_MAX; unit > 0; unit--) {
		snprintf(buffer, sizeof (buffer), "/etc/openvpn/client%d/dns.sh", unit);
		if (f_exists(buffer)) {
			// Remove and re-add to ensure proper order
			snprintf(buffer, sizeof (buffer), "DNSVPN%d", unit);

			eval("/usr/sbin/iptables", "-t", "nat", "-D", "PREROUTING", "-p", "udp", "-m", "udp", "--dport", "53", "-j", buffer);
			eval("/usr/sbin/iptables", "-t", "nat", "-D", "PREROUTING", "-p", "tcp", "-m", "tcp", "--dport", "53", "-j", buffer);

			eval("/usr/sbin/iptables", "-t", "nat", "-I", "PREROUTING", "-p", "udp", "-m", "udp", "--dport", "53", "-j", buffer);
			eval("/usr/sbin/iptables", "-t", "nat", "-I", "PREROUTING", "-p", "tcp", "-m", "tcp", "--dport", "53", "-j", buffer);
		}
	}
}


void ovpn_client_up_handler(int unit)
{
	char buffer[128], buffer2[128], buffer3[128];
	char dirname[64];
	char prefix[32];
	FILE *fp_resolv = NULL, *fp_conf = NULL, *fp_qos = NULL, *fp_route = NULL;;
	int i, j, argc, verb, rgw, lock, local_count;
	in_addr_t local_nets[OVPN_LOCAL_PREFIX_MAX], local_masks[OVPN_LOCAL_PREFIX_MAX];
	char *option, *option2;
	char *network_env, *netmask_env, *gateway_env, *metric_env, *remotegw_env, *dev_env;
	char *remote_env, *localgw;
	char address[INET_ADDRSTRLEN], network_address[INET_ADDRSTRLEN];
	char netmask_address[INET_ADDRSTRLEN], gateway_address[INET_ADDRSTRLEN];
	char remote_address[INET_ADDRSTRLEN], localgw_address[INET_ADDRSTRLEN];
	char vpn_gateway_address[INET_ADDRSTRLEN], network_cidr[INET_ADDRSTRLEN * 2];
	char remote_cidr[INET_ADDRSTRLEN + 4], expected_dev[16], table[16];
	char *argv[16];
	struct in_addr network, netmask;

	if ((unit < 1) || (unit > OVPN_CLIENT_MAX))
		return;

	snprintf(prefix, sizeof(prefix), "vpn_client%d_", unit);
	sprintf(dirname, "/etc/openvpn/client%d", unit);

	verb = nvram_pf_get_int(prefix, "verb");
	snprintf(expected_dev, sizeof(expected_dev), "tun%d", unit + OVPN_CLIENT_BASEIF);
	snprintf(table, sizeof(table), "ovpnc%d", unit);
	dev_env = getenv("dev");

	// Routing handling, only for TUN
	if (dev_env && !strcmp(dev_env, expected_dev)) {
		argv[0] = "/usr/sbin/ip";
		argv[1] = "route";
		argv[2] = "flush";
		argv[3] = "table";
		argv[4] = table;
		argv[5] = NULL;
		_eval(argv, NULL, 0, NULL);

		// Copy main table routes
		fp_route = popen("/usr/sbin/ip route show table main", "r");
		if (fp_route) {
			_ovpn_apply_route_listing(fp_route, unit, "add", NULL, 1, verb);
			pclose(fp_route);
		}

		local_count = _ovpn_protect_local_routes(table, local_nets, local_masks);

		// Apply pushed routes
		i = 0;
		while (1) {
			i++;
			sprintf(buffer, "route_network_%d", i);
			network_env = getenv(buffer);
			sprintf(buffer, "route_netmask_%d", i);
			netmask_env = getenv(buffer);
			sprintf(buffer, "route_gateway_%d", i);
			gateway_env = getenv(buffer);
			sprintf(buffer, "route_metric_%d", i);
			metric_env = getenv(buffer);

			if (!network_env || !netmask_env || !gateway_env)
				break;

			if (_ovpn_env_ipv4(network_env, network_address, sizeof(network_address)) &&
			    _ovpn_env_ipv4(netmask_env, netmask_address, sizeof(netmask_address)) &&
			    _ovpn_env_ipv4(gateway_env, gateway_address, sizeof(gateway_address)) &&
			    (!metric_env || _ovpn_valid_route_metric(metric_env)) &&
			    snprintf(network_cidr, sizeof(network_cidr), "%s/%s", network_address,
			             netmask_address) < (int)sizeof(network_cidr)) {
				if (_ovpn_route_is_local(network_address, netmask_address,
				                         local_nets, local_masks, local_count)) {
					logmessage("openvpn-routing", "Rejecting pushed route %s for client %d: overlaps a local subnet",
					           network_cidr, unit);
					continue;
				}
				argc = 0;
				argv[argc++] = "/usr/sbin/ip";
				argv[argc++] = "route";
				argv[argc++] = "add";
				argv[argc++] = network_cidr;
				argv[argc++] = "via";
				argv[argc++] = gateway_address;
				argv[argc++] = "dev";
				argv[argc++] = dev_env;
				if (metric_env) {
					argv[argc++] = "metric";
					argv[argc++] = metric_env;
				}
				argv[argc++] = "table";
				argv[argc++] = table;
				argv[argc] = NULL;
				if (verb >= 3)
					logmessage("openvpn-routing", "Add pushed route for client %d", unit);
				_eval(argv, NULL, 0, NULL);
			}
		}

		// Handle traffic redirection
		rgw = nvram_pf_get_int(prefix, "rgw");

		if (rgw == OVPN_RGW_NONE) {
			argv[0] = "/usr/sbin/ip";
			argv[1] = "route";
			argv[2] = "del";
			argv[3] = "default";
			argv[4] = "table";
			argv[5] = table;
			argv[6] = NULL;
			_eval(argv, NULL, 0, NULL);
			if (verb >= 6)
				logmessage("openvpn-routing", "Remove default gateway for client %d table", unit);
		} else {
			// Force traffic to remote VPN server to go through local GW
			remote_env = getenv("trusted_ip");
			localgw = getenv("route_net_gateway");

			if (_ovpn_env_ipv4(remote_env, remote_address, sizeof(remote_address)) &&
			    _ovpn_env_ipv4(localgw, localgw_address, sizeof(localgw_address)) &&
			    snprintf(remote_cidr, sizeof(remote_cidr), "%s/32", remote_address) <
			    (int)sizeof(remote_cidr)) {
				argv[0] = "/usr/sbin/ip";
				argv[1] = "route";
				argv[2] = "add";
				argv[3] = remote_cidr;
				argv[4] = "via";
				argv[5] = localgw_address;
				argv[6] = "table";
				argv[7] = table;
				argv[8] = NULL;
				if (verb >= 6)
					logmessage("openvpn-routing", "Add route to remote endpoint for client %d", unit);
				_eval(argv, NULL, 0, NULL);
			} else {
				logmessage("openvpn-routing", "Invalid or missing remote IP or local gateway - cannot configure route");
			}

			// Use VPN as default gateway
			remotegw_env = getenv("route_vpn_gateway");
			if (_ovpn_env_ipv4(remotegw_env, vpn_gateway_address, sizeof(vpn_gateway_address))) {
				argv[0] = "/usr/sbin/ip";
				argv[1] = "route";
				argv[2] = "replace";
				argv[3] = "default";
				argv[4] = "via";
				argv[5] = vpn_gateway_address;
				argv[6] = "dev";
				argv[7] = dev_env;
				argv[8] = "table";
				argv[9] = table;
				argv[10] = NULL;
				if (verb >= 3)
					logmessage("openvpn-routing","Setting client %d routing table's default route through the tunnel", unit);
				_eval(argv, NULL, 0, NULL);
			} else {
				logmessage("openvpn-routing","WARNING: no VPN gateway provided, routing might not work properly!");
			}
		}

		ovpn_set_routing_rules(unit);
		_flush_routing_cache();
	} else if (dev_env) {
		logmessage("openvpn-routing", "Rejecting unexpected tunnel interface for client %d", unit);
	}	// end IF_TUN


	if (nvram_pf_get_int(prefix, "adns") == OVPN_DNSMODE_IGNORE)
		goto exit;

	// Parse foreign options
	i = 1;
	while (1) {
		sprintf(buffer, "foreign_option_%d", i++);
		option = getenv(buffer);
		if (!option)
			break;

		if (!strncmp(option, "dhcp-option WINS ", 17)) {
			if (inet_pton(AF_INET, &option[17], &network) != 1 ||
			    !inet_ntop(AF_INET, &network, address, sizeof(address))) {
				logmessage("openvpn", "Ignoring invalid WINS address from client %d", unit);
				continue;
			}

			if (!fp_conf) {
				sprintf(buffer, "%s/client.conf", dirname);
				if ((fp_conf = fopen(buffer, "w")) == NULL)
					goto exit;
			}
			fprintf(fp_conf, "dhcp-option=44,%s\n", address);

		} else if (!strncmp(option, "dhcp-option DNS ", 16)) {
			if (inet_pton(AF_INET, &option[16], &network) != 1 ||
			    !inet_ntop(AF_INET, &network, address, sizeof(address))) {
				logmessage("openvpn", "Ignoring invalid DNS address from client %d", unit);
				continue;
			}

			if (!fp_resolv) {
				sprintf(buffer, "%s/client.resolv", dirname);
				if ((fp_resolv = fopen(buffer, "w")) == NULL)
					goto exit;
			}
			fprintf(fp_resolv, "server=%s\n", address);

			// Any search domains for that server
			j = 1;
			while (1) {
				sprintf(buffer, "foreign_option_%d", j++);
				option2 = getenv(buffer);
				if (!option2)
					break;
				if (!strncmp(option2, "dhcp-option DOMAIN ", 19)) {
					fprintf(fp_resolv, "server=/%s/%s\n", &option2[19], address);
				}
			}
		}
	}
exit:
	if (fp_resolv) {
		fclose(fp_resolv);

		// Set exclusive DNS iptables
		if (((nvram_pf_get_int(prefix, "rgw") == OVPN_RGW_POLICY) || (nvram_pf_get_int(prefix, "rgw") == OVPN_RGW_ALL)) &&
		     (nvram_pf_get_int(prefix, "adns") == OVPN_DNSMODE_EXCLUSIVE)) {
			lock = file_lock(VPNROUTING_LOCK);
			ovpn_set_exclusive_dns(unit);
			// Refresh prerouting rules to ensure correct order
			ovpn_update_exclusive_dns_rules();
			file_unlock(lock);
		}
	}

	if (fp_conf)
		fclose(fp_conf);
}


// Remove all rules pointing to a specific client table
// If unit is 0, then remove rules targetting main (i.e. WAN)
void _clear_routing_rules(int unit) {
	FILE *fp;
	char buffer[128], buffer2[128], prio_str[16];
	unsigned int prio;
	int verb;
	char table[12], *lookup;
	char target_table[12];

	snprintf(buffer, sizeof (buffer), "vpn_client%d_verb", unit);
	verb = nvram_get_int(buffer);

	fp = popen("/usr/sbin/ip rule show", "r");
	if (fp) {
		if (unit == 0)
			strlcpy(target_table, "main", sizeof (target_table));
		else
			snprintf(target_table, sizeof (target_table), "ovpnc%d", unit);

		while (fgets(buffer2, sizeof(buffer2), fp) != NULL) {
			if (buffer2[strlen(buffer2)-1] == '\n')
				buffer2[strlen(buffer2)-1] = '\0';

			if (sscanf(buffer2, "%u", &prio) != 1)
				continue;

			// Only remove rules within our official range
			if ((prio < 10000) || (prio > (10209 + (OVPN_CLIENT_MAX * 200))))
				continue;

			if ((lookup = strstr(buffer2, "lookup")) == NULL)
				continue;

			if (sscanf(lookup, "lookup %11s", table) != 1)
				continue;
			if (strcmp(table, target_table))
				continue;

			snprintf(prio_str, sizeof(prio_str), "%u", prio);
			if (verb >= 6)
				logmessage("openvpn-routing", "Removed rule %u", prio);
			eval("/usr/sbin/ip", "rule", "del", "prio", prio_str);
		}
		pclose(fp);
	}
}

/*
	Rule priority allocations:

	10000-10009: clients set to OVPN_RGW_ALL

	10010-10209: WAN rules

	10210-10409: OVPN 1
	10510-10609: OVPN 2
	10710-10809: OVPN 3
	10910-11009: OVPN 4
	11100-11209: OVPN 5
*/

void ovpn_set_routing_rules(int unit) {
	char prefix[32], buffer[8000];
	int rgw, state, verb;

	if (unit < 1 || unit > OVPN_CLIENT_MAX)
		return;

	snprintf(prefix, sizeof(prefix), "vpn_client%d_", unit);
	verb = nvram_pf_get_int(prefix, "verb");
	rgw = nvram_pf_get_int(prefix, "rgw");

	_clear_routing_rules(unit);

	/* Refresh WAN rules */
	_clear_routing_rules(0);
	ovpn_get_policy_rules(0, buffer, sizeof (buffer));
	_write_routing_rules(0, buffer, verb);

	switch (rgw) {
		case OVPN_RGW_NONE:
		case OVPN_RGW_ALL:
			// Set client rules if running or currently connecting
			state = get_ovpn_status(OVPN_TYPE_CLIENT, unit);
			if (state == OVPN_STS_RUNNING || state == OVPN_STS_INIT) {
				snprintf(buffer, sizeof (buffer), "/usr/sbin/ip rule add table ovpnc%d priority %d", unit, 10000 + unit);
				system(buffer);
				if (verb >= 3)
					logmessage("openvpn-routing","Routing all traffic through ovpnc%d", unit);
			}
			break;

		case OVPN_RGW_POLICY:
			ovpn_get_policy_rules(unit, buffer, sizeof (buffer));
			_write_routing_rules(unit, buffer, verb);
			break;
	}
}


void _write_routing_rules(int unit, char *rules, int verb) {
	char *buffer_tmp, *buffer_tmp2, *rule;
	char buffer[128], table[16];
	int ruleprio, vpnprio, wanprio;
	char *enable, *desc, *target, *src, *dst;
	char srcstr[64], dststr[64];

	wanprio = 10010;
	vpnprio = 10010 + (200 * unit);

	buffer_tmp = buffer_tmp2 = strdup(rules);

	while (buffer_tmp && (rule = strsep(&buffer_tmp2, "<")) != NULL) {
		if((vstrsep(rule, ">", &enable, &desc, &src, &dst, &target)) != 5)
			 continue;

		if (!atoi(&enable[0]))
			continue;

		if (!*src && !*dst)
			continue;

		if (!strcmp(target,"WAN")) {
			strcpy(table, "main");
			ruleprio = wanprio++;
		}
		else if (!strncmp(target, "OVPN", 4)) {
			snprintf(table, sizeof (table), "ovpnc%d", unit);
			ruleprio = vpnprio++;
		}
		else
			continue;

		if (*src && strcmp(src, "0.0.0.0"))
			snprintf(srcstr, sizeof (srcstr), "from %s", src);
		else
			*srcstr = '\0';

		if (*dst && strcmp(dst, "0.0.0.0"))
			snprintf(dststr, sizeof (dststr), "to %s", dst);
		else
			*dststr = '\0';

		snprintf(buffer, sizeof (buffer), "/usr/sbin/ip rule add %s %s table %s priority %d",
				                                   srcstr, dststr, table, ruleprio);

		if (verb >= 3)
			logmessage("openvpn-routing","Routing %s from %s to %s through %s", desc, (*src ? src : "any"), (*dst ? dst : "any"), table);

		system(buffer);
	}
	free(buffer_tmp);
}


void ovpn_set_killswitch(int unit) {
	char buffer[64];

	snprintf(buffer, sizeof (buffer), "vpn_client%d_enforce", unit);
	if (nvram_get_int(buffer)) {
		snprintf(buffer, sizeof (buffer), "/usr/sbin/ip route del default table ovpnc%d", unit);
		system(buffer);
		snprintf(buffer, sizeof (buffer), "/usr/sbin/ip route add prohibit default table ovpnc%d", unit);
		logmessage("openvpn-routing", "Configured killswitch on VPN client %d", unit);
		system(buffer);
	}
}


void ovpn_reapply_routing_rules(void)
{
	int unit, lock;

	lock = file_lock(VPNROUTING_LOCK);
	if (lock < 0)
		return;
	for (unit = OVPN_CLIENT_MAX; unit > 0; unit--) {
		ovpn_set_routing_rules(unit);
		ovpn_set_killswitch(unit);
	}
	_flush_routing_cache();
	file_unlock(lock);
}


inline void _flush_routing_cache() {
	system("/usr/sbin/ip route flush cache");
}


void ovpn_set_exclusive_dns(int unit) {
	char rules[8000], wanrules[8000], buffer[64], buffer2[64], server[20], iface_match[8];
	char *nvp, *entry;
	char *src, *dst, *iface, *desc, *enable, *netptr;
	struct in_addr addr;
	int mask;
	char prefix[32];

	FILE *fp_resolv, *fp_dns;

	snprintf(buffer, sizeof (buffer), "/etc/openvpn/client%d/client.resolv", unit);
	fp_resolv = fopen(buffer, "r");
	snprintf(buffer, sizeof (buffer), "/etc/openvpn/client%d/dns.sh", unit);
	fp_dns = fopen(buffer, "w");

	if (!fp_resolv || !fp_dns) {
		if (fp_resolv)
			fclose(fp_resolv);
		if (fp_dns)
			fclose(fp_dns);
		return;
	}

	fprintf(fp_dns, "#!/bin/sh\n"
	                "/usr/sbin/iptables -t nat -N DNSVPN%d\n",
	                 unit);

	sprintf(prefix, "vpn_client%d_", unit);

	if (nvram_pf_get_int(prefix, "rgw") == OVPN_RGW_ALL) {
		// Iterate through servers
		while (fgets(buffer2, sizeof(buffer2), fp_resolv) != NULL) {
			if (sscanf(buffer2, "server=%16s", server) != 1)
				continue;

			if (!inet_aton(server, &addr))
				continue;

			fprintf(fp_dns, "/usr/sbin/iptables -t nat -A DNSVPN%d -j DNAT --to-destination %s\n", unit, server);
			logmessage("openvpn", "Forcing all to use DNS server %s (OpenVPN client %d is set to Exclusive DNS mode)", server, unit);
			// Only configure first server found, as others would never get used
			break;
		}
	} else if (nvram_pf_get_int(prefix, "rgw") == OVPN_RGW_POLICY) {
		ovpn_get_policy_rules(unit, rules, sizeof (rules));
		ovpn_get_policy_rules(0, wanrules, sizeof (wanrules));
		strlcat(rules, wanrules, sizeof (rules));

		nvp = rules;

		snprintf(iface_match, sizeof (iface_match), "OVPN%d", unit);

		while ((entry = strsep(&nvp, "<")) != NULL) {
			if (vstrsep(entry, ">", &enable, &desc, &src, &dst, &iface) != 5)
				continue;

			if (atoi(&enable[0]) == 0)
				continue;

			if (*src && !*dst) {
				strlcpy(buffer, src, sizeof(buffer));

				if ((netptr = strchr(buffer, '/'))) {
					*netptr = '\0';
					mask = atoi(&netptr[1]);
				} else {
					mask = 32;
				}

				if ((mask >= 0) &&
				    (mask <= 32) &&
				    (inet_aton(buffer, &addr))) {
					if (!strcmp(iface, iface_match)) {

						// Iterate through servers
						rewind(fp_resolv);
						while (fgets(buffer2, sizeof(buffer2), fp_resolv) != NULL) {
							if (sscanf(buffer2, "server=%16s", server) != 1)
								continue;

							if (!inet_aton(server, &addr))
								continue;

			                                fprintf(fp_dns, "/usr/sbin/iptables -t nat -A DNSVPN%d -s %s -j DNAT --to-destination %s\n", unit, src, server);
			                                logmessage("openvpn", "Forcing %s to use DNS server %s", src, server);
							// Only configure first server found, as others would never get used
							break;
						}
		                        } else if (!strcmp(iface, "WAN")) {
		                                fprintf(fp_dns, "/usr/sbin/iptables -t nat -I DNSVPN%d -s %s -j RETURN\n", unit, src);
		                                logmessage("openvpn", "Excluding %s from forced DNS routing", src);
		                        }
				}
			}
		}
	}

	fprintf(fp_dns, "/usr/sbin/iptables -t nat -I PREROUTING -p udp -m udp --dport 53 -j DNSVPN%d\n"
	                "/usr/sbin/iptables -t nat -I PREROUTING -p tcp -m tcp --dport 53 -j DNSVPN%d\n",
	                 unit, unit);

	fclose(fp_resolv);
	fclose(fp_dns);
	sprintf(buffer, "/etc/openvpn/client%d/dns.sh", unit);
	if (f_exists(buffer)) {
		chmod(buffer, 0755);
		eval(buffer);
	}
}


char *_safe_getenv(const char* name) {
	char *value;

	value = getenv(name);
	return (value ? value : "");
}


void _ovpn_run_event_script() {
	ovpn_if_t type;

	if (!strncmp(_safe_getenv("dev"),"tun", 3))
		type = OVPN_IF_TUN;
	else if (!strncmp(_safe_getenv("dev"),"tap", 3))
		type = OVPN_IF_TAP;
	else
		return;

	if (f_exists("/jffs/scripts/openvpn-event")) {
		if (nvram_get_int("jffs2_scripts") == 0) {
			logmessage("custom_script", "Found openvpn-event, but custom script execution is disabled!");
		} else {
			eval("/jffs/scripts/openvpn-event", _safe_getenv("dev"), (type == OVPN_IF_TUN ? _safe_getenv("tun_mtu") : _safe_getenv("tap_mtu")), _safe_getenv("link_mtu"),
			      _safe_getenv("ifconfig_local"), _safe_getenv("ifconfig_remote"), _safe_getenv("script_context"));
			logmessage("custom_script", "Running openvpn-event");
		}
	}
}

void ovpn_start_client(int unit) {
	char buffer[64], buffer2[64];
	ovpn_cconf_t *cconf;

	sprintf(buffer, "start_vpnclient%d", unit);
	if (getpid() != 1) {
		notify_rc(buffer);
		return;
	}

	if ( (pidof(&buffer[6])) >= 0 )
	{
		logmessage("openvpn", "OpenVPN client %d start attempt - already running.", unit);
		return;
	}

	update_ovpn_status(OVPN_TYPE_CLIENT, unit, OVPN_STS_INIT, OVPN_ERRNO_NONE);

	// Retrieve instance configuration
	cconf = ovpn_get_cconf(unit);

        // Setup directories and symlinks
	ovpn_setup_dirs(OVPN_TYPE_CLIENT, unit);

	// Setup interface
	if (ovpn_setup_iface(cconf->if_name, cconf->if_type, cconf->bridge)) {
		ovpn_stop_client(unit);
		free(cconf);
		return;
	}

	// Write config file
	ovpn_write_client_config(cconf, unit);

	// Write certificate and key files
	ovpn_write_client_keys(cconf, unit);

	// Run postconf custom script if it exists
	sprintf(buffer, "openvpnclient%d", unit);
	sprintf(buffer2, "/etc/openvpn/client%d/config.ovpn", unit);
	run_postconf(buffer, buffer2);

	// Setup firewall
	ovpn_setup_client_fw(cconf, unit);

	free(cconf);

        // Start the VPN client
	if (ovpn_run_instance(OVPN_TYPE_CLIENT, unit)) {
		logmessage("openvpn", "Starting OpenVPN client %d failed!", unit);
		ovpn_stop_client(unit);
		if (get_ovpn_status(OVPN_TYPE_CLIENT, unit) != OVPN_STS_ERROR)
			update_ovpn_status(OVPN_TYPE_CLIENT, unit, OVPN_STS_ERROR, OVPN_ERRNO_CONF);
	}
}


void ovpn_start_server(int unit) {
	char buffer[256], buffer2[8000];
	ovpn_sconf_t *sconf;

	sprintf(buffer, "start_vpnserver%d", unit);
	if (getpid() != 1) {
		notify_rc(buffer);
		return;
	}

	if ((pidof(&buffer[6])) >= 0) {
		logmessage("openvpn", "OpenVPN server %d start attempt - already running.", unit);
		return;
	}

	update_ovpn_status(OVPN_TYPE_SERVER, unit, OVPN_STS_INIT, OVPN_ERRNO_NONE);

	// Retrieve instance configuration
	sconf = ovpn_get_sconf(unit);

	if(is_intf_up(sconf->if_name) > 0 && sconf->if_type == OVPN_IF_TAP)
		eval("brctl", "delif", nvram_safe_get("lan_ifname"), sconf->if_name);

	// Setup directories and symlinks
	ovpn_setup_dirs(OVPN_TYPE_SERVER, unit);

	// Setup interface
        if (ovpn_setup_iface(sconf->if_name, sconf->if_type, 1)) {
		ovpn_stop_server(unit);
		free(sconf);
		return;
	}

	// Write config files
	ovpn_write_server_config(sconf, unit);

	// Write key/certs
	ovpn_write_server_keys(sconf, unit);

	// Format client file so Windows Notepad can edit it
	sprintf(buffer, "/etc/openvpn/server%d/client.ovpn", unit);
	eval("/usr/bin/unix2dos", buffer);

        // Setup firewall
        ovpn_setup_server_fw(sconf, unit);

	// Run postconf custom script on it if it exists
	sprintf(buffer, "openvpnserver%d", unit);
	sprintf(buffer2, "/etc/openvpn/server%d/config.ovpn", unit);
	run_postconf(buffer, buffer2);

	// Start the VPN server
	if (ovpn_run_instance(OVPN_TYPE_SERVER, unit)) {
		logmessage("openvpn", "Starting OpenVPN server %d failed!", unit);
		ovpn_stop_server(unit);
		update_ovpn_status(OVPN_TYPE_SERVER, unit, OVPN_STS_ERROR, OVPN_ERRNO_CONF);
		free(sconf);
		return;
	}

	if (sconf->auth_mode == OVPN_AUTH_STATIC)
		update_ovpn_status(OVPN_TYPE_SERVER, unit, OVPN_STS_RUNNING, OVPN_ERRNO_NONE);

	ovpn_setup_server_watchdog(sconf, unit);

	// Update running ovpn client tables
	if (sconf->if_type == OVPN_IF_TUN)
		update_client_routes(sconf->if_name, 1);

	free(sconf);
}


void ovpn_stop_client(int unit) {
	char buffer[64];

	sprintf(buffer, "stop_vpnclient%d", unit);
	if (getpid() != 1) {
		notify_rc(buffer);
		return;
	}

	sprintf(buffer, "vpnclient%d", unit);

	// Stop running client
	if (pidof(buffer) != -1)
		killall_tk_period_wait(buffer, 10);

	// Manual stop, so remove rules
	_clear_routing_rules(unit);

	// Clear routing table, also freeing from killswitch set by down handler
	snprintf(buffer, sizeof (buffer),"/usr/sbin/ip route flush table ovpnc%d", unit);
	logmessage("openvpn-routing", "Clearing routing table for VPN client %d", unit);
	system(buffer);

	ovpn_remove_iface(OVPN_TYPE_CLIENT, unit);

	// Remove firewall rules after VPN exit
	sprintf(buffer, "/etc/openvpn/client%d/fw.sh", unit);
	if (f_exists(buffer)) {
		if (!eval("sed", "-i", "s/-A/-D/g;s/-I/-D/g", buffer))
			eval(buffer);
	}

	// Delete all files for this client
	sprintf(buffer, "/etc/openvpn/client%d",unit);
	eval("rm", "-rf", buffer);
	sprintf(buffer, "/etc/openvpn/vpnclient%d",unit);
	eval("rm", "-rf", buffer);

	update_ovpn_status(OVPN_TYPE_CLIENT, unit, OVPN_STS_STOP, OVPN_ERRNO_NONE);

//	logmessage("openvpn", "OpenVPN client %d stopped.", unit);
}


void ovpn_stop_server(int unit) {
	char buffer[64];

	sprintf(buffer, "stop_vpnserver%d", unit);
	if (getpid() != 1) {
		notify_rc(buffer);
		return;
	}

	// Remove routes from running ovpn clients
	snprintf(buffer, sizeof(buffer), "vpn_server%d_if", unit);
	if (!strcmp(nvram_safe_get(buffer), "tun")) {
		snprintf(buffer, sizeof(buffer), "tun%d", OVPN_SERVER_BASEIF + unit);
		update_client_routes(buffer, 0);
	}

	// Remove watchdog
	sprintf(buffer, "CheckVPNServer%d", unit);
	eval("cru", "d", buffer);

	// Stop the VPN server
	sprintf(buffer, "vpnserver%d", unit);
	killall_tk_period_wait(buffer, 10);

	ovpn_remove_iface(OVPN_TYPE_SERVER, unit);

	// Remove firewall rules
	sprintf(buffer, "/etc/openvpn/server%d/fw.sh", unit);
	if (!eval("sed", "-i", "s/-A/-D/g;s/-I/-D/g", buffer))
		eval(buffer);

	// Delete all files for this server
	sprintf(buffer, "/etc/openvpn/server%d",unit);
	eval("rm", "-rf", buffer);
	sprintf(buffer, "/etc/openvpn/vpnserver%d",unit);
	eval("rm", "-rf", buffer);

	update_ovpn_status(OVPN_TYPE_SERVER, unit, OVPN_STS_STOP, OVPN_ERRNO_NONE);

//	logmessage("openvpn", "OpenVPN server %d stopped.", unit);
}


void ovpn_process_eas(int start) {
	char enabled[32], buffer2[32];
	char *ptr;
	int unit;

	// Process servers
	stop_ovpn_serverall();
	if (start)
		start_ovpn_serverall();

	// Process clients
	strlcpy(enabled, nvram_safe_get("vpn_clientx_eas"), sizeof(enabled));

	for (ptr = enabled; *ptr != '\0'; ptr++) {
		if (!isdigit(*ptr))
			continue;

		unit = atoi(ptr);

		// Update kill switch states for clients set to auto-start with WAN
		ovpn_set_routing_rules(unit);
		ovpn_set_killswitch(unit);

		if (unit > 0 && unit <= OVPN_CLIENT_MAX) {
			sprintf(buffer2, "vpnclient%d", unit);
			if (pidof(buffer2) >= 0)
				ovpn_stop_client(unit);

			if (start)
				ovpn_start_client(unit);
		}
	}
}

void start_ovpn_serverall() {
        char enabled[32];
        char *ptr;
        int unit;

	strlcpy(enabled, nvram_safe_get("vpn_serverx_start"), sizeof(enabled));

	for (ptr = enabled; *ptr != '\0'; ptr++) {
		if (!isdigit(*ptr))
			continue;

		unit = atoi(ptr);
		if (unit > 0 && unit <= OVPN_SERVER_MAX)
			ovpn_start_server(unit);
	}
}


void stop_ovpn_serverall() {
	char enabled[32], buffer[32];
	char *ptr;
	int unit;

	strlcpy(enabled, nvram_safe_get("vpn_serverx_start"), sizeof(enabled));

	for (ptr = enabled; *ptr != '\0'; ptr++) {
		if (!isdigit(*ptr))
			continue;

		unit = atoi(ptr);
		sprintf(buffer, "vpnserver%d", unit);
		if (pidof(buffer) >= 0)
			ovpn_stop_server(unit);
        }
}


/* Remove/add server routes from client routing tables */

void update_client_routes(char *server_iface, int addroute) {
	int unit;
	char buffer[32];

	for( unit = 1; unit <= OVPN_CLIENT_MAX; unit++ ) {
		sprintf(buffer, "vpnclient%d", unit);
		if ( pidof(buffer) >= 0 ) {
			if (addroute)
				_add_server_routes(server_iface, unit);
			else
				_del_server_routes(server_iface, unit);
		}
	}
}


/* Add / remove OpenVPN server routes from client tables */
/* Server-agnostic, could eventually be reused for other servers like WG/IPSEC */

void _add_server_routes(char *server_iface, int client_unit) {
	char buffer[64];
	FILE *fp_route;

	if (!server_iface || client_unit < 1 || client_unit > OVPN_CLIENT_MAX)
		return;
	fp_route = popen("/usr/sbin/ip route list table main", "r");

	if (fp_route) {
		_ovpn_apply_route_listing(fp_route, client_unit, "add", server_iface, 0, 0);
		pclose(fp_route);
	}
}


void _del_server_routes(char *server_iface, int client_unit) {
	char buffer[64];
	FILE *fp_route;

	if (!server_iface || client_unit < 1 || client_unit > OVPN_CLIENT_MAX)
		return;
	snprintf(buffer, sizeof(buffer), "/usr/sbin/ip route list table ovpnc%d", client_unit);
	fp_route = popen(buffer, "r");

	if (fp_route) {
		_ovpn_apply_route_listing(fp_route, client_unit, "del", server_iface, 0, 0);
		pclose(fp_route);
	}
}
