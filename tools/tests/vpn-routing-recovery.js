#!/usr/bin/env node
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '../..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
const wan = read('release/src/router/rc/wan.c');
const wanduck = read('release/src/router/rc/wanduck.c');
const rc = read('release/src/router/rc/rc.c');
const vpnc = read('release/src/router/rc/vpnc.c');
const service = read('release/src/router/rc/services.c');
const openvpn = read('release/src/router/libovpn/openvpn_control.c');
const ipsec = read('release/src/router/rc/rc_ipsec.c');
const ping = read('release/src/router/busybox/networking/ping.c');

assert.match(wan, /add_multi_routes\(0, wan_unit\);[\s\S]*?stop_ovpn_eas\(\);\s*notify_rc\("start_vpnrouting"\);/);
assert.match(wan, /add_multi_routes\(1, -1\);\s*#ifdef RTCONFIG_OPENVPN\s*notify_rc\("start_vpnrouting"\);/);
assert.match(wanduck, /add_multi_routes\(0, -1\);\s*#ifdef RTCONFIG_OPENVPN\s*notify_rc\("start_vpnrouting"\);/);
assert.match(rc, /result = add_multi_routes\([\s\S]*?notify_rc\("start_vpnrouting"\);[\s\S]*?return result;/);
assert.match(vpnc, /add_multi_routes\(\);\s*#ifdef RTCONFIG_OPENVPN\s*notify_rc\("start_vpnrouting"\);/);

assert.match(openvpn, /void ovpn_client_route_up_handler\(\)\s*\{\s*ovpn_reapply_routing_rules\(\);/);
assert.match(openvpn, /void ovpn_reapply_routing_rules\(void\)[\s\S]*?file_lock\(VPNROUTING_LOCK\)[\s\S]*?ovpn_set_routing_rules\(unit\);\s*ovpn_set_killswitch\(unit\);/);
assert.match(service, /ovpn_set_routing_rules\(i\);\s*ovpn_set_killswitch\(i\);/);
assert.match(service, /rc_ipsec_reapply_director_rules\(\);/);

assert.match(ipsec, /void rc_ipsec_reapply_director_rules\(void\)[\s\S]*?state-%d[\s\S]*?rules-%d[\s\S]*?_ipsec_director_rules_set\(unit, rules, 1\)[\s\S]*?"pref", "102"/);
assert.match(ipsec, /static bool ipsec_init_done = FALSE;[\s\S]*?if \(conn_status != IPSEC_SET \|\| ipsec_init_done\)\s*pre_bitmap_en\[prof_count\] = cur_bitmap_en_p\[prof_count\];[\s\S]*?if \(conn_status == IPSEC_INIT\)\s*ipsec_init_done = TRUE;/);
const dnsRestart = ipsec.slice(ipsec.indexOf('static void _ipsec_restart_local_dns('), ipsec.indexOf('static void _ipsec_updown_net_net('));
assert.match(dnsRestart, /file_lock\("ipsec-dns"\)/);
assert.match(dnsRestart, /ipsec_state_open\(.*?, 1\)/);
assert.match(dnsRestart, /fork\(\)/);
assert.match(dnsRestart, /delay = 2;[\s\S]*?sleep\(delay\)/);
assert.match(dnsRestart, /dup2\(fd, STDOUT_FILENO\)/);
assert.match(dnsRestart, /file_lock\("ipsec-dns"\);[\s\S]*?unlink\(pending\) == 0;[\s\S]*?file_unlock\(lock\);[\s\S]*?nvram_get_int\("dnscrypt_enable"\)[\s\S]*?notify_rc_and_wait_2min\("restart_dnscrypt"\);/);
assert.match(dnsRestart, /pid < 0\)\s*goto restart_dns/);
assert.match(dnsRestart, /restart_dns:[\s\S]*?_eval\(argv, NULL, 0, &pid\)/);
assert.match(dnsRestart, /"service", "restart_dnscrypt"/);
const updown = ipsec.slice(ipsec.indexOf('static void _ipsec_updown_net_net('), ipsec.indexOf('int ipsec_updown_main('));
assert.strictEqual((updown.match(/if \(!v6\)\s*_ipsec_restart_local_dns\(peer_net\);/g) || []).length, 2);

function coalescedRestarts(events) {
	let pending = false;
	let restarts = 0;
	for (const event of events) {
		if (event === 'callback') pending = true;
		else if (event === 'timer' && pending) {
			pending = false;
			restarts++;
		}
	}
	return restarts;
}
assert.strictEqual(coalescedRestarts(['callback', 'callback', 'timer', 'timer']), 1);
assert.strictEqual(coalescedRestarts(['callback', 'timer', 'callback', 'timer']), 2);
assert.strictEqual(coalescedRestarts(['callback', 'callback', 'timer', 'callback', 'timer', 'timer']), 2);
const probe = wanduck.slice(wanduck.indexOf('int do_ping_detect('), wanduck.indexOf('static int wanduck_ping_detect('));
assert.match(probe, /get_wan_ifname\(wan_unit\)/);
assert.match(probe, /getaddrinfo\(/);
assert.match(probe, /_getifaddr\(wan_ifname,\s*[^,]+,\s*0,/);
assert.match(probe, /-I '%s' -I '%s'/);
assert.match(ping, /#define OPT_STRING "[^"\n]*I:\*/);
assert.match(ping, /llist_t \*interfaces = NULL/);
assert.match(ping, /while \(interfaces\)/);
assert.match(ping, /if_nametoindex\(interface\)/);
assert.match(ping, /source_lsa = xdotted2sockaddr\(interface, 0\)/);
assert.match(ping, /if \(str_I && setsockopt_bindtodevice\(pingsock, str_I\) != 0\)\s*exit\(EXIT_FAILURE\)/);
assert.match(probe, /if \(!found\)\s*return 0/);
assert.match(probe, /strspn\(wan_ifname,[\s\S]*?!= strlen\(wan_ifname\)\)\s*return 0/);
assert.match(probe, /getaddrinfo\(target, NULL, &hints, &results\) != 0\)\s*return 0/);
assert.match(ping, /if \(source_lsa && source_lsa->u.sa.sa_family != lsa->u.sa.sa_family\)\s*\{\s*if \(str_I\)\s*bb_simple_error_msg_and_die/);

function selectProbe(interfaceName, addresses, answers) {
	if (!interfaceName || interfaceName.length >= 16 || !/^[a-zA-Z0-9_.:-]+$/.test(interfaceName)) return null;
	for (const answer of answers) {
		const source = addresses[answer.family];
		if (source) return { interfaceName, source, target: answer.address };
	}
	return null;
}

const ipv4 = { family: 4, address: '1.1.1.1' };
const ipv6 = { family: 6, address: '2001:4860:4860::8888' };
assert.deepStrictEqual(selectProbe('vlan4', { 4: '10.0.0.51' }, [ipv4]),
	{ interfaceName: 'vlan4', source: '10.0.0.51', target: '1.1.1.1' });
assert.deepStrictEqual(selectProbe('ppp0', { 4: '198.51.100.10' }, [ipv6, ipv4]),
	{ interfaceName: 'ppp0', source: '198.51.100.10', target: '1.1.1.1' });
assert.deepStrictEqual(selectProbe('ppp0', { 6: '2001:db8::1' }, [ipv6]),
	{ interfaceName: 'ppp0', source: '2001:db8::1', target: ipv6.address });
assert.strictEqual(selectProbe('vlan4', {}, [ipv4]), null);
assert.strictEqual(selectProbe('vlan4', { 4: '10.0.0.51' }, [ipv6]), null);
assert.strictEqual(selectProbe("vlan4';true", { 4: '10.0.0.51' }, [ipv4]), null);
assert.strictEqual(selectProbe('vlan4', { 4: '10.0.0.51' }, []), null);
console.log('VPN routing recovery contracts passed');