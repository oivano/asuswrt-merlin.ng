const assert = require('node:assert/strict');
const fs = require('node:fs');

const services = fs.readFileSync('release/src/router/rc/services.c', 'utf8');
const wan = fs.readFileSync('release/src/router/rc/wan.c', 'utf8');
assert(!services.includes('rc_ipsec_config_init();'),
    'do not start IPsec from start_services before WAN setup');
assert.equal((wan.match(/\n\s*rc_ipsec_wan_start\(\);/g) || []).length, 2,
    'initialize IPsec only after WAN readiness');
const ipsecSource = fs.readFileSync('release/src/router/rc/rc_ipsec.c', 'utf8');
assert.match(ipsecSource, /if\s*\(FALSE == ipsec_start_en && !clock_hold && conn_status != IPSEC_STOP\)/,
    'a stop event must not start charon when the local start flag is clear');
const wanStart = ipsecSource.slice(ipsecSource.indexOf('void rc_ipsec_wan_start(void)'));
assert.match(wanStart.slice(0, wanStart.indexOf('\n}\n')),
    /if \(!nvram_get_int\("ntp_ready"\) && !pids\("charon"\)\)[\s\S]*?return;[\s\S]*?rc_ipsec_config_init\(\);/,
    'initialize IPsec only once the clock is set (with a fallback)');
assert.match(fs.readFileSync('release/src/router/rc/ntpd.c', 'utf8'), /notify_rc\("ipsec_clock_set"\)/,
    'start deferred IPsec at the NTP sync');

const source = fs.readFileSync('release/src/router/strongswan/src/libcharon/plugins/kernel_netlink/kernel_netlink_net.c', 'utf8');
const deleteRoute = source.slice(source.indexOf('METHOD(kernel_net_t, del_route, status_t,'),
    source.indexOf('Initialize a list of local addresses.'));
assert.match(deleteRoute, /else\s*\{\s*status = manage_srcroute\(this, RTM_DELROUTE,[^;]*;\s*if \(status == NOT_FOUND\)\s*\{\s*status = SUCCESS;\s*\}\s*\}/,
    'deleting an already absent kernel route must succeed without hiding replacement errors');
const start = source.indexOf('static void process_rule(');
const end = source.indexOf('CALLBACK(receive_events', start);
assert(start >= 0 && end > start);
const handler = source.slice(start, end);
assert(handler.includes('hdr->nlmsg_len < NLMSG_LENGTH(sizeof(*msg))'));
assert(handler.includes('memcpy(&table, RTA_DATA(rta), sizeof(table))'));
assert(handler.includes('memcpy(&priority, RTA_DATA(rta), sizeof(priority))'));
assert(handler.includes('case FRA_PRIORITY:'));
assert(handler.includes('manage_rule(this, RTM_NEWRULE, msg->rtm_family,'));
assert(handler.includes('this->routing_table, this->routing_table_prio'));
assert(handler.includes('if (this->process_rules)'));
assert.equal((source.match(/this->process_rules \|\|\s*\(this->routing_table && this->install_routing_table_rule\)/g) || []).length, 2,
    'rule recovery must be subscribed and dispatched only when the automatic table rule is enabled');
const shutdown = source.slice(source.indexOf('METHOD(kernel_net_t, destroy, void,'),
    source.indexOf('kernel_netlink_net_t *kernel_netlink_net_create()'));
assert(shutdown.indexOf('DESTROY_IF(this->socket_events)') >= 0 &&
    shutdown.indexOf('DESTROY_IF(this->socket_events)') < shutdown.indexOf('manage_rule(this, RTM_DELRULE'),
    'stop recovery before intentionally removing rules during shutdown');
const ownership = handler.match(/if \((this->routing_table && table == this->routing_table)\)/);
const deletion = handler.match(/if \((this->install_routing_table_rule &&[\s\S]*?)\)\s*\{/);
assert(ownership && deletion, 'owned deletion recovery guard must exist');
function expression(value) {
    return value.replace(/this->/g, 'settings.').replace(/hdr->/g, 'event.')
        .replace(/msg->/g, 'event.');
}
const recover = new Function('settings', 'event', 'table', 'priority', 'have_priority',
    'const RTM_DELRULE = 33, AF_INET = 2, AF_INET6 = 10; return Boolean((' +
    expression(ownership[1]) + ') && (' + expression(deletion[1]) + '));');
const settings = { routing_table: 220, routing_table_prio: 220, install_routing_table_rule: true };
const removed = { nlmsg_type: 33, rtm_family: 2 };
assert(recover(settings, removed, 220, 220, true));
assert(recover(settings, { ...removed, rtm_family: 10 }, 220, 220, true));
assert(!recover(settings, { ...removed, nlmsg_type: 32 }, 220, 220, true));
assert(!recover(settings, removed, 254, 220, true));
assert(!recover(settings, removed, 220, 131, true));
assert(!recover(settings, removed, 220, 220, false));
assert(!recover(settings, { ...removed, rtm_family: 0 }, 220, 220, true));
assert(!recover({ routing_table: 0, routing_table_prio: 220 }, removed, 0, 220, true));
assert(recover({ routing_table: 1000, routing_table_prio: 300, install_routing_table_rule: true }, removed, 1000, 300, true));
assert(!recover({ routing_table: 220, routing_table_prio: 220, install_routing_table_rule: false }, removed, 220, 220, true));

const netlinkIpsec = fs.readFileSync('release/src/router/strongswan/src/libcharon/plugins/kernel_netlink/kernel_netlink_ipsec.c', 'utf8');
const udpDecap = netlinkIpsec.slice(netlinkIpsec.indexOf('METHOD(kernel_ipsec_t, enable_udp_decap'),
    netlinkIpsec.indexOf('CALLBACK(receive_link_events'));
assert.match(udpDecap, /UDP_ENCAP[\s\S]*?unable to set UDP_ENCAP[\s\S]*?return FALSE;/);
assert.match(udpDecap, /UDP_GRO[\s\S]*?if \(errno == ENOPROTOOPT\)\s*\{\s*return TRUE;\s*\}\s*DBG1\(DBG_KNL, "unable to set UDP_GRO:[\s\S]*?return FALSE;/);

const xfrmi = fs.readFileSync('release/src/router/strongswan/src/libcharon/plugins/kernel_netlink/kernel_netlink_xfrmi.c', 'utf8');
const probeAck = xfrmi.slice(xfrmi.indexOf('static status_t probe_send_ack('),
    xfrmi.indexOf('static bool create_xfrmi('));
assert.match(probeAck, /hdr->nlmsg_len < NLMSG_LENGTH\(sizeof\(\*err\)\)[\s\S]*?netlink_log_error\(hdr, NULL\);[\s\S]*?return FAILED;/);
assert.match(probeAck, /case -EOPNOTSUPP:\s*status = NOT_SUPPORTED;\s*break;/);
assert.match(probeAck, /default:\s*netlink_log_error\(hdr, NULL\);\s*status = err->error \? FAILED : SUCCESS;/);
assert.match(probeAck, /netlink request not acknowledged/);
assert.match(xfrmi, /probe \? probe_send_ack\(this->socket, hdr\)\s*:\s*this->socket->send_ack\(this->socket, hdr\)/);
assert.match(xfrmi, /create_xfrmi\(this, name, if_id, phys, mtu, FALSE\)/);
assert.match(xfrmi, /create_xfrmi\(this, name, if_id, NULL, 0, TRUE\)/);

function lookup(rules, destination) {
    if (rules.has(220) && destination !== 'peer') return 'ipsec0';
    return 'vlan4';
}
const rules = new Set([0, 220, 32766, 32767]);
assert.equal(lookup(rules, 'internet'), 'ipsec0');
for (const stage of ['boot', 'renewal']) {
    rules.delete(220);
    assert.equal(lookup(rules, 'internet'), 'vlan4', stage + ' reproduces bypass');
    if (recover(settings, removed, 220, 220, true)) rules.add(220);
    assert.equal(lookup(rules, 'internet'), 'ipsec0');
    assert.equal(lookup(rules, 'peer'), 'vlan4');
}
console.log('IPsec rule recovery: source-derived guards and boot/renewal policy model passed (not compiled C or hardware).');