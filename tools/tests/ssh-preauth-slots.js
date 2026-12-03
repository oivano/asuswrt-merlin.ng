const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const listener = read('release/src/router/dropbear/src/svr-main.c');
const session = read('release/src/router/dropbear/src/common-session.c');
const options = read('release/src/router/dropbear/localoptions.h');
const firewall = read('release/src/router/rc/firewall.c');
const config = read('release/src-rt-6.x.4708/linux/linux-2.6/config_base.6a');

const sourceBudgetStart = listener.indexOf('static int ssh_source_allowed(');
const sourceBudgetEnd = listener.indexOf('\nstatic void main_noinetd(', sourceBudgetStart);
const sourceBudget = listener.slice(sourceBudgetStart, sourceBudgetEnd);
assert.match(sourceBudget, /if \(!budget\) \{\s*return 1;/,
    'source-table exhaustion must not lock out SSH clients');

assert.match(options, /^#define AUTH_TIMEOUT 30$/m);
assert.match(options, /^#define MAX_UNAUTH_CLIENTS 30$/m);
assert.match(options, /^#define MAX_UNAUTH_PER_IP 3$/m);
assert.match(session, /elapsed\(now, ses\.connect_time\) >= AUTH_TIMEOUT/);
assert.match(session, /update_timeout\(AUTH_TIMEOUT, now, ses\.connect_time, &timeout\)/);
assert.match(session, /ident_readln\([\s\S]*?select\([\s\S]*?checktimeouts\(\)/);
assert.match(session, /session_loop\([\s\S]*?select\([\s\S]*?checktimeouts\(\)/);

const keyHelper = listener.match(/static int ssh_source_key\([\s\S]*?\n\}/)[0];
assert.match(keyHelper, /addr->ss_family == AF_INET/);
assert.match(keyHelper, /#ifdef AF_INET6/);
assert.match(keyHelper, /IN6_IS_ADDR_V4MAPPED\(&prefix\)/);
assert.match(keyHelper, /inet_ntop\(AF_INET, &prefix\.s6_addr\[12\]/);
assert.match(keyHelper, /memset\(&prefix\.s6_addr\[prefix_bytes\], 0, 16 - prefix_bytes\)/);
assert.match(keyHelper, /inet_ntop\(AF_INET6, &prefix/);
assert.match(listener, /trusted = ssh_source_trusted\(&remoteaddr\);/);
assert.match(listener, /ssh_source_key\(&remoteaddr, source_key, sizeof\(source_key\), trusted \? 16 : 8\)/);
assert.match(listener, /ssh_source_key\(&remoteaddr, prefix_key, sizeof\(prefix_key\), 6\)/);
assert.match(listener, /^#define SSH_TRUSTED_RESERVE 10$/m);
assert.match(listener, /^#define SSH_PREFIX_UNAUTH 6$/m);
assert.match(listener, /!trusted && \(num_unauthed_untrusted >= MAX_UNAUTH_CLIENTS - SSH_TRUSTED_RESERVE\s*\|\| num_unauthed_for_prefix >= SSH_PREFIX_UNAUTH\)/);
const trustHelper = listener.match(/static int ssh_source_trusted\([\s\S]*?\n\}/)[0];
assert.match(trustHelper, /IN6_IS_ADDR_V4MAPPED/);
assert.match(trustHelper, /IN6_IS_ADDR_LOOPBACK/);
assert.match(trustHelper, /peer\[0\] == 127/);
assert.match(trustHelper, /nvram_safe_get\("lan_ifname"\)/);
assert.match(trustHelper, /linklocal && \(!scope \|\| scope != if_nametoindex\(lan_ifname\)\)/);
assert.match(trustHelper, /freeifaddrs\(ifs\)/);
assert.match(listener, /strcmp\(source_key, preauth_addrs\[j\]\)/);
assert.match(listener, /ssh_source_allowed\(source_key, monotonic_now\(\)\)/);
assert.match(listener, /preauth_addrs\[conn_idx\] = m_strdup\(source_key\)/);
assert.match(listener, /Child connection from \[%s\]:%s", remote_host/);

function keyModel(address) {
    if (net.isIP(address) === 4) return address;
    assert.equal(net.isIP(address), 6);
    const canonical = new URL(`http://[${address}]/`).hostname.slice(1, -1);
    const pieces = canonical.split('::');
    const left = pieces[0] ? pieces[0].split(':') : [];
    const right = pieces[1] ? pieces[1].split(':') : [];
    const words = pieces.length === 2
        ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]
        : left;
    const bytes = words.flatMap(word => {
        const value = parseInt(word, 16);
        return [value >> 8, value & 255];
    });
    if (bytes.slice(0, 10).every(byte => byte === 0) && bytes[10] === 255 && bytes[11] === 255)
        return bytes.slice(12).join('.');
    return bytes.slice(0, 8).join(':');
}

assert.equal(keyModel('::ffff:192.0.2.1'), keyModel('192.0.2.1'));
assert.equal(keyModel('2001:db8:1234:5678::1'), keyModel('2001:db8:1234:5678:ffff::2'));
assert.notEqual(keyModel('2001:db8:1234:5678::1'), keyModel('2001:db8:1234:5679::1'));
assert.notEqual(keyModel('192.0.2.1'), keyModel('192.0.2.2'));
const peers = Array.from({ length: 30 }, (_, index) => `2001:db8:1234:5678::${(index + 1).toString(16)}`);
const admitted = new Map();
for (const peer of peers) {
    const key = keyModel(peer);
    if ((admitted.get(key) || 0) < 3) admitted.set(key, (admitted.get(key) || 0) + 1);
}
assert.equal([...admitted.values()].reduce((sum, count) => sum + count, 0), 3);
const pool = [];
function admit(peer, now) {
    for (let index = pool.length - 1; index >= 0; index--) {
        if (now - pool[index].connected >= 30) pool.splice(index, 1);
    }
    const key = keyModel(peer);
    if (pool.length >= 30 || pool.filter(entry => entry.key === key).length >= 3) return false;
    pool.push({ key, connected: now });
    return true;
}
for (let index = 1; index <= 30; index++) assert.equal(admit(`192.0.2.${index}`, 0), true);
assert.equal(admit('198.51.100.1', 29), false);
assert.equal(admit('198.51.100.1', 30), true);

assert.match(config, /^CONFIG_NETFILTER_XT_MATCH_CONNLIMIT=y$/m);
assert.match(config, /^CONFIG_NETFILTER_XT_MATCH_HASHLIMIT=m$/m);
assert.match(config, /^CONFIG_NETFILTER_XT_MATCH_RECENT=y$/m);
const helper = firewall.match(/static void write_ssh_wan_limits\([\s\S]*?\n\}/)[0];
assert.match(helper, /nvram_get_int\("sshd_enable"\) != 1/);
assert.match(helper, /ipv6 \? 64 : 32/);
assert.match(helper, /:SSH_REMOTE_LIMIT - \[0:0\]/);
assert.match(helper, /-A INPUT -p tcp --dport %d -m state --state NEW -j SSH_REMOTE_LIMIT/);
assert.match(helper, /if \(lan_if && \*lan_if\)/);
assert.match(helper, /-A SSH_REMOTE_LIMIT -i %s -j RETURN/);
assert.match(helper, /-A SSH_REMOTE_LIMIT -i lo -j RETURN/);
assert.match(helper, /-A SSH_REMOTE_LIMIT -m connlimit --connlimit-above 3 --connlimit-mask %d -j DROP/);
assert.match(helper, /if \(xt_match_available\("xt_hashlimit"\)\)/);
assert.match(helper, /-m hashlimit --hashlimit-above 6\/min --hashlimit-burst 5/);
assert.match(helper, /--hashlimit-mode srcip --hashlimit-srcmask %d --hashlimit-name ssh_wan%d -j DROP/);
assert.match(helper, /-A SSH_REMOTE_LIMIT -m recent --name ssh_wan%d --update --seconds 60 --hitcount 7 -j DROP/);
assert.match(helper, /-A SSH_REMOTE_LIMIT -m recent --name ssh_wan%d --set/);
assert.equal((helper.match(/-m connlimit --connlimit-above/g) || []).length, 1);
const chainRules = [...helper.matchAll(/"(-A (?:INPUT|SSH_REMOTE_LIMIT)[^"\\]*)\\n"/g)].map(match => match[1]);
assert.equal(chainRules.length, 6);
assert.ok(chainRules[0].includes('-j SSH_REMOTE_LIMIT'));
assert.ok(chainRules[1].includes('-i %s -j RETURN'));
assert.ok(chainRules[2].includes('-i lo -j RETURN'));
assert.ok(chainRules[3].includes('-m connlimit'));
assert.ok(chainRules[4].includes('--update --seconds 60 --hitcount 7'));
assert.ok(chainRules[5].includes('--set'));
function connectionModel(interfaces, lanInterface) {
    let remoteConnections = 0;
    return interfaces.map(iface => {
        if (iface === lanInterface || iface === 'lo') return true;
        remoteConnections++;
        return remoteConnections <= 3;
    });
}
assert.deepEqual(connectionModel(['wan0', 'wan1', 'v6tun0', 'wan1'], 'br0'), [true, true, true, false]);
assert.deepEqual(connectionModel(['br0', 'lo', 'wan0', 'wan0', 'wan1', 'wan1'], 'br0'), [true, true, true, true, true, false]);
assert.deepEqual(connectionModel(['wan0', 'wan0', 'wan0', 'wan0', 'lo'], ''), [true, true, true, false, true]);
for (const name of ['filter_setting', 'filter_setting2']) {
    const start = firewall.indexOf(`\n${name}(`);
    const body = firewall.slice(start, firewall.indexOf('write_access_restriction(fp, fp_ipv6);', start));
    assert.ok(start >= 0 && body.includes('write_ssh_wan_limits(fp, lan_if, 0)'));
    assert.equal((body.match(/write_ssh_wan_limits\(fp, lan_if, 0\)/g) || []).length, 1);
    assert.match(body, /ipv6_enabled\(\) && nvram_match\("ipv6_fw_enable", "1"\)/);
    assert.match(body, /write_ssh_wan_limits\(fp_ipv6, lan_if, 1\)/);
}
console.log('SSH pre-auth timeout, source grouping and WAN rule contracts passed (models only; no compiled C or firewall execution).');