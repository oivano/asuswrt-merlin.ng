const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const firewall = read('release/src/router/rc/firewall.c');
const ipsec = read('release/src/router/rc/rc_ipsec.c');
const header = read('release/src/router/rc/rc_ipsec.h');
const service = read('release/src/router/rc/services.c');
const updown = read('release/src/router/strongswan/src/_updown/_updown.in');

function body(source, signature) {
    const start = source.indexOf(signature);
    assert(start >= 0, signature);
    const end = source.indexOf('\n}\n', start);
    assert(end > start, signature);
    return source.slice(start, end);
}

const pools = body(ipsec, 'int ipsec_firewall_server_pools(');
assert.match(pools, /pre_ipsec_prof_set\(\)/);
assert.match(pools, /prof\[PROF_SVR\]\[i\]/);
assert.match(pools, /ipsec_conn_en != IPSEC_CONN_EN_DOWN/);
assert.match(pools, /vpn_type == VPN_TYPE_HOST_NET/);
assert.match(pools, /ipsec_ipv4_prefix_valid\(profile->virtual_subnet\)/);
assert.match(pools, /ipsec_server_ikev1_enable[\s\S]*?"10\.2\.1\.0\/24"/);
assert.match(header, /MAX_IPSEC_SERVER_POOLS \(MAX_PROF_NUM \+ 1\)/);
assert.match(body(ipsec, 'void rc_ipsec_psk_xauth_rw_init('), /rightsourceip=10\.2\.1\.0\/24/);
assert.match(body(ipsec, 'void rc_ipsec_topology_set()\n{'), /IPSEC_CONN_EN_DOWN != prof\[prof_count\]\[i\]\.ipsec_conn_en/);

const local = body(ipsec, 'void ipsec_conf_local_set(');
assert.match(local, /VPN_TYPE_HOST_NET != prof\[prof_type\]\[prof_idx\]\.vpn_type\s*&&[\s\S]*?traversal == 1\)\)\) \? "yes" : "no"/);
assert.match(updown, /iptables:iptables/);
assert.match(read('release/src/router/strongswan/src/libcharon/plugins/kernel_libipsec/kernel_libipsec_plugin.c'), /tun_device_create\("ipsec%d"\)/);

const writer = body(firewall, 'static void write_ipsec_server_client_rules(');
assert.match(body(firewall, 'static int ipsec_server_firewall_enabled('), /ipsec_server_enable[\s\S]*ipsec_ig_enable/);
assert.match(writer, /!ipsec_server_firewall_enabled\(\)/);
assert.match(writer, /nvram_match\("ipsec_block_intranet", "1"\)/);
assert.match(writer, /"-m policy --dir in --pol ipsec", "-i ipsec\+"/);
assert.match(writer, /inet_pton\(AF_INET, nvram_safe_get\("lan_netmask"\)/);
assert.match(writer, /mask\.s_addr && !\(hostmask & \(hostmask \+ 1\)\)/);

for (const name of ['filter_setting', 'filter_setting2', 'start_default_filter']) {
    const generator = body(firewall, `\n${name}(`);
    const call = generator.indexOf('write_ipsec_server_client_rules(fp);');
    assert(call >= 0, `${name}: server policy is emitted`);
    assert(call < generator.indexOf('--state RELATED,ESTABLISHED') ||
           call < generator.indexOf('--state ESTABLISHED,RELATED'), `${name}: before established accepts`);
    const generic = generator.indexOf('-m policy --dir in --pol ipsec -j %s');
    if (generic >= 0) assert(call < generic, `${name}: before generic IPsec accept`);
    if (name !== 'start_default_filter') {
        assert(generator.indexOf('-A FORWARD -d 169.254.0.1/32 -j DROP') < call,
            `${name}: DSL management protection comes first`);
    }
    assert(generator.indexOf('write_guest_hairpin_drop_rule(') < call,
        `${name}: guest forwarding protection comes first`);
}
assert.match(service, /strcmp\(script, "ipsec_start"\)[\s\S]*?rc_ipsec_set\(IPSEC_START,PROF_SVR\);\s*start_firewall\(/);
assert.match(service, /strcmp\(script, "ipsec_stop"\)[\s\S]*?rc_ipsec_set\(IPSEC_STOP,PROF_SVR\);\s*start_firewall\(/);
const fallback = body(firewall, 'static int apply_filter_fallback(');
assert(fallback.indexOf('write_ipsec_server_client_rules(fp)') < fallback.indexOf('--state RELATED,ESTABLISHED'));
assert.match(fallback, /input_policy \|= eval\(iptables, "-A", "INPUT", "-m", "policy", "--dir", "in", "--pol", "ipsec", "-j", "DROP"\)/);
assert.match(fallback, /forward_policy \|= eval\(iptables, "-A", "FORWARD", "-i", "ipsec\+", "-j", "DROP"\)/);

const formatStrings = [...writer.matchAll(/fprintf\(fp, "(-A (?:INPUT|FORWARD)[^"]+)\\n"/g)].map(match => match[1]);
assert.deepEqual(formatStrings, [
    '-A INPUT -s %s %s -p udp --dport 53 -j ACCEPT',
    '-A INPUT -s %s %s -p tcp --dport 53 -j ACCEPT',
    '-A INPUT -s %s %s -j DROP',
    '-A FORWARD -s %s %s -o br+ -j DROP',
    '-A FORWARD -s %s %s -d %s/%s -j DROP',
    '-A INPUT -s %s %s -j ACCEPT',
    '-A FORWARD -s %s %s -j ACCEPT'
]);

function ipNumber(address) {
    return address.split('.').reduce((value, octet) => ((value << 8) | Number(octet)) >>> 0, 0);
}
function inNetwork(address, network, bits) {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipNumber(address) & mask) === (ipNumber(network) & mask);
}
function matchesRule(rule, packet) {
    const parts = rule.split(' ');
    const arg = option => parts[parts.indexOf(option) + 1];
    if (parts[1] !== packet.chain || !inNetwork(packet.source, '10.10.10.0', 24)) return false;
    if (rule.includes('-m policy') ? !packet.policy : packet.input !== 'ipsec0') return false;
    if (parts.includes('-p') && arg('-p') !== packet.protocol) return false;
    if (parts.includes('--dport') && Number(arg('--dport')) !== packet.port) return false;
    if (parts.includes('-o') && !packet.output.startsWith('br')) return false;
    if (parts.includes('-d') && !inNetwork(packet.destination, '192.168.1.0', 24)) return false;
    return true;
}
function rules(restricted) {
    const templates = restricted ? [...formatStrings.slice(0, 5), formatStrings[6]] : formatStrings.slice(5);
    return ['-m policy --dir in --pol ipsec', '-i ipsec+'].flatMap(match => templates.map(template => {
        let index = 0;
        const values = ['10.10.10.0/24', match, '192.168.1.1', '255.255.255.0'];
        return template.replace(/%s/g, () => values[index++]);
    }));
}
function verdict(packet, restricted, includeRules = true) {
    const rule = includeRules && rules(restricted).find(entry => matchesRule(entry, packet));
    return rule ? rule.split(' ').at(-1) : 'OTHER';
}
for (const backend of [{policy: true, input: 'vlan4'}, {policy: false, input: 'ipsec0'}]) {
    const client = {source: '10.10.10.7', destination: '192.168.1.1', protocol: 'tcp', port: 80, ...backend};
    assert.equal(verdict({...client, chain: 'INPUT'}, true), 'DROP');
    assert.equal(verdict({...client, chain: 'INPUT'}, false), 'ACCEPT');
    for (const protocol of ['udp', 'tcp'])
        assert.equal(verdict({...client, chain: 'INPUT', protocol, port: 53}, true), 'ACCEPT');
    assert.equal(verdict({...client, chain: 'FORWARD', output: 'br0', destination: '192.168.1.20'}, true), 'DROP');
    assert.equal(verdict({...client, chain: 'FORWARD', output: 'br1', destination: '192.168.2.20'}, true), 'DROP');
    assert.equal(verdict({...client, chain: 'FORWARD', output: 'vlan4', destination: '192.168.1.20'}, true), 'DROP');
    assert.equal(verdict({...client, chain: 'FORWARD', output: 'vlan4', destination: '1.1.1.1'}, true), 'ACCEPT');
    assert.equal(verdict({...client, chain: 'FORWARD', output: 'br0'}, false), 'ACCEPT');
    assert.equal(verdict({...client, chain: 'INPUT'}, true, false), 'OTHER', 'negative control');
    assert.equal(verdict({...client, source: '172.16.0.5', chain: 'INPUT'}, true), 'OTHER');
    assert.equal(verdict({...client, policy: false, input: 'vlan4', chain: 'INPUT'}, true), 'OTHER');
}
console.log('PASS: IPsec server pool and firewall source/rule models (not compiled C or live firewall).');