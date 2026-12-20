const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const common = fs.readFileSync(path.join(root, 'release/src/router/rc/common.c'), 'utf8');
const firewall = fs.readFileSync(path.join(root, 'release/src/router/rc/firewall.c'), 'utf8');
const defaults = fs.readFileSync(path.join(root, 'release/src/router/shared/defaults.c'), 'utf8');

assert.match(defaults, /\{ "ct_expect_max", "4096", CKN_STR4,/,
    'DSL-AC68U uses a sized expectation-table default');

const setup = common.slice(common.indexOf('void setup_conntrack(void)'),
    common.indexOf('#if 0', common.indexOf('void setup_conntrack(void)')));
assert.match(setup, /nvram_safe_get\("ct_expect_max"\)/,
    'setup_conntrack reads the configurable expectation cap');
assert.match(setup, /if \(i >= 1\)/,
    'positive overrides are written to procfs');
assert.match(setup, /f_read_string\("\/proc\/sys\/net\/netfilter\/nf_conntrack_expect_max"/,
    'a missing/invalid override falls back to the kernel value');

const helper = firewall.match(/static void write_helper_source_limits\(FILE \*fp\)[\s\S]*?\n\}/)[0];
assert.match(helper, /nvram_safe_get\("fw_lan_helper_connlimit"\)/);
assert.match(helper, /: 8/);
assert.match(defaults, /\{ "fw_lan_helper_connlimit", "8", CKN_STR8,/,
    'the helper flow limit has an NVRAM default');
assert.match(helper, /--connlimit-mask 32/);
assert.match(helper, /--dport 69/, 'TFTP is bounded');
assert.match(helper, /--dport 21/, 'FTP is bounded');
assert.match(helper, /--dport 1723/, 'PPTP is bounded');
assert.match(helper, /--dport 5060/, 'SIP is bounded');
assert.match(helper, /--dport 1719/, 'H.323 RAS is bounded');
assert.match(helper, /--dport 1720/, 'H.323 call signaling is bounded');
assert.match(helper, /--dport 554/, 'RTSP is bounded');
assert.match(helper, /-A INPUT -i br\+ -p udp --dport 69/,
    'router-bound TFTP traffic is bounded');
assert.equal((firewall.match(/write_helper_source_limits\(fp\);/g) || []).length, 3,
    'boot-time, single-WAN and dual-WAN rule sets apply helper limits');

const helper6 = firewall.match(/static void write_helper_source_limits6\(FILE \*fp\)[\s\S]*?\n\}/)[0];
assert.match(helper6, /nvram_safe_get\("fw_lan_helper_connlimit"\)/);
assert.match(helper6, /\*value \? atoi\(value\) : 8/);
assert.match(helper6, /if \(limit <= 0\)\s*return;/);
const ipv6Rules = [...helper6.matchAll(/fprintf\(fp, "(-A [^"\\]+)\\n", limit\);/g)]
    .map(match => match[1]);
assert.deepEqual(ipv6Rules, [
    ['FORWARD', 'udp', 69],
    ['INPUT', 'udp', 69],
    ['FORWARD', 'tcp', 21],
    ['FORWARD', 'udp', 5060],
    ['FORWARD', 'tcp', 5060],
].map(([chain, protocol, port]) =>
    `-A ${chain} -i br+ -p ${protocol} --dport ${port} -m state --state NEW -m connlimit --connlimit-above %d --connlimit-mask 64 -j DROP`));

const default6 = firewall.slice(firewall.indexOf('fopen(FIREWALL_RULES("filter_ipv6.default")'),
    firewall.indexOf('restore_filter_rules(FIREWALL_RULES("filter_ipv6.default")'));
assert.match(default6, /--state INVALID[^\n]*\n\s*write_helper_source_limits6\(fp\);/);
assert.ok(default6.indexOf('write_helper_source_limits6(fp);') < default6.indexOf('write_access_restriction_ipv6(fp);'));
assert.equal((firewall.match(/write_helper_source_limits6\(fp_ipv6\);/g) || []).length, 2);
assert.equal((firewall.match(/write_helper_source_limits6\(fp_ipv6\);\s*write_guest_hairpin_drop_rule\(fp_ipv6/g) || []).length, 2,
    'single-WAN and dual-WAN limits precede IPv6 LAN accept rules');

console.log('PASS: expectation cap default and per-source helper flow limits (source contracts only)');
