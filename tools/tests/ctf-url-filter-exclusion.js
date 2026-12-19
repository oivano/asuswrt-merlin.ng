const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const firewall = fs.readFileSync(path.join(root, 'release/src/router/rc/firewall.c'), 'utf8');
const blocks = [...firewall.matchAll(/\/\* Keep filtered TCP connections out of CTF\. \*\/([\s\S]*?)\/\* mark VTS loopback connections \*\//g)];

assert.equal(blocks.length, 2, 'single-WAN and dual-WAN firewall generators both exclude filtered flows');
for (const [, block] of blocks) {
    assert.match(block, /if \(nvram_match\("url_enable_x", "1"\) \|\| nvram_match\("keyword_enable_x", "1"\)\)/,
        'exclusion is enabled whenever either content filter is active');
    assert.match(block, /eval\("iptables", "-t", "mangle", "-A", "FORWARD",\s*"-p", "tcp",\s*"-m", "state", "--state", "NEW", "-j", "MARK", "--set-mark", "0x01\/0x7"\)/,
        'IPv4 marks all new TCP destinations, not only port 80');
    assert.doesNotMatch(block, /"--dport", "80"/,
        'the content-filter exclusion has no IPv4 destination-port restriction');
    assert.match(block, /if \(ipv6_enabled\(\)\)\s*eval\("ip6tables", "-t", "mangle", "-A", "FORWARD",\s*"-p", "tcp",\s*"-m", "state", "--state", "NEW", "-j", "MARK", "--set-mark", "0x01\/0x7"\)/,
        'IPv6 marks all new TCP flows when IPv6 is enabled');
}

console.log('PASS: URL/keyword-filtered IPv4 and IPv6 TCP flows are excluded from CTF (source contracts only)');