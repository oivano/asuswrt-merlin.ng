const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src/router/frr-8.1/bgpd/bgp_open.c'), 'utf8');
const start = source.indexOf('static int bgp_capability_hostname(');
const end = source.indexOf('\nstatic ', start + 1);
const parser = source.slice(start, end);
const guard = parser.indexOf('stream_get_getp(s) >= end || STREAM_READABLE(s) < 1');
const read = parser.indexOf('len = stream_getc(s);');

assert(start >= 0 && end > start && guard >= 0 && read > guard);
assert.match(parser.slice(guard, read), /return -1;/);
assert.match(parser, /if \(stream_get_getp\(s\) \+ len > end\)/);

function canReadLength(capabilityRemaining, streamRemaining) {
    return capabilityRemaining >= 1 && streamRemaining >= 1;
}

for (const [capabilityRemaining, streamRemaining] of [[0, 0], [0, 1], [1, 0]])
    assert.equal(canReadLength(capabilityRemaining, streamRemaining), false);
assert.equal(canReadLength(1, 1), true);

console.log('PASS: FQDN capability length byte requires actual stream data and capability space');