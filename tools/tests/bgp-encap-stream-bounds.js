const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src/router/frr-8.1/bgpd/bgp_attr.c'), 'utf8');
const parser = source.slice(source.indexOf('bgp_attr_encap('),
    source.indexOf('/* SRv6 Service Data'));

assert.match(parser,
    /while \(length >= 4 && STREAM_READABLE\(BGP_INPUT\(peer\)\) >= 4\)/);
assert.match(parser, /if \(sublength > length\)/);
assert.match(parser, /stream_get\(tlv->value, peer->curr, sublength\)/);

function canReadSubtlvHeader(attributeRemaining, streamRemaining) {
    return attributeRemaining >= 4 && streamRemaining >= 4;
}

for (let streamRemaining = 0; streamRemaining < 4; streamRemaining++)
    assert.equal(canReadSubtlvHeader(4, streamRemaining), false);
for (let attributeRemaining = 0; attributeRemaining < 4; attributeRemaining++)
    assert.equal(canReadSubtlvHeader(attributeRemaining, 4), false);
assert.equal(canReadSubtlvHeader(4, 4), true);
assert.equal(canReadSubtlvHeader(8, 8), true);

console.log('PASS: tunnel encapsulation sub-TLV header is bounded by attribute and stream data');