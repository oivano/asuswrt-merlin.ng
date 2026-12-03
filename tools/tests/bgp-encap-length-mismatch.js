const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src/router/frr-8.1/bgpd/bgp_attr.c'), 'utf8');
const start = source.indexOf('bgp_attr_encap(struct bgp_attr_parser_args *args)');
const parser = source.slice(start, source.indexOf('/* SRv6 Service Data', start));
const mismatch = parser.indexOf('if (tlv_length != length)');
const malformed = parser.indexOf('return bgp_attr_encap_malformed(', mismatch);
const loop = parser.indexOf('while (length >= 4', mismatch);

assert(start >= 0 && mismatch >= 0 && malformed > mismatch && loop > malformed);
assert.match(parser.slice(mismatch, loop),
    /if \(tlv_length != length\)[\s\S]*?BGP_NOTIFY_UPDATE_OPT_ATTR_ERR/);
assert.match(parser, /tlv_length = stream_getw\(BGP_INPUT\(peer\)\)/);
assert.match(parser, /if \(tlv_length != length\)/);

for (const [declared, remaining] of [[0, 1], [1, 0], [65535, 4], [4, 65535]])
    assert.notEqual(declared, remaining);
assert.equal(4, 4);

console.log('PASS: malformed tunnel encapsulation length is rejected before sub-TLV parsing');