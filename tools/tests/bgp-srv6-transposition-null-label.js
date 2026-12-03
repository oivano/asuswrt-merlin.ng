const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src/router/frr-8.1/bgpd/bgp_route.c'), 'utf8');
const update = source.slice(source.indexOf('int bgp_update('),
    source.indexOf('static int bgp_process', source.indexOf('int bgp_update(')));
const call = update.indexOf('decode_label(label)');
const guard = update.lastIndexOf('attr->srv6_l3vpn->transposition_len != 0', call);

assert(call >= 0 && guard >= 0);
assert.match(update.slice(guard, call), /label != NULL/);
assert.match(update.slice(call), /transpose_sid\([\s\S]*?decode_label\(label\)/);

function shouldTranspose(transpositionLength, label) {
    return transpositionLength !== 0 && label !== null;
}

assert.equal(shouldTranspose(16, null), false);
assert.equal(shouldTranspose(0, null), false);
assert.equal(shouldTranspose(16, [0, 0, 0]), true);

console.log('PASS: SRv6 label transposition skips routes without an MPLS label');