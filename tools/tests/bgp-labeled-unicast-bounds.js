const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'release/src/router/frr-8.1/bgpd/bgp_label.c'), 'utf8');
const readerStart = source.indexOf('static int bgp_nlri_get_labels(');
const parserStart = source.indexOf('int bgp_nlri_parse_label(');
assert(readerStart >= 0 && parserStart > readerStart);
const reader = source.slice(readerStart, parserStart);
const parser = source.slice(parserStart);

assert.match(reader, /for \(; lim - data >= BGP_LABEL_BYTES; data \+= BGP_LABEL_BYTES\)\s*\{\s*memcpy\(label, data, BGP_LABEL_BYTES\)/);
assert.match(reader, /if \(!label_depth\)\s*return 0;/);
assert.match(reader, /if \(!\(bgp_is_withdraw_label\(label\) \|\| label_bos\(label\)\)\)\s*\{[\s\S]*?return 0;/);
assert.match(parser, /if \(!llen \|\| llen > psize \|\| prefixlen < BSIZE\(llen\)\)\s*\{[\s\S]*?bgp_notify_send\(peer, BGP_NOTIFY_UPDATE_ERR,\s*BGP_NOTIFY_UPDATE_INVAL_NETWORK\);\s*return BGP_NLRI_PARSE_ERROR_LABEL_LENGTH;/);
assert(parser.indexOf('p.prefixlen = prefixlen - BSIZE(llen)') > parser.indexOf('if (!llen ||'));
assert(parser.indexOf('memcpy(&p.u.prefix, pnt + llen, psize - llen)') > parser.indexOf('if (!llen ||'));

function parseEntry(prefixlen, data, afiBits, trailing = Buffer.alloc(0)) {
    const psize = Math.ceil(prefixlen / 8);
    assert.equal(data.length, psize);
    const packet = Buffer.concat([data, trailing]);
    let offset = 0;
    let labelLength = 0;
    let ended = false;
    while (psize - offset >= 3) {
        assert(offset + 3 <= psize, 'label must be inside the entry');
        const label = packet.subarray(offset, offset + 3);
        offset += 3;
        labelLength += 3;
        const withdraw = (label[0] === 0x80 || label[0] === 0) &&
            label[1] === 0 && (label[2] === 0 || label[2] === 2);
        if (withdraw || (label[2] & 1)) {
            ended = true;
            break;
        }
    }
    if (!ended || !labelLength || labelLength > psize || prefixlen < labelLength * 8)
        return 'label-error';
    if (prefixlen - labelLength * 8 > afiBits)
        return 'prefix-error';
    return 'accepted';
}

const partial = Buffer.from([0x12, 0x34, 0x10]);
const bottom = Buffer.from([0x12, 0x34, 0x11]);
for (const afiBits of [32, 128]) {
    for (let prefixlen = 0; prefixlen < 24; prefixlen++) {
        const data = Buffer.alloc(Math.ceil(prefixlen / 8), 0x11);
        assert.equal(parseEntry(prefixlen, data, afiBits), 'label-error', `short ${prefixlen}`);
        assert.equal(parseEntry(prefixlen, data, afiBits, bottom), 'label-error', `bounded ${prefixlen}`);
    }
    for (const prefixlen of [25, 32, 33, 40, 41, 47]) {
        const data = Buffer.concat([partial, Buffer.alloc(Math.ceil(prefixlen / 8) - 3, 0x11)]);
        assert.equal(parseEntry(prefixlen, data, afiBits), 'label-error', `partial stack ${prefixlen}`);
        assert.equal(parseEntry(prefixlen, data, afiBits, bottom), 'label-error', `bounded stack ${prefixlen}`);
    }
    assert.equal(parseEntry(24, bottom, afiBits), 'accepted');
    assert.equal(parseEntry(32, Buffer.concat([bottom, Buffer.from([192])]), afiBits), 'accepted');
    assert.equal(parseEntry(48, Buffer.concat([partial, bottom]), afiBits), 'accepted');
    assert.equal(parseEntry(24, Buffer.from([0x80, 0, 0]), afiBits), 'accepted');
    assert.equal(parseEntry(48, Buffer.concat([partial, partial]), afiBits), 'label-error');
    assert.equal(parseEntry(41, Buffer.concat([partial, bottom]), afiBits), 'label-error');
    assert.equal(parseEntry(24 + afiBits + 1, Buffer.concat([bottom, Buffer.alloc(Math.ceil((afiBits + 1) / 8))]), afiBits), 'prefix-error');
}

console.log('PASS: labeled-unicast label bounds and malformed stacks (source contracts and model; C not executed)');