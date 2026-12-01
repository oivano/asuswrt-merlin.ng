const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, '../../release/src/router/frr-8.1/ospfd/ospf_te.c'), 'utf8');

function body(name) {
    const start = source.indexOf(`static ${name}(`);
    assert.notEqual(start, -1, `${name} exists`);
    const end = source.indexOf('\n}', start);
    assert.notEqual(end, -1);
    return source.slice(start, end);
}

for (const operation of ['parse', 'delete']) {
    const dispatch = body(`int ospf_te_${operation}_opaque_lsa`);
    assert(dispatch.indexOf('lsa->size < OSPF_LSA_HEADER_SIZE') < dispatch.indexOf('GET_OPAQUE_TYPE'));
    for (const type of ['ROUTER_INFORMATION', 'EXTENDED_PREFIX', 'EXTENDED_LINK'])
        assert(dispatch.includes(`OPAQUE_TYPE_${type}_LSA`));
    assert.match(dispatch, /lsa->data->type != OSPF_OPAQUE_AREA_LSA \|\| !lsa->area/);
    for (const type of ['pref', 'link']) {
        const handler = body(`int ospf_te_${operation}_ext_${type}`);
        assert.match(handler, new RegExp(`ospf_te_ext_${type === 'pref' ? 'prefix' : 'link'}_valid\\(lsa`));
    }
}
const prefix = body('bool ospf_te_ext_prefix_valid');
const link = body('bool ospf_te_ext_link_valid');
for (const validator of [prefix, link]) {
    assert.match(validator, /lsa->size - OSPF_LSA_HEADER_SIZE/);
    assert.match(validator, /ospf_te_tlv_valid\(&ext->header, remaining\)/);
    assert.match(validator, /remaining = ntohs\(ext->header.length\) - EXT_TLV_/);
    assert.match(validator, /ospf_te_tlv_valid\(tlvh, remaining\)/);
    assert.match(validator, /ospf_te_sid_valid/);
}
assert.match(prefix, /pref_length > 32/);
assert.match(link, /ospf_te_sid_valid\(tlvh, 4,/);
assert.match(link, /ospf_te_sid_valid\(tlvh, 8,/);
assert.match(body('int ospf_te_delete_te'), /ospf_te_subtlvs_valid\(tlvh, sub_remaining\)/);
assert.match(body('int ospf_te_delete_te'), /ospf_te_tlv_length_valid\(tlvh,\s*TE_LINK_SUBTLV_DEF_SIZE/);
assert.match(body('int ospf_te_delete_ri'), /!remaining \|\| !ospf_te_subtlvs_valid/);
assert.match(body('uint32_t ospf_te_sid_value'), /bytes\[2\]/);

const header = 20;
function tlv(type, value) {
    const result = Buffer.alloc(4 + ((value.length + 3) & ~3));
    result.writeUInt16BE(type, 0);
    result.writeUInt16BE(value.length, 2);
    value.copy(result, 4);
    return result;
}
function validTlv(buffer, offset, remaining) {
    if (remaining < 4 || offset + remaining > buffer.length) return null;
    const length = buffer.readUInt16BE(offset + 2);
    const size = 4 + ((length + 3) & ~3);
    return size <= remaining ? { type: buffer.readUInt16BE(offset), length, size } : null;
}
function nested(buffer, offset, remaining, kind) {
    let sid = false;
    while (remaining) {
        const item = validTlv(buffer, offset, remaining);
        if (!item) return null;
        let fixed = null, flag = 0;
        if (kind === 'prefix' && item.type === 2) { fixed = 4; flag = 0x08; sid = true; }
        if (kind === 'link' && item.type === 2) { fixed = 4; flag = 0x40; }
        if (kind === 'link' && item.type === 3) { fixed = 8; flag = 0x40; }
        if (fixed !== null && !(item.length === fixed + 4 ||
            (item.length === fixed + 3 && (buffer[offset + 4] & flag)))) return null;
        if (kind === 'link' && item.type === 32768 && item.length !== 4) return null;
        if (kind === 'te' && item.type === 3 && item.length < 4) return null;
        remaining -= item.size;
        offset += item.size;
    }
    return { sid };
}
function accept(buffer, opaque, scope, area, maxAge) {
    if (buffer.length < header) return false;
    if ([4, 7, 8].includes(opaque) && (scope !== 10 || !area)) return false;
    let offset = header, remaining = buffer.length - header;
    let item = validTlv(buffer, offset, remaining);
    if (!item) return false;
    if (opaque === 4) return nested(buffer, offset, remaining, 'ri') !== null;
    if (opaque === 1 && item.type === 1) {
        if (item.length !== 4) return false;
        offset += item.size; remaining -= item.size;
        item = validTlv(buffer, offset, remaining);
        if (!item) return false;
    }
    const fixed = opaque === 7 ? 8 : opaque === 8 ? 12 : 0;
    const kind = opaque === 7 ? 'prefix' : opaque === 8 ? 'link' : 'te';
    if (item.type !== (opaque === 1 ? 2 : 1) || item.length < fixed) return false;
    if (opaque === 7 && (buffer[offset + 6] !== 0 || buffer[offset + 5] > 32)) return false;
    const sub = nested(buffer, offset + 4 + fixed, item.length - fixed, kind);
    return sub !== null;
}
function lsa(payload) { return Buffer.concat([Buffer.alloc(header), payload]); }
const sid = tlv(2, Buffer.from([0, 0, 0, 0, 0, 0, 0, 9]));
const labelSid = tlv(2, Buffer.from([0x08, 0, 0, 0, 0x01, 0x23, 0x45]));
const prefFixed = Buffer.from([1, 24, 0, 0, 192, 0, 2, 0]);
const linkFixed = Buffer.alloc(12);
const samples = [
    [7, lsa(tlv(1, Buffer.concat([prefFixed, sid])))],
    [7, lsa(tlv(1, Buffer.concat([prefFixed, labelSid])))],
    [8, lsa(tlv(1, Buffer.concat([linkFixed, sid])))],
    [1, lsa(tlv(2, tlv(3, Buffer.from([192, 0, 2, 1]))))],
];
let cases = 0;
for (const [opaque, packet] of samples) {
    for (const maxAge of [false, true]) {
        assert(accept(packet, opaque, 10, true, maxAge)); cases++;
        for (let length = 0; length < packet.length; length++) {
            assert(!accept(packet.subarray(0, length), opaque, 10, true, maxAge), `${opaque} truncated at ${length}`);
            cases++;
        }
    }
}
for (const opaque of [4, 7, 8]) {
    for (const maxAge of [false, true]) {
        assert(!accept(lsa(tlv(1, Buffer.alloc(16))), opaque, 11, false, maxAge));
        assert(!accept(lsa(tlv(1, Buffer.alloc(16))), opaque, 10, false, maxAge));
        cases += 2;
    }
}
for (const [opaque, fixed] of [[7, prefFixed], [8, linkFixed]]) {
    for (const bad of [Buffer.from([0, 2, 0]), Buffer.from([0, 2, 0, 8, 0, 0, 0, 0]), tlv(2, Buffer.alloc(4))]) {
        assert(!accept(lsa(tlv(1, Buffer.concat([fixed, bad]))), opaque, 10, true, false));
        assert(!accept(lsa(tlv(1, Buffer.concat([fixed, bad]))), opaque, 10, true, true));
        cases += 2;
    }
}
const unknown = tlv(99, Buffer.alloc(4));
assert(accept(lsa(tlv(1, Buffer.concat([prefFixed, unknown, sid]))), 7, 10, true, false));
assert(!accept(lsa(tlv(2, tlv(3, Buffer.alloc(3)))), 1, 10, true, true));
assert(!accept(lsa(Buffer.alloc(0)), 4, 10, true, true));
const adjLabel = tlv(2, Buffer.from([0x40, 0, 0, 0, 0x01, 0x23, 0x45]));
const lanLabel = tlv(3, Buffer.from([0x40, 0, 0, 0, 192, 0, 2, 1, 0x01, 0x23, 0x45]));
const invalidIndex = tlv(2, Buffer.from([0, 0, 0, 0, 0x01, 0x23, 0x45]));
for (const maxAge of [false, true]) {
    assert(accept(lsa(tlv(1, Buffer.concat([linkFixed, adjLabel, lanLabel]))), 8, 10, true, maxAge));
    assert(!accept(lsa(tlv(1, Buffer.concat([prefFixed, invalidIndex]))), 7, 10, true, maxAge));
    assert(!accept(lsa(tlv(1, Buffer.concat([linkFixed, invalidIndex]))), 8, 10, true, maxAge));
    cases += 3;
}
const label = labelSid.subarray(8, 11);
assert.equal(((label[0] << 16) | (label[1] << 8) | label[2]) & 0x00ffffff, 0x012345);
assert.equal(sid.readUInt32BE(8), 9);
cases += 5;
console.log(`OSPF TE TED bounds: ${cases} modeled cases and source contracts passed`);