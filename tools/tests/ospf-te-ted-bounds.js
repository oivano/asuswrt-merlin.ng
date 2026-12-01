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

const srSource = fs.readFileSync(path.join(__dirname, '../../release/src/router/frr-8.1/ospfd/ospf_sr.c'), 'utf8');
function srBody(name) {
    const match = srSource.match(new RegExp(`^(?:static [^\\n]*?\\b|void\\s+)${name}\\([^]*?\\n\\{([^]*?)\\n\\}`, 'm'));
    assert(match, `${name} exists`);
    return match[1];
}
const validSource = srBody('ospf_sr_tlv_valid');
assert.match(validSource, /remaining < TLV_HDR_SIZE/);
assert.match(validSource, /ROUNDUP\(value_len, sizeof\(uint32_t\)\) <= remaining - TLV_HDR_SIZE/);
const sidSource = srBody('ospf_sr_sid_valid');
assert.match(sidSource, /length == fixed \+ 3 && CHECK_FLAG\(value\[0\], label_flag\)/);
assert.match(sidSource, /length == fixed \+ 4/);
const valueSource = srBody('ospf_sr_sid_value');
assert.match(valueSource, /is_label && length == 3/);
assert.match(valueSource, /bytes\[2\]/);
assert.match(valueSource, /memcpy\(&index, value, sizeof\(index\)\)/);
const labelExpression = valueSource.match(/return (\(\(\(uint32_t\)bytes\[0\][^;]+);/);
assert(labelExpression);
const decodeLabel = new Function('bytes', `return ${labelExpression[1].replace(/\(uint32_t\)/g, '').replace('GET_LABEL_MASK', '0x00ffffff')};`);
assert.equal(decodeLabel(Buffer.from([0x01, 0x23, 0x45])), 0x012345);

const riSource = srBody('ospf_sr_ri_lsa_update');
assert(riSource.indexOf('lsa->size < OSPF_LSA_HEADER_SIZE') < riSource.indexOf('osr_debug('));
assert(riSource.indexOf('!ospf_sr_tlv_valid(tlvh, remaining)') < riSource.indexOf('switch (ntohs(tlvh->type))'));
assert.match(riSource, /ntohs\(tlvh->length\) > ALGORITHM_COUNT/);
assert.match(riSource, /i < ALGORITHM_COUNT && i < ntohs\(algo->header.length\)/);
assert.match(riSource, /srn->algo\[i\] = algo->value\[i\]/);
for (const [type, size] of [['SRGB_LABEL_RANGE', 'LABEL_RANGE'], ['SRLB_LABEL_RANGE', 'LABEL_RANGE'], ['NODE_MSD', 'NODE_MSD']]) {
    const branch = riSource.slice(riSource.indexOf(`case RI_SR_TLV_${type}:`));
    assert.match(branch, new RegExp(`ntohs\\(tlvh->length\\) < RI_SR_TLV_${size}_SIZE`));
}
for (const kind of ['link', 'prefix']) {
    const getter = srBody(`get_ext_${kind}_sid`);
    const update = srBody(`ospf_sr_ext_${kind}_lsa_update`);
    assert.match(getter, /size_t remaining, tlv_size/);
    assert.match(getter, /!ospf_sr_tlv_valid\(tlvh, size\)/);
    assert.match(getter, /!ospf_sr_tlv_valid\(sub_tlvh, remaining\)/);
    assert.match(getter, /remaining -= tlv_size/);
    assert.match(getter, /ospf_sr_sid_valid/);
    assert.match(getter, /ospf_sr_sid_value/);
    assert.match(getter, /XFREE\(MTYPE_OSPF_SR_PARAMS, sr[lp]\)/);
    assert(update.indexOf('lsa->size < OSPF_LSA_HEADER_SIZE') < update.indexOf('osr_debug('));
    assert(update.indexOf('!ospf_sr_tlv_valid(tlvh, length)') < update.indexOf('ntohs(tlvh->type)'));
    assert.match(update, /size_t length, tlv_size/);
    assert.match(update, /length -= tlv_size/);
}
assert.match(srBody('get_ext_link_sid'), /ntohs\(sub_tlvh->length\) < EXT_SUBTLV_RMT_ITF_ADDR_SIZE/);
assert.match(srBody('get_ext_prefix_sid'), /pref->pref_length > 32/);

function srWalk(buffer, kind) {
    let offset = header, remaining = buffer.length - header;
    if (remaining < 0) return null;
    const algorithms = [];
    while (remaining) {
        const item = validTlv(buffer, offset, remaining);
        if (!item) return null;
        if (kind === 'ri') {
            if (item.type === 8) {
                if (item.length < 1 || item.length > 4) return null;
                algorithms.push(...buffer.subarray(offset + 4, offset + 4 + item.length));
            }
            if ((item.type === 9 || item.type === 14) && item.length < 12) return null;
            if (item.type === 12 && item.length < 4) return null;
        } else if (item.type === 1) {
            const fixed = kind === 'prefix' ? 8 : 12;
            if (item.length < fixed) return null;
            if (kind === 'prefix' && (buffer[offset + 5] > 32 || buffer[offset + 6] !== 0)) return null;
            if (!nested(buffer, offset + 4 + fixed, item.length - fixed, kind)) return null;
        }
        remaining -= item.size;
        offset += item.size;
    }
    return algorithms;
}
const range = tlv(9, Buffer.alloc(12));
const algorithms = tlv(8, Buffer.from([0, 1, 2, 3]));
assert.deepEqual(srWalk(lsa(Buffer.concat([range, algorithms])), 'ri'), [0, 1, 2, 3]);
for (const type of [9, 14, 12]) {
    const minimum = type === 12 ? 4 : 12;
    for (let length = 0; length < minimum; length++) {
        assert.equal(srWalk(lsa(tlv(type, Buffer.alloc(length))), 'ri'), null);
        cases++;
    }
    assert.notEqual(srWalk(lsa(tlv(type, Buffer.alloc(minimum))), 'ri'), null);
}
for (const length of [0, 5, 16, 255, 65533, 65534, 65535]) {
    const bad = Buffer.alloc(8);
    bad.writeUInt16BE(8, 0);
    bad.writeUInt16BE(length, 2);
    assert.equal(srWalk(lsa(Buffer.concat([range, bad])), 'ri'), null);
    for (const [kind, fixed] of [['prefix', prefFixed], ['link', linkFixed]]) {
        bad.writeUInt16BE(2, 0);
        assert.equal(srWalk(lsa(tlv(1, Buffer.concat([fixed, bad]))), kind), null);
    }
    cases += 3;
}
for (const length of [5, 16, 65533, 65534, 65535]) {
    assert.equal(srWalk(lsa(Buffer.concat([range, tlv(8, Buffer.alloc(length))])), 'ri'), null);
    cases++;
}
for (const [kind, fixed] of [['prefix', prefFixed], ['link', linkFixed]]) {
    const labelTlv = kind === 'prefix' ? labelSid : adjLabel;
    const packet = lsa(tlv(1, Buffer.concat([fixed, unknown, labelTlv])));
    assert.notEqual(srWalk(packet, kind), null);
    for (let length = header + 1; length < packet.length; length++) {
        assert.equal(srWalk(packet.subarray(0, length), kind), null);
        cases++;
    }
}
for (const type of [2, 3, 32768]) {
    const minimum = type === 3 ? 12 : type === 2 ? 8 : 4;
    for (let length = 0; length < minimum; length++) {
        if (type !== 32768 && length === minimum - 1) continue;
        assert.equal(srWalk(lsa(tlv(1, Buffer.concat([linkFixed, tlv(type, Buffer.alloc(length))]))), 'link'), null);
        cases++;
    }
}
for (let length = 0; length < 8; length++) {
    assert.equal(srWalk(lsa(tlv(1, Buffer.concat([prefFixed, tlv(2, Buffer.alloc(length))]))), 'prefix'), null);
    cases++;
}
assert.notEqual(srWalk(lsa(tlv(1, Buffer.concat([linkFixed, adjLabel, lanLabel]))), 'link'), null);
assert.equal(srWalk(lsa(tlv(1, Buffer.concat([prefFixed, invalidIndex]))), 'prefix'), null);
cases += 8;

const srPrefix = srBody('get_ext_prefix_sid');
const srGuard = srPrefix.match(/if \((pref->pref_length > 32 \|\| pref->af != EXT_TLV_PREF_AF_IPV4)\)\s*\{\s*zlog_warn\([^]*?\);\s*return NULL;/);
const teGuard = prefix.match(/if \((ext->af != EXT_TLV_PREF_AF_IPV4 \|\| ext->pref_length > 32)\)\s*\{\s*zlog_warn\([^]*?\);\s*return false;/);
assert(srGuard && teGuard, 'invalid prefix fields must be logged and rejected');
assert(srPrefix.indexOf('ntohs(tlvh->length) < EXT_TLV_PREFIX_SIZE') < srPrefix.indexOf(srGuard[0]));
assert(prefix.indexOf('ospf_te_tlv_length_valid(&ext->header, EXT_TLV_PREFIX_SIZE') < prefix.indexOf(teGuard[0]));
assert(srPrefix.indexOf(srGuard[0]) < srPrefix.indexOf('apply_mask_ipv4('));
assert(prefix.indexOf(teGuard[0]) < prefix.indexOf('remaining = ntohs(ext->header.length)'));
for (const operation of ['parse', 'delete']) {
    const handler = body(`int ospf_te_${operation}_ext_pref`);
    assert(handler.indexOf('!ospf_te_ext_prefix_valid(lsa, &pref_sid)') < handler.indexOf('pref.prefixlen = ext->pref_length'));
    assert(handler.indexOf('!ospf_te_ext_prefix_valid(lsa, &pref_sid)') < handler.indexOf('ls_find_subnet('));
}
assert(body('int ospf_te_parse_ext_pref').indexOf('!ospf_te_ext_prefix_valid(lsa, &pref_sid)') <
    body('int ospf_te_parse_ext_pref').indexOf('ls_prefix_new('));
const evalGuard = (guard, variable) => new Function(variable, 'EXT_TLV_PREF_AF_IPV4',
    `return ${guard.replaceAll('->', '.')};`);
const rejectSr = evalGuard(srGuard[1], 'pref');
const rejectTe = evalGuard(teGuard[1], 'ext');
for (let length = 0; length <= 255; length++) {
    for (const af of [0, 1, 255]) {
        const fields = { pref_length: length, af };
        const rejected = length > 32 || af !== 0;
        assert.equal(rejectSr(fields, 0), rejected);
        assert.equal(rejectTe(fields, 0), rejected);
        const fixed = Buffer.from([1, length, af, 0, 192, 0, 2, 0]);
        const packet = lsa(tlv(1, Buffer.concat([fixed, sid])));
        assert.equal(accept(packet, 7, 10, true, false), !rejected);
        assert.equal(srWalk(packet, 'prefix') !== null, !rejected);
        cases++;
    }
}
console.log(`OSPF TE TED bounds: ${cases} modeled cases and source contracts passed`);