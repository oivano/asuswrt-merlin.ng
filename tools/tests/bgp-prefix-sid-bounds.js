const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'release/src/router/frr-8.1/bgpd/bgp_attr.c'), 'utf8');

function functionBody(name, nextName) {
    const start = source.indexOf(name);
    assert.notEqual(start, -1, `${name} exists`);
    const end = source.indexOf(nextName, start);
    assert.notEqual(end, -1, `${nextName} follows ${name}`);
    return source.slice(start, end);
}

const prefixSid = functionBody('bgp_attr_parse_ret_t bgp_attr_prefix_sid(',
    '/* PMSI tunnel attribute');
const psidSub = functionBody('static bgp_attr_parse_ret_t bgp_attr_psid_sub(',
    '/* Prefix SID attribute');
const service = functionBody('bgp_attr_srv6_service(struct bgp_attr_parser_args *args, size_t available)',
    '/*\n * Read an individual SID value');
const serviceData = functionBody('bgp_attr_srv6_service_data(struct bgp_attr_parser_args *args,',
    '/* SRv6 Service Sub-TLV attribute');

assert.match(prefixSid, /args->length - psid_parsed_length < headersz/,
    'top-level TLV header is contained by Prefix-SID attribute');
assert.match(prefixSid, /length > args->length - psid_parsed_length - headersz/,
    'top-level TLV body is contained by Prefix-SID attribute');
assert.match(psidSub, /if \(length < 1 \|\| STREAM_READABLE\(peer->curr\) < length\)/,
    'SRv6 L3 Service reserved byte requires a nonempty value');
assert.match(psidSub, /if \(length < 1[\s\S]*?return bgp_attr_malformed\(/,
    'short SRv6 L3 Service values use normal malformed-attribute handling');
assert.match(psidSub, /bgp_attr_srv6_service\(args, length - 1\)/,
    'service parser receives only bytes inside its parent TLV');
assert.match(service, /if \(length < BGP_PREFIX_SID_SRV6_L3_SERVICE_SID_INFO_LENGTH\)/,
    'SID Information fixed fields are length-checked before reads');
assert.match(service, /if \(length < BGP_PREFIX_SID_SRV6_L3_SERVICE_SID_INFO_LENGTH\)[\s\S]*?return bgp_attr_malformed\(/,
    'short SID Information values use normal malformed-attribute handling');
assert.match(service, /length > available - headersz/,
    'SID Information body is contained by the service TLV');
assert.match(serviceData, /if \(length < BGP_PREFIX_SID_SRV6_L3_SERVICE_SID_STRUCTURE_LENGTH\)/,
    'SID Structure fixed fields are length-checked before reads');
assert.match(serviceData, /if \(length < BGP_PREFIX_SID_SRV6_L3_SERVICE_SID_STRUCTURE_LENGTH\)[\s\S]*?return bgp_attr_malformed\(/,
    'short SID Structure values use normal malformed-attribute handling');
assert.match(serviceData, /length > available - headersz/,
    'SID Structure body is contained by the SID Information TLV');
for (const body of [service, serviceData]) {
    assert.match(body, /available < headersz/,
        'nested TLV header is contained by its parent');
}
assert.match(service, /size_t sub_end = stream_get_getp\(peer->curr\) \+ length[\s\S]*?stream_set_getp\(peer->curr, sub_end\)/,
    'remaining sub-sub-TLVs are skipped inside the SID Information');
assert.match(psidSub, /service_end = stream_get_getp\(peer->curr\) \+ length - 1;[\s\S]*?stream_set_getp\(peer->curr, service_end\)/,
    'remaining sub-TLVs are skipped inside the service');
assert(prefixSid.indexOf('attr->flag |= ATTR_FLAG_BIT(BGP_ATTR_PREFIX_SID)') >
    prefixSid.indexOf('ret = bgp_attr_psid_sub'), 'flag is set only after parsing');
const malformed = functionBody('bgp_attr_malformed(struct bgp_attr_parser_args *args,',
    '/* Find out what is wrong');
assert(malformed.indexOf('args->type == BGP_ATTR_PREFIX_SID') <
    malformed.indexOf('peer->sort != BGP_PEER_EBGP'), 'prefix errors unwind without notifying any peer');
assert.match(malformed, /args->type == BGP_ATTR_PREFIX_SID\)\s*return BGP_ATTR_PARSE_ERROR;/);
const discard = functionBody('static void bgp_attr_prefix_sid_discard(',
    '/* Read attribute of update packet.');
for (const name of ['srv6_l3vpn', 'srv6_vpn']) {
    assert.match(discard, new RegExp(`attr->${name}->refcnt`));
    assert.match(discard, new RegExp(`${name}_unintern\\(&attr->${name}\\)`));
    assert.match(discard, new RegExp(`${name}_free\\(attr->${name}\\)`));
    assert.match(discard, new RegExp(`attr->${name} = NULL`));
}
assert.match(discard, /label_index = BGP_INVALID_LABEL_INDEX/);
assert.match(discard, /UNSET_FLAG\(attr->flag, ATTR_FLAG_BIT\(BGP_ATTR_PREFIX_SID\)\)/);
const parse = functionBody('bgp_attr_parse_ret_t bgp_attr_parse(struct peer *peer,',
    '/* Check final read pointer is same as end pointer. */');
assert.match(parse, /bgp_attr_flag_invalid\(&attr_args\)[\s\S]*?type == BGP_ATTR_PREFIX_SID[\s\S]*?bgp_attr_prefix_sid_discard\(attr\);[\s\S]*?attr_endp - STREAM_DATA\(BGP_INPUT\(peer\)\)[\s\S]*?continue;/);
assert.match(parse, /type == BGP_ATTR_PREFIX_SID\s*&& \(ret != BGP_ATTR_PARSE_PROCEED\s*\|\| BGP_INPUT_PNT\(peer\) != attr_endp\)[\s\S]*?bgp_attr_prefix_sid_discard\(attr\);[\s\S]*?attr_endp - STREAM_DATA\(BGP_INPUT\(peer\)\)[\s\S]*?continue;/);

function malformedByLength(parentLength, headerLength, bodyLength, minimum) {
    return parentLength < headerLength || bodyLength > parentLength - headerLength
        || bodyLength < minimum;
}

let cases = 0;
const reportedAttribute = Buffer.from([0xc0, 0x28, 0x03, 0x05, 0x00, 0x00]);
const reportedUpdate = Buffer.alloc(29, 0xff);
reportedUpdate.writeUInt16BE(reportedUpdate.length, 16);
reportedUpdate[18] = 2;
reportedUpdate.writeUInt16BE(0, 19);
reportedUpdate.writeUInt16BE(reportedAttribute.length, 21);
reportedAttribute.copy(reportedUpdate, 23);
assert.deepEqual(reportedUpdate.subarray(23), reportedAttribute,
    'no-NLRI UPDATE ends with the reported Prefix-SID attribute bytes');
assert(malformedByLength(reportedAttribute[5], 0, reportedAttribute[5], 1),
    'empty SRv6 L3 Service TLV rejected');
cases++;
for (let length = 0; length < 21; length++) {
    assert(malformedByLength(length, 0, length, 21), `short SID Information length ${length} rejected`);
    cases++;
}
for (let length = 0; length < 6; length++) {
    assert(malformedByLength(length, 0, length, 6), `short SID Structure length ${length} rejected`);
    cases++;
}
assert(malformedByLength(3, 3, 1, 0), 'nested TLV overrun of SID Information rejected');
assert(malformedByLength(4, 3, 2, 0), 'nested TLV body beyond parent rejected');
assert(!malformedByLength(21, 0, 21, 21), 'minimum SID Information length accepted');
assert(!malformedByLength(6, 0, 6, 6), 'minimum SID Structure length accepted');
cases += 4;

function tlv(type, value) {
    const header = Buffer.alloc(3);
    header[0] = type;
    header.writeUInt16BE(value.length, 1);
    return Buffer.concat([header, value]);
}

function modelPrefixSid(value, validFlags = true) {
    let position = 0;
    let sid = false;
    let label = false;
    function element(end) {
        if (end - position < 3) throw new Error('header');
        const type = value[position++];
        const length = value.readUInt16BE(position);
        position += 2;
        if (length > end - position) throw new Error('body');
        return { type, length, end: position + length };
    }
    try {
        if (!validFlags) throw new Error('flags');
        while (position < value.length) {
            const top = element(value.length);
            if (top.type === 1) {
                if (top.length !== 7) throw new Error('label');
                label = true;
            } else if (top.type === 5) {
                if (top.length < 1) throw new Error('reserved');
                position++;
                const sub = element(top.end);
                if (sub.type === 1) {
                    if (sub.length < 21 || sid) throw new Error('SID');
                    sid = true;
                    position += 21;
                    if (position < sub.end) {
                        const nested = element(sub.end);
                        if (nested.type === 1 && nested.length < 6) throw new Error('structure');
                        position = nested.end;
                    }
                    position = sub.end;
                }
                position = top.end;
            }
            position = top.end;
        }
        return { discarded: false, position, sid, label };
    } catch (error) {
        return { discarded: true, position: value.length, sid: false, label: false };
    }
}

const sidInfo = (extra = Buffer.alloc(0)) => tlv(1, Buffer.concat([Buffer.alloc(21), extra]));
const structure = tlv(1, Buffer.alloc(6));
const unknown = tlv(99, Buffer.from([1, 2, 3]));
const serviceTlv = (...items) => tlv(5, Buffer.concat([Buffer.alloc(1), ...items]));
const followingTlv = tlv(99, Buffer.from([7]));
for (const payload of [
    serviceTlv(sidInfo(), sidInfo()),
    serviceTlv(sidInfo(), unknown),
    serviceTlv(sidInfo(Buffer.concat([structure, unknown]))),
    serviceTlv(unknown, sidInfo()),
]) {
    const value = Buffer.concat([payload, followingTlv]);
    const result = modelPrefixSid(value);
    assert.equal(result.discarded, false);
    assert.equal(result.position, value.length, 'following top-level TLV is consumed');
    cases++;
}
const malformedValues = [
    tlv(5, Buffer.alloc(0)),
    serviceTlv(tlv(1, Buffer.alloc(20))),
    serviceTlv(sidInfo(tlv(1, Buffer.alloc(5)))),
    Buffer.concat([tlv(1, Buffer.alloc(7)), serviceTlv(sidInfo()), Buffer.from([5, 0, 4, 0])]),
    Buffer.from([5, 0]),
];
for (const peer of ['ebgp', 'ibgp']) {
    for (const partial of [false, true]) {
        for (const value of malformedValues) {
            const result = modelPrefixSid(value);
            assert.deepEqual(result, { discarded: true, position: value.length, sid: false, label: false },
                `${peer}, partial=${partial}: malformed attribute discarded`);
            cases++;
        }
        assert(modelPrefixSid(serviceTlv(sidInfo()), false).discarded, 'invalid flags discarded');
        cases++;
    }
}

console.log(`PASS: Prefix-SID source contracts and ${cases} modeled cases (not compiled bgpd)`);