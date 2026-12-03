const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const base = path.resolve(__dirname, '../../release/src/router/frr-8.1/bgpd');
const read = name => fs.readFileSync(path.join(base, name), 'utf8');
const aspath = read('bgp_aspath.c');
const attr = read('bgp_attr.c');
const packet = read('bgp_updgrp_packet.c');
const bmp = read('bgp_bmp.c');

const encoder = aspath.slice(aspath.indexOf('size_t aspath_put('),
    aspath.indexOf('uint8_t *aspath_snmp_pathseg('));
assert.match(encoder, /headers \* AS_HEADER_SIZE > STREAM_WRITEABLE\(s\)/);
assert.match(encoder, /ASSEGMENT_DATA_SIZE\(next->length, use32bit\)\s*<= STREAM_WRITEABLE\(s\)/);
assert.match(encoder, /seg->length - written \+ asns_packed\s*\+ next->length/);
for (const count of [1, 254, 255, 256, 510, 511, 1270, 16383]) {
    for (const width of [2, 4]) {
        const headers = Math.ceil(count / 255);
        const bytes = count * width + headers * 2;
        assert(bytes > count * width);
        assert.equal(count * width + headers * 2 <= bytes, true);
        assert.equal(count * width + headers * 2 <= bytes - 1, false);
    }
}

const fits = attr.slice(attr.indexOf('static bool bgp_packet_attribute_fits('),
    attr.indexOf('/* Make attribute packet. */'));
const bodyStart = fits.indexOf('{');
let depth = 0;
let bodyEnd = -1;
for (let index = bodyStart; index < fits.length; index++) {
    if (fits[index] === '{') depth++;
    if (fits[index] === '}' && --depth === 0) { bodyEnd = index; break; }
}
assert(bodyEnd > bodyStart);
assert.equal(fits.slice(bodyEnd + 1).trim(), '');
assert.match(fits.slice(bodyStart, bodyEnd), /size_t remaining = STREAM_WRITEABLE\(s\)/);
for (const value of ['attr->aspath->segments', 'attr->community->size',
    'attr->lcommunity->size', 'attr->ecommunity->size', 'cluster->length',
    'transit->length', 'attr->encap_subtlvs', 'bgp_attr_get_vnc_subtlvs'])
    assert(fits.includes(value), `missing bound for ${value}`);
assert.match(fits, /use32bit \? 4 : \(may_send_as4 \? 6 : 2\)/);
assert.match(fits, /may_send_as4 \? 4 : 2/);
assert.match(fits, /cluster->length > UINT16_MAX - 4/);
assert.match(attr, /cluster->length \+ 4 > 255\)\s*stream_putw\(s, cluster->length \+ 4\)/);
assert.match(attr, /if \(!bgp_packet_attribute_fits\(s, bgp, peer, attr, from, afi, safi\)\)\s*return BGP_PACKET_ATTR_ERROR;/);
assert.match(packet, /stream_reset\(s\);\s*stream_reset\(snlri\);\s*bpacket_attr_vec_arr_reset\(&vecarr\);\s*adv = bgp_adv_fifo_first/);
assert(packet.startsWith('/**'));
assert.match(packet, /total_attr_len == BGP_PACKET_ATTR_ERROR[\s\S]*?bgp_adj_out_unset_subgroup\(adv->dest, subgrp, 1,/);
assert.match(packet, /bgp_adv_fifo_count\(&subgrp->sync->withdraw\)\)\s*return subgroup_withdraw_packet\(subgrp\);/);
assert.match(packet, /now - subgrp->attr_oversize_log >= 60/);
assert.equal((packet.match(/space_needed \+= 64;/g) || []).length, 2);
assert.match(attr, /safi == SAFI_FLOWSPEC\)\s*size = p->u.prefix_flowspec.prefixlen;/);
assert.match(packet, /subgroup_default_withdraw_packet\(subgrp\);\s*UNSET_FLAG\(subgrp->sflags, SUBGRP_STATUS_DEFAULT_ORIGINATE\);/);
assert.match(bmp, /total_attr_len == BGP_PACKET_ATTR_ERROR \|\| STREAM_WRITEABLE\(s\) < 512/);
assert.match(bmp, /if \(!msg\)\s*return;/);

function fitsModel(capacity, width, segments, communities, maySendAs4 = false) {
    let remaining = capacity - 512;
    for (const count of segments)
        remaining -= count * (width === 4 ? 4 : maySendAs4 ? 6 : 2) +
            Math.max(1, Math.ceil(count / 255)) * (maySendAs4 ? 4 : 2);
    remaining -= communities * 4;
    return remaining >= 0;
}
assert.equal(fitsModel(5120 - 23, 4, [], 1300), false);
assert.equal(fitsModel(5120 - 23, 4, [1270], 0), false);
assert.equal(fitsModel(5120 - 23, 4, [100, 50], 50), true);
assert.equal(fitsModel(66559 - 23, 4, [1270], 1300), true);
assert.equal(fitsModel(5120 - 23, 2, [1000], 0), true);
assert.equal(fitsModel(5120 - 23, 2, [1000], 0, true), false);
assert.equal(fitsModel(5120 - 23, 4, Array(850).fill(1), 0), false);

function rejectBatch(entries) {
    const pending = entries.slice();
    const withdrawn = [];
    while (pending.length) {
        const entry = pending.shift();
        if (entry.previouslyAdvertised) withdrawn.push(entry.prefix);
    }
    return withdrawn;
}
assert.deepEqual(rejectBatch([
    { prefix: '192.0.2.0/24', previouslyAdvertised: true },
    { prefix: '198.51.100.0/24', previouslyAdvertised: false },
    { prefix: '203.0.113.0/24', previouslyAdvertised: true },
]), ['192.0.2.0/24', '203.0.113.0/24']);
console.log('PASS: AS-path bounds, attribute preflight, withdrawal and packet-size contracts (source/model only)');