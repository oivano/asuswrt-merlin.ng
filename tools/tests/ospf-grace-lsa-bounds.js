const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src/router/frr-8.1/ospfd/ospf_gr_helper.c'), 'utf8');
const extractStart = source.lastIndexOf('static int ospf_extract_grace_lsa_fields(');
const showStart = source.lastIndexOf('static void show_ospf_grace_lsa_info(');
const extract = source.slice(extractStart, source.indexOf('\n}', extractStart));
const show = source.slice(showStart, source.indexOf('\n}', showStart));

assert.match(extract, /sum \+ TLV_HDR_SIZE <= length && tlvh/);
assert.match(show, /sum \+ TLV_HDR_SIZE <= length && tlvh/);
assert.match(extract, /sum \+ TLV_SIZE\(tlvh\) > length/);
assert.match(show, /sum \+ TLV_SIZE\(tlvh\) > length/);
assert.match(show, /default:[\s\S]*?sum \+= TLV_SIZE\(tlvh\);/);

function walk(tlvs, lsaLength) {
    let offset = 0;
    let visited = 0;
    while (offset + 4 <= lsaLength) {
        const tlv = tlvs.find(item => item.offset === offset);
        if (!tlv || tlv.size > lsaLength - offset || tlv.size < 4)
            return { valid: false, offset, visited };
        offset += tlv.size;
        visited++;
    }
    return { valid: true, offset, visited };
}

assert.deepEqual(walk([{ offset: 0, size: 4 }, { offset: 4, size: 8 }], 12),
    { valid: true, offset: 12, visited: 2 });
assert.deepEqual(walk([{ offset: 0, size: 4 }], 3),
    { valid: true, offset: 0, visited: 0 });
assert.deepEqual(walk([{ offset: 0, size: 8 }], 4),
    { valid: false, offset: 0, visited: 0 });

console.log('PASS: Grace-LSA readers require full TLV headers and advance over unknown TLVs');