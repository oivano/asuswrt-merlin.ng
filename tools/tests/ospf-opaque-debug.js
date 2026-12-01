const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const ospfd = path.join(root, 'release/src/router/frr-8.1/ospfd');
const opaque = fs.readFileSync(path.join(ospfd, 'ospf_opaque.c'), 'utf8');
const ext = fs.readFileSync(path.join(ospfd, 'ospf_ext.c'), 'utf8');
const detail = opaque.slice(opaque.indexOf('void show_opaque_info_detail('),
    opaque.indexOf('void ospf_opaque_lsa_dump('));
const dumpStart = opaque.indexOf('void ospf_opaque_lsa_dump(');
const dump = opaque.slice(dumpStart,
    opaque.indexOf('static int ospf_opaque_lsa_install_hook(', dumpStart));

assert.match(dump, /show_opaque_info_detail\(NULL, &lsa, NULL\)/);
assert.match(detail, /zlog_debug\("\s*Opaque-Type/);
assert.match(detail, /zlog_debug\("\s*Opaque-ID/);
assert.match(detail, /zlog_debug\("\s*Opaque-Info/);
const dispatch = detail.match(/if \((vty != NULL && \(functab = ospf_opaque_functab_lookup\(lsa\)\) != NULL)\)\s*if \(functab->show_opaque_info != NULL\)\s*\(\*functab->show_opaque_info\)\(vty, lsa\);/);
assert(dispatch, 'all callback dispatch is gated on a non-null VTY');

const selectCallback = new Function('vty', 'lsa', 'ospf_opaque_functab_lookup',
    `let functab; const NULL = null; return ${dispatch[1]} ? functab : null;`);
let lookups = 0;
let calls = 0;
function lookup(lsa) {
    lookups++;
    return { show_opaque_info: () => { calls++; } };
}
for (const type of [7, 8]) {
    for (const payload of [Buffer.alloc(0), Buffer.alloc(4), Buffer.from([0, 1, 255, 255])]) {
        const lsa = { type, payload };
        assert.equal(selectCallback(null, lsa, lookup), null);
    }
}
assert.equal(lookups, 0, 'packet dumps do not even look up callbacks');
for (const type of [7, 8]) {
    const callback = selectCallback({}, { type }, lookup);
    assert(callback, 'CLI retains callback lookup');
    callback.show_opaque_info();
}
assert.equal(calls, 2, 'CLI retains callback dispatch for both extended types');
assert.equal(selectCallback({}, {}, () => null), null, 'unregistered types are skipped');
assert.match(ext, /ospf_ext_link_show_info,\s*\/\* Show LSA info \*\//);
assert.match(ext, /ospf_ext_pref_show_info,\s*\/\* Show LSA info \*\//);

const sizeCheck = ext.slice(ext.indexOf('#define check_tlv_size('),
    ext.indexOf('/* Cisco experimental SubTLV */'));
assert.match(sizeCheck, /if \(vty != NULL\)\s*\\\s*vty_out\(vty,/);
const unknown = ext.slice(ext.indexOf('static uint16_t show_vty_unknown_tlv('),
    ext.indexOf('/* Extended Link Sub TLVs */'));
assert.equal((unknown.match(/vty_out\(vty,/g) || []).length, 2);
assert.equal((unknown.match(/if \(vty != NULL\)\s*vty_out\(vty,/g) || []).length, 2);

console.log('OSPF opaque packet-dump null-VTY source checks passed');