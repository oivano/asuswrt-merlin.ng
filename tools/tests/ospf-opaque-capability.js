const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const base = 'release/src/router/frr-8.1/ospfd/';
const packet = read(base + 'ospf_packet.c');
const lsa = read(base + 'ospf_lsa.c');
const nsm = read(base + 'ospf_nsm.c');
const opaque = read(base + 'ospf_opaque.h');

function section(source, start, end) {
    const first = source.indexOf(start);
    const last = source.indexOf(end, first + start.length);
    assert(first >= 0 && last > first, start);
    return source.slice(first, last);
}

assert.match(opaque, /#define IS_OPAQUE_LSA\(type\)[\s\\]*\(\(type\) == OSPF_OPAQUE_LINK_LSA\s*\|\| \(type\) == OSPF_OPAQUE_AREA_LSA[\s\\]*\|\| \(type\) == OSPF_OPAQUE_AS_LSA\)/);
const hello = section(packet, 'static void ospf_hello(', 'static void ospf_db_desc_save_current(');
const merge = hello.match(/nbr->options \|= (hello->options & ~OSPF_OPTION_O);/);
assert(merge, 'Hello must not introduce the O-bit');
const mergeHello = new Function('neighbor', 'hello', 'OSPF_OPTION_O',
    `return neighbor | (${merge[1].replace('hello->options', 'hello')});`);
for (const negotiated of [false, true]) {
    for (const helloO of [false, true]) {
        const result = mergeHello(negotiated ? 0x40 : 0, (helloO ? 0x40 : 0) | 2, 0x40);
        assert.equal(!!(result & 0x40), negotiated);
        assert.equal(result & 2, 2);
    }
}
const dd = section(packet, 'static void ospf_db_desc(', 'static void ospf_ls_req(');
assert.match(dd, /if \(CHECK_FLAG\(dd->options, OSPF_OPTION_O\)\s*&& !CHECK_FLAG\(oi->ospf->config, OSPF_OPAQUE_CAPABLE\)\)[\s\S]*?UNSET_FLAG\(dd->options, OSPF_OPTION_O\);/);
assert.match(dd, /nbr->options = dd->options;[\s\S]*?NSM_NegotiationDone/);
assert.match(nsm, /static void nsm_clear_adj\([\s\S]*?UNSET_FLAG\(nbr->options, OSPF_OPTION_O\);/);

const ddProc = section(packet, 'static void ospf_db_desc_proc(', 'static int ospf_db_desc_is_dup(');
const request = section(packet, 'static void ospf_ls_req(', 'static struct list *ospf_ls_upd_list_lsa(');
const update = section(packet, 'static struct list *ospf_ls_upd_list_lsa(', 'static unsigned ospf_lsa_examin(');
const negativeGate = /if \(IS_OPAQUE_LSA\((lsah->type|ls_type)\)\s*&& \(!CHECK_FLAG\(oi->ospf->config, OSPF_OPAQUE_CAPABLE\)\s*\|\| !CHECK_FLAG\(nbr->options, OSPF_OPTION_O\)\)\)\s*\{([\s\S]*?)\n\s*\}/;
const positiveGate = /if \((CHECK_FLAG\(oi->ospf->config, OSPF_OPAQUE_CAPABLE\)\s*&& CHECK_FLAG\(nbr->options, OSPF_OPTION_O\))\)\s*\{/;
const isOpaque = type => type >= 9 && type <= 11;
function executeGate(expression) {
    const js = expression
        .replace(/IS_OPAQUE_LSA\((?:lsah->type|ls_type)\)/g, 'isOpaque(type)')
        .replace(/CHECK_FLAG\(oi->ospf->config, OSPF_OPAQUE_CAPABLE\)/g, 'local')
        .replace(/CHECK_FLAG\(nbr->options, OSPF_OPTION_O\)/g, 'neighbor');
    return new Function('type', 'local', 'neighbor', 'isOpaque', `return !!(${js});`);
}
for (const [name, text, event] of [['DD', ddProc, 'NSM_SeqNumberMismatch'], ['LSR', request, 'NSM_BadLSReq']]) {
    const match = text.match(negativeGate);
    assert(match, `${name} capability guard`);
    assert.match(match[2], /Opaque capability mismatch/);
    assert(match[2].includes(event));
    assert.match(match[2], /return;/);
    if (name === 'LSR') {
        assert.match(match[2], /list_delete\(&ls_upd\);/);
        assert(text.indexOf(match[0]) < text.indexOf('ospf_lsa_lookup('));
    } else {
        assert(text.indexOf(match[0]) < text.indexOf('ospf_ls_request_new('));
    }
    const reject = executeGate(match[0].slice(4, match[0].indexOf(') {')));
    for (const type of [1, 5, 9, 10, 11])
        for (const local of [false, true])
            for (const neighbor of [false, true])
                assert.equal(reject(type, local, neighbor, isOpaque), isOpaque(type) && !(local && neighbor), `${name} type=${type} local=${local} neighbor=${neighbor}`);
}
const updateMatch = update.match(positiveGate);
assert(updateMatch, 'LS Update capability guard');
assert.match(update, /else if \(IS_OPAQUE_LSA\(lsah->type\)\)\s*\{[\s\S]*?Opaque capability mismatch\?[\s\S]*?continue;/);
assert(update.indexOf(updateMatch[0]) < update.indexOf('ospf_lsa_new_and_data('));
const allowed = executeGate(updateMatch[1]);
for (const type of [1, 5, 9, 10, 11])
    for (const local of [false, true])
        for (const neighbor of [false, true]) {
            const rejected = !allowed(type, local, neighbor, isOpaque) && isOpaque(type);
            assert.equal(rejected, isOpaque(type) && !(local && neighbor));
        }

const compare = section(lsa, 'int ospf_lsa_different(', 'int ospf_lsa_flush_schedule(');
assert.match(compare, /if \(l1->size == OSPF_LSA_HEADER_SIZE\)\s*return 0;\s*assert\(l1->size > OSPF_LSA_HEADER_SIZE\);/);
assert.match(compare, /memcmp\(p1 \+ OSPF_LSA_HEADER_SIZE, p2 \+ OSPF_LSA_HEADER_SIZE,\s*l1->size - OSPF_LSA_HEADER_SIZE\)/);
const prefix = compare.slice(compare.indexOf('if (l1->data->options'), compare.indexOf('assert(l1->size >'))
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/l([12])->data->options/g, 'l$1.options')
    .replace(/l([12])->(size|flags)/g, 'l$1.$2')
    .replace(/IS_LSA_MAXAGE\((l[12])\)/g, '$1.maxage')
    .replace(/CHECK_FLAG\(\(l1.flags \^ l2.flags\), OSPF_LSA_RECEIVED\)/g, '((l1.flags ^ l2.flags) & OSPF_LSA_RECEIVED)');
const comparePrefix = new Function('l1', 'l2', 'OSPF_LSA_HEADER_SIZE', 'OSPF_LSA_RECEIVED', `${prefix}\nreturn null;`);
const original = { options: 0, size: 20, flags: 1, maxage: false };
const check = other => comparePrefix(original, other, 20, 1);
assert.equal(check({ ...original, sequence: 2 }), 0);
assert.equal(check({ ...original, options: 1 }), 1);
assert.equal(check({ ...original, maxage: true }), 1);
assert.equal(check({ ...original, flags: 0 }), 1);
assert.equal(check({ ...original, size: 24 }), 1);
assert.equal(comparePrefix({ ...original, size: 24 }, { ...original, size: 24 }, 20, 1), null);
assert.match(lsa, /old == NULL \|\| ospf_lsa_different\(old, lsa\)[\s\S]*?if \(old != NULL\)\s*ospf_discard_from_db\(ospf, lsdb, lsa\);[\s\S]*?ospf_lsdb_add\(lsdb, lsa\);/);

console.log('PASS: opaque capability gates, Hello/DD lifecycle and header-only comparison source-derived checks (not compiled ospfd)');