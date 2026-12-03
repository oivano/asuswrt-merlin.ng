const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const base = path.join(root, 'release/src/router/frr-8.1/ospfd');
const source = fs.readFileSync(path.join(base, 'ospf_packet.c'), 'utf8');
const header = fs.readFileSync(path.join(base, 'ospf_packet.h'), 'utf8');
const constant = name => {
    const match = header.match(new RegExp(`^#define ${name}\\s+(\\d+)U`, 'm'));
    assert(match, `missing ${name}`);
    return Number(match[1]);
};
const max = constant('OSPF_MAX_PACKET_SIZE');
const ospfHeader = constant('OSPF_HEADER_SIZE');
const updateHeader = constant('OSPF_LS_UPD_MIN_SIZE');
const md5 = constant('OSPF_AUTH_MD5_SIZE');
const ipHeader = 20;

const allocationStart = source.indexOf('static struct ospf_packet *ospf_ls_upd_packet_new(');
const sendStart = source.indexOf('static void ospf_ls_upd_queue_send(');
const eventStart = source.indexOf('static int ospf_ls_upd_send_queue_event(');
assert(allocationStart >= 0 && sendStart > allocationStart && eventStart > sendStart);
const allocation = source.slice(allocationStart, sendStart);
const send = source.slice(sendStart, eventStart);
assert.match(allocation, /if \(size > OSPF_MAX_PACKET_SIZE\)\s*\{\s*flog_warn\(EC_OSPF_LARGE_LSA,[\s\S]*?list_delete_node\(update, ln\);\s*ospf_lsa_unlock\(&lsa\);\s*return NULL;/);
assert.match(source, /listnode_add\(rn->info,\s*ospf_lsa_lock\(lsa\)\)/);
assert.match(source, /list_delete_node\(update, node\);\s*ospf_lsa_unlock\(&lsa\);/);
assert.match(source, /ospf_ls_upd_queue_send\(oi, update, rn->p\.u\.prefix4, 0\)/);
assert.match(source, /ospf_ls_upd_queue_send\(oi, send_update_list,\s*rn->p\.u\.prefix4, 1\)/);

const sizeMatch = allocation.match(/size = (ntohs\(lsa->data->length\)\s*\+ \(oi->ifp->mtu - ospf_packet_max\(oi\)\)\s*\+ OSPF_LS_UPD_MIN_SIZE);/);
assert(sizeMatch, 'fragmented packet size expression missing');
const sizeExpression = sizeMatch[1]
    .replace('ntohs(lsa->data->length)', 'lsaLength')
    .replace('oi->ifp->mtu', 'mtu')
    .replace('ospf_packet_max(oi)', 'packetMax')
    .replace('OSPF_LS_UPD_MIN_SIZE', 'updateHeader');
const packetSize = new Function('lsaLength', 'mtu', 'packetMax', 'updateHeader',
    `return ${sizeExpression};`);
const outgoingSize = (length, auth) => packetSize(length, 1500,
    1500 - auth - ospfHeader - ipHeader, updateHeader);
const maxMd5Lsa = max - ipHeader - ospfHeader - updateHeader - md5;
assert.equal(maxMd5Lsa, 65471);
assert.equal(outgoingSize(maxMd5Lsa, md5), max);
assert.equal(outgoingSize(maxMd5Lsa + 1, md5), max + 1);
assert.equal(outgoingSize(65487, 0), max);
assert.equal(outgoingSize(65487, md5), max + md5);

const retry = send.match(/do \{[\s\S]*?\} while \(listcount\(update\)\);\s*if \(!op\)\s*return;/);
assert(retry, 'allocation failure must be handled before the header is built');
assert(send.indexOf(retry[0]) < send.indexOf('ospf_make_header('));
const selectPacket = new Function('update', 'oi', 'ospf_ls_upd_packet_new', 'listcount',
    `let count, op; ${retry[0]} return op;`);
function runQueue(lengths, auth) {
    const update = lengths.map(length => ({ length, locks: 1 }));
    const dropped = [];
    const packet = selectPacket(update, {}, queue => {
        const lsa = queue[0];
        if (outgoingSize(lsa.length, auth) > max) {
            queue.shift();
            lsa.locks--;
            dropped.push(lsa);
            return null;
        }
        return { lsa };
    }, queue => queue.length);
    return { update, dropped, packet };
}
let result = runQueue([65487, maxMd5Lsa, 100], md5);
assert.deepEqual(result.dropped.map(lsa => lsa.locks), [0]);
assert.equal(result.packet.lsa.length, maxMd5Lsa);
assert.deepEqual(result.update.map(lsa => lsa.length), [maxMd5Lsa, 100]);
result = runQueue([65487, 65486], md5);
assert.equal(result.packet, undefined);
assert.equal(result.update.length, 0);
assert.deepEqual(result.dropped.map(lsa => lsa.locks), [0, 0]);
result = runQueue([65487], 0);
assert.equal(result.packet.lsa.length, 65487);
assert.equal(result.dropped.length, 0);
assert.equal(selectPacket([1], {}, () => null, queue => queue.length), undefined);

console.log('PASS: oversized LSU size boundaries, queue progress and reference ownership (source-derived model, not compiled ospfd)');