const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const base = 'release/src/router/frr-8.1/bgpd/';
const packet = read(base + 'bgp_packet.c');
const fsm = read(base + 'bgp_fsm.c');
const header = read(base + 'bgpd.h');
const route = read(base + 'bgp_route.c');
const vty = read(base + 'bgp_vty.c');
const plist = read('release/src/router/frr-8.1/lib/plist.c');
const groups = read(base + 'bgp_updgrp.c');

const start = packet.indexOf('static int bgp_route_refresh_receive(');
const end = packet.indexOf('\n}', start);
assert(start >= 0 && end > start);
const refresh = packet.slice(start, end);
const guardMatch = refresh.match(/if \((CHECK_FLAG\(peer->af_cap\[afi\]\[safi\],[\s\S]*?PEER_CAP_ORF_PREFIX_SM_OLD_RCV\)\)\))\) \{/);
assert(guardMatch, 'ORF parsing must have a negotiated capability guard');
const flagValues = {
    PEER_CAP_ORF_PREFIX_RM_ADV: 1,
    PEER_CAP_ORF_PREFIX_SM_RCV: 2,
    PEER_CAP_ORF_PREFIX_SM_OLD_RCV: 4,
};
const expression = guardMatch[1]
    .replace(/CHECK_FLAG\(peer->af_cap\[afi\]\[safi\],\s*(\w+)\)/g,
        (_, flag) => `(flags & ${flagValues[flag]})`)
    .replace(/ORF_TYPE_PREFIX_OLD/g, '2')
    .replace(/ORF_TYPE_PREFIX/g, '1');
const allowed = new Function('flags', 'orf_type', `return !!(${expression});`);
for (let flags = 0; flags < 8; flags++) {
    for (const type of [1, 2, 3]) {
        const expected = !!(flags & 1) &&
            ((type === 1 && !!(flags & 2)) || (type === 2 && !!(flags & 4)));
        assert.equal(allowed(flags, type), expected, `flags=${flags}, type=${type}`);
    }
}

const parseStart = refresh.indexOf(guardMatch[0]);
const lookup = refresh.indexOf('prefix_bgp_orf_lookup(afi, name)', parseStart);
const update = refresh.indexOf('updgrp_peer->orf_plist[afi][safi] =', lookup);
const defer = refresh.indexOf('if (when_to_refresh == REFRESH_DEFER)', update);
assert(parseStart >= 0 && lookup > parseStart && update > lookup && defer > update);
assert.match(refresh.slice(lookup, defer),
    /updgrp_peer->orf_plist\[afi\]\[safi\]\s*=\s*peer->orf_plist\[afi\]\[safi\];/);
assert.doesNotMatch(refresh.slice(lookup, update), /if\s*\(peer->orf_plist/);
assert.match(refresh, /if \(orf_len < 1\)\s*break;/,
    'one-byte REMOVE-ALL is accepted');
assert.match(refresh, /ORF_COMMON_PART_REMOVE_ALL[\s\S]*?prefix_bgp_orf_remove_all\(afi,\s*name\)/);
assert.match(refresh, /if \(!ok \|\| \(ok && ret != CMD_SUCCESS\)\)[\s\S]*?prefix_bgp_orf_remove_all\(afi,\s*name\)/);
assert.match(plist, /prefix_list_entry_delete\(plist, pentry, 1\)/);
assert.match(plist, /if \(plist->count == 0\)[\s\S]*?prefix_list_delete\(plist\)/);

assert.match(header, /snprintf\(name, size, "%d:%zu:%s:%s:%d:%d", peer->bgp->inst_type,\s*strlen\(instance\), instance, peer->host, afi, safi\)/);
assert.equal((packet.match(/bgp_orf_prefix_name\(/g) || []).length, 1);
assert.equal((fsm.match(/bgp_orf_prefix_name\(/g) || []).length, 1);
assert.equal((route.match(/bgp_orf_prefix_name\(/g) || []).length, 1);
assert.equal((vty.match(/bgp_orf_prefix_name\(/g) || []).length, 2);
assert.match(fsm, /peer->orf_plist\[afi\]\[safi\] = from_peer->orf_plist\[afi\]\[safi\];\s*from_peer->orf_plist\[afi\]\[safi\] = NULL;/);
const stop = fsm.slice(fsm.indexOf('int bgp_stop(struct peer *peer)'));
assert(stop.indexOf('update_group_remove_peer_afs(peer)') < stop.indexOf('prefix_bgp_orf_remove_all(afi, orf_name)'));
assert.match(stop, /if \(peer->orf_plist\[afi\]\[safi\]\)\s*\{[\s\S]*?prefix_bgp_orf_remove_all\(afi, orf_name\);\s*peer->orf_plist\[afi\]\[safi\] = NULL;/);
assert.match(groups, /dst->orf_plist\[afi\]\[safi\] = src->orf_plist\[afi\]\[safi\];/);

const syncStatement = refresh.slice(update, defer).match(
    /updgrp_peer->orf_plist\[afi\]\[safi\]\s*=\s*peer->orf_plist\[afi\]\[safi\];/)[0];
const sync = new Function('peer', 'conf', syncStatement
    .replace(/updgrp_peer->orf_plist\[afi\]\[safi\]/g, 'conf.list')
    .replace(/peer->orf_plist\[afi\]\[safi\]/g, 'peer.list'));
function announce(conf) {
    if (!conf.list)
        return 'unfiltered';
    assert(conf.list.alive, 'announcement must not access a freed list');
    return 'filtered';
}
for (const removal of ['remove-all', 'duplicate', 'malformed', 'last-entry']) {
    for (const deferred of [false, true]) {
        const peer = { list: { alive: true } };
        const conf = { list: null };
        sync(peer, conf);
        assert.equal(announce(conf), 'filtered');
        peer.list.alive = false;
        peer.list = null;
        sync(peer, conf);
        assert.equal(announce(conf), 'unfiltered', `${removal}, deferred=${deferred}`);
    }
}

console.log('PASS: ORF capability matrix, pointer synchronization, naming and teardown source contracts (not compiled bgpd)');