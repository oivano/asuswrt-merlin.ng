const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const packet = fs.readFileSync(path.join(root, 'release/src/router/frr-8.1/bgpd/bgp_packet.c'), 'utf8');
const bgpd = fs.readFileSync(path.join(root, 'release/src/router/frr-8.1/bgpd/bgpd.c'), 'utf8');
const receive = packet.slice(packet.indexOf('static int bgp_route_refresh_receive('),
    packet.indexOf('static int bgp_capability_receive('));
const callback = packet.slice(packet.indexOf('static int bgp_refresh_stalepath_timer_expire('),
    packet.indexOf('static int bgp_update_receive('));
const deletion = bgpd.slice(bgpd.indexOf('int peer_af_delete('), bgpd.indexOf('/* Peer comparison function'));

const guard = receive.match(/paf = peer_af_find\(peer, afi, safi\);\s*(if \(!peer->afc_nego\[afi\]\[safi\] \|\| !paf\) \{[\s\S]*?return BGP_PACKET_NOOP;\s*\})/);
assert(guard, 'both negotiation and peer_af must be checked');
const guardOffset = receive.indexOf(guard[0]);
assert(guardOffset > receive.indexOf('bgp_map_afi_safi_iana2int('));
for (const operation of ['if (size != BGP_MSG_ROUTE_REFRESH_MIN_SIZE',
    'PEER_STATUS_ORF_WAIT_REFRESH', 'SUBGRP_STATUS_FORCE_UPDATES',
    'PEER_STATUS_BORR_RECEIVED', 'thread_add_timer('])
    assert(guardOffset < receive.indexOf(operation), `${operation} follows admission`);
assert.match(receive, /thread_add_timer\(bm->master,\s*bgp_refresh_stalepath_timer_expire,\s*paf,/);
assert.match(callback, /paf = THREAD_ARG\(thread\);\s*if \(!paf \|\| !paf->peer\)\s*return 0;/);
assert.match(callback, /peer->t_refresh_stalepath = NULL;\s*if \(peer_af_find\(peer, afi, safi\) != paf\s*\|\| !peer->afc_nego\[afi\]\[safi\]\)\s*return 0;/);
assert.match(deletion, /if \(peer->t_refresh_stalepath\s*&& THREAD_ARG\(peer->t_refresh_stalepath\) == af\)\s*BGP_TIMER_OFF\(peer->t_refresh_stalepath\);/);
assert(deletion.indexOf('BGP_TIMER_OFF(peer->t_refresh_stalepath)') < deletion.indexOf('XFREE(MTYPE_BGP_PEER_AF, af)'));

let now = 0;
let logs = 0;
const context = {
    monotime: () => now,
    zlog_info: () => { logs++; },
    afi2str: value => value,
    safi2str: value => value,
    BGP_PACKET_NOOP: 'ignored',
    NULL: null,
};
const translated = guard[1].replace(/->/g, '.').replace(/time_t now =/g, 'let now =');
const admit = vm.runInNewContext(`(function() {
    let last_unnegotiated_log = 0, unnegotiated_logged = false;
    return function(peer, afi, safi, paf) { ${translated} return 'accepted'; };
})()`, context);
const peer = { host: 'neighbor', afc_nego: [[true, false]] };
const active = { afi: 0, safi: 0 };
for (const subtype of ['normal', 'BoRR', 'EoRR']) {
    assert.equal(admit(peer, 0, 1, null), 'ignored', `${subtype}: inactive family`);
    assert.equal(admit(peer, 0, 0, null), 'ignored', `${subtype}: missing object`);
    assert.equal(admit(peer, 0, 1, active), 'ignored', `${subtype}: not negotiated`);
    assert.equal(admit(peer, 0, 0, active), 'accepted', `${subtype}: valid family`);
}
assert.equal(logs, 1);
now = 59;
assert.equal(admit(peer, 0, 1, null), 'ignored');
assert.equal(logs, 1);
now = 60;
assert.equal(admit(peer, 0, 1, null), 'ignored');
assert.equal(logs, 2);
now = 1;
assert.equal(admit(peer, 0, 1, null), 'ignored');
assert.equal(logs, 3);

const cancelSource = deletion.match(/if \(peer->t_refresh_stalepath\s*&& THREAD_ARG\(peer->t_refresh_stalepath\) == af\)\s*BGP_TIMER_OFF\(peer->t_refresh_stalepath\);/)[0];
const cancel = vm.runInNewContext(`(function(peer, af) { ${cancelSource
    .replace(/->/g, '.')
    .replace(/THREAD_ARG\(([^)]+)\)/g, '$1.arg')
    .replace(/BGP_TIMER_OFF\(([^)]+)\)/g, '$1 = null')} })`);
const timerPeer = { t_refresh_stalepath: { arg: active } };
cancel(timerPeer, { afi: 0, safi: 1 });
assert.equal(timerPeer.t_refresh_stalepath.arg, active, 'deleting another family preserves the timer');
cancel(timerPeer, active);
assert.equal(timerPeer.t_refresh_stalepath, null, 'deleting the timer family cancels before free');

const session = { timer: null, flags: 0, alive: true };
function receiveModel(afi, safi, paf) {
    if (admit(peer, afi, safi, paf) === 'ignored') return;
    session.flags++;
    session.timer = { arg: paf, expires: 360 };
}
receiveModel(0, 1, null);
assert.deepEqual(session, { timer: null, flags: 0, alive: true });
if (session.timer && session.timer.expires <= 360)
    session.alive = Boolean(session.timer.arg);
assert.equal(session.alive, true, 'unnegotiated BoRR has no timer after 360 seconds');
receiveModel(0, 0, active);
assert.equal(session.timer.arg, active, 'negotiated BoRR still arms a timer');

console.log('PASS: BGP refresh admission, logging and timer lifetime source checks (not compiled bgpd)');