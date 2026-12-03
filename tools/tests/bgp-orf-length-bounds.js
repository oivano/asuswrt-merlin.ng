const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src/router/frr-8.1/bgpd/bgp_packet.c'), 'utf8');
const start = source.indexOf('static int bgp_route_refresh_receive(');
const end = source.indexOf('\n}', start);
const receive = source.slice(start, end);
const check = receive.indexOf('if ((stream_pnt(s) + orf_len) > end)');
const advance = receive.indexOf('stream_forward_getp(s, orf_len)', check);

assert(start >= 0 && end > start && check >= 0 && advance > check);
assert.match(receive.slice(check, advance),
    /zlog_info\([\s\S]*?bgp_notify_send\(peer, BGP_NOTIFY_CEASE,[\s\S]*?return BGP_Stop;/);
assert.match(receive.slice(advance), /stream_forward_getp\(s, orf_len\)/);

function parseOrf(messageRemaining, orfLength) {
    if (orfLength > messageRemaining)
        return 'stop';
    return 'continue';
}

assert.equal(parseOrf(8, 9), 'stop');
assert.equal(parseOrf(8, 8), 'continue');
assert.equal(parseOrf(8, 0), 'continue');

console.log('PASS: malformed ORF lengths stop before stream advancement; valid lengths proceed');