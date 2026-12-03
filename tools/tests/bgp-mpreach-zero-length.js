const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const base = path.resolve(__dirname, '../../release/src/router/frr-8.1/bgpd');
const attr = fs.readFileSync(path.join(base, 'bgp_attr.c'), 'utf8');
const packet = fs.readFileSync(path.join(base, 'bgp_packet.c'), 'utf8');

const reachStart = attr.indexOf('int bgp_mp_reach_parse(');
const reachEnd = attr.indexOf('/* Multiprotocol unreachable parse */', reachStart);
const reach = attr.slice(reachStart, reachEnd);
const eorStart = packet.indexOf('/* EoR checks');
const eorEnd = packet.indexOf('/* Cleanup attribute intern', eorStart);
const eor = packet.slice(eorStart, eorEnd);

assert.match(reach, /if \(!nlri_len\)[\s\S]*?return bgp_attr_malformed\(args, BGP_NOTIFY_UPDATE_MAL_ATTR, 0\);/);
assert.doesNotMatch(reach, /return BGP_ATTR_PARSE_EOR/);
assert.match(eor, /if \(!update_len && !withdraw_len && nlris\[NLRI_MP_UPDATE\]\.length == 0\)/);
assert.doesNotMatch(eor, /attr_parse_ret == BGP_ATTR_PARSE_EOR/);
assert.match(eor, /attr\.flag & ATTR_FLAG_BIT\(BGP_ATTR_MP_UNREACH_NLRI\)[\s\S]*?nlris\[NLRI_MP_WITHDRAW\]\.length == 0/);
assert.match(attr, /case BGP_ATTR_MP_REACH_NLRI:[\s\S]*?bgp_notify_send_with_data\(peer, BGP_NOTIFY_UPDATE_ERR, subcode/);

console.log('PASS: empty MP_REACH is rejected; empty MP_UNREACH EOR remains supported');