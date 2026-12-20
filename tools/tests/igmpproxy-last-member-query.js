const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const request = fs.readFileSync(path.join(root, 'release/src/router/igmpproxy/src/request.c'), 'utf8');
const rttable = fs.readFileSync(path.join(root, 'release/src/router/igmpproxy/src/rttable.c'), 'utf8');
const header = fs.readFileSync(path.join(root, 'release/src/router/igmpproxy/src/igmpproxy.h'), 'utf8');
const callout = fs.readFileSync(path.join(root, 'release/src/router/igmpproxy/src/callout.c'), 'utf8');

assert.match(header, /int routeInLastMemberCheck\(uint32_t group\);/,
    'the last-member check helper is declared');
assert.match(rttable, /int routeInLastMemberCheck\(uint32_t group\)\s*\{[\s\S]*?ROUTESTATE_CHECK_LAST_MEMBER[\s\S]*?\}/,
    'the helper detects an active last-member query cycle');

const listenerCheck = request.indexOf('if(!routeHasListener(group, sourceVif->index))');
const duplicateCheck = request.indexOf('if(routeInLastMemberCheck(group))');
const allocation = request.indexOf('malloc(sizeof(GroupVifDesc))');
assert.ok(listenerCheck >= 0 && duplicateCheck > listenerCheck && allocation > duplicateCheck,
    'duplicate leaves are ignored after listener validation and before descriptor allocation');

const setMode = request.indexOf('setRouteLastMemberMode(group);');
assert.ok(setMode > allocation && setMode < request.indexOf('sendGroupSpecificMemberQuery(gvDesc);'),
    'the first leave starts last-member mode before the query');

assert.match(callout, /static void debugQueue\(\) \{[\s\S]*?if \(LogLevel < LOG_DEBUG\)[\s\S]*?return;/,
    'timer queue diagnostics stop before traversal when debug logging is off');

console.log('PASS: igmpproxy per-group leave deduplication and timer debug guard (source contracts only)');
