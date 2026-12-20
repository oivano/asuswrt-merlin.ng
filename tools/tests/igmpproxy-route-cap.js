const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const tablePath = path.join(root, 'release/src/router/igmpproxy/src/rttable.c');
const source = fs.readFileSync(tablePath, 'utf8');

const insertStart = source.indexOf('int insertRoute(uint32_t group, int ifx, uint32_t source)');
assert(insertStart >= 0, 'insertRoute must exist');
const insertEnd = source.indexOf('\n}\n', source.indexOf('logRouteTable("Insert Route")', insertStart));
assert(insertEnd > insertStart, 'insertRoute must have a bounded function extent');
const insertSource = source.slice(insertStart, insertEnd);

const fullStart = insertSource.indexOf('if (routeCount() >= MAX_ROUTE_ENTRIES)');
assert(fullStart >= 0, 'insertRoute must enforce the global route limit');
const fullBranch = insertSource.slice(fullStart);

assert(fullBranch.includes('if (ifx >= 0)'),
    'only real downstream joins may evict a route');
assert(fullBranch.includes('route->vifBits == 0'),
    'eviction must be limited to routes with no downstream listeners');

const victimStart = fullBranch.indexOf('if (victim == NULL)');
assert(victimStart >= 0, 'the eviction branch must handle a missing victim');
const victimBlock = fullBranch.slice(victimStart);
const refusalIndex = victimBlock.indexOf('return 0;');
const removalIndex = victimBlock.indexOf('removeRoute(victim)');
assert(refusalIndex >= 0, 'the table limit branch must retain its refusal');
assert(removalIndex >= 0, 'a victim must be removed when available');
assert(removalIndex > refusalIndex,
    'removeRoute must be in the success path after the null-victim refusal');

console.log('PASS: IGMP proxy route-cap eviction source contracts');
