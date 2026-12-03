const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src/router/frr-8.1/bgpd/bgp_labelpool.c'), 'utf8');
const start = source.indexOf('void bgp_lp_event_chunk(');
const end = source.indexOf('\nvoid ', start + 1);
const handler = source.slice(start, end);
const stale = handler.indexOf('if (skiplist_search(lp->ledger, labelid, (void **)&lcb))');
const unlock = handler.indexOf('check_bgp_lu_cb_unlock(', stale);

assert(start >= 0 && end > start && stale >= 0 && unlock > stale);
assert.match(handler.slice(stale, handler.indexOf('goto finishedrequest;', stale)),
    /check_bgp_lu_cb_unlock\(&lf->lcb\)/);
assert.doesNotMatch(handler.slice(stale, handler.indexOf('goto finishedrequest;', stale)),
    /check_bgp_lu_cb_unlock\(lcb\)/);
assert.match(source, /static void check_bgp_lu_cb_unlock\(struct lp_lcb \*lcb\)[\s\S]*?lcb->type/);

console.log('PASS: stale labelpool requests unlock from their FIFO callback copy');