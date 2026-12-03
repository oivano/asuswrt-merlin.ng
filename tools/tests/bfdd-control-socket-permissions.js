const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const router = path.resolve(__dirname, '../../release/src/router');
const control = fs.readFileSync(path.join(router, 'frr-8.1/bfdd/control.c'), 'utf8');
const makefile = fs.readFileSync(path.join(router, 'Makefile'), 'utf8');

const start = control.indexOf('int control_init(const char *path)');
const init = control.slice(start, control.indexOf('void control_shutdown', start));
const restrictiveMask = init.indexOf('umval = umask(0117)');
const bind = init.indexOf('if (bind(sd,');
const successRestore = init.indexOf('umask(umval);', bind);

assert(start >= 0 && restrictiveMask >= 0 && bind > restrictiveMask);
assert(successRestore > bind);
assert.match(init.slice(bind, successRestore + 'umask(umval);'.length),
	/if \(bind\([\s\S]*?umask\(umval\);/);
assert.equal((init.match(/umask\(umval\);/g) || []).length, 2);
assert.match(makefile, /--enable-user=frr[\s\S]*?--enable-group=frr/);
assert.equal(0o777 & ~0o117, 0o660);

console.log('PASS: BFDD control socket mode is frr:frr-only (0660) and umask is restored');