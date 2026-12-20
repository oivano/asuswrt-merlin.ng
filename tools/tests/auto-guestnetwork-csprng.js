const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const web = fs.readFileSync(path.join(root, 'release/src/router/httpd/web.c'), 'utf8');
const lan = fs.readFileSync(path.join(root, 'release/src/router/rc/lan.c'), 'utf8');

const handler = web.slice(web.indexOf('do_auto_guestnetwork_cgi'), web.indexOf('void\nresponse_nvram_config'));
assert.doesNotMatch(handler, /gen_guestnetwork_pass\s*\(/,
    'the weak prebuilt generator is not called by the guest-network handler');
assert.match(handler, /open\("\/dev\/urandom", O_RDONLY \| O_CLOEXEC\)/,
    'the handler opens the OS CSPRNG');
assert.match(handler, /read\(rfd, &sample, 1\)/,
    'the handler reads random bytes from the CSPRNG');
assert.match(handler, /while \(sample >= 224\)/,
    'the handler rejection-samples bytes into the printable alphabet');
assert.match(handler, /key\[n\] = '\\0'/,
    'the generated key is NUL terminated');
assert.match(handler, /random_source_failed/,
    'CSPRNG failure returns an error instead of weak data');

assert.match(lan, /disable_legacy_guestnetwork_keys\(\)/,
    'wireless restart invokes legacy guest-key remediation');
assert.match(lan, /static const char \*words\[\] = \{[\s\S]*"black"[\s\S]*"sunday"/,
    'legacy remediation covers the 12-word dictionary');
assert.match(lan, /snprintf\(weak_key,[\s\S]*words\[i\][\s\S]*words\[j\]/,
    'legacy remediation checks all 144 word pairs');
assert.match(lan, /nvram_set\(enabled_name, "0"\)/,
    'legacy weak keys disable their guest BSS');
assert.match(lan, /if \(changed\)[\s\S]*nvram_commit\(\)/,
    'legacy weak-key remediation persists the disabled BSS state');

console.log('PASS: auto guest network CSPRNG and legacy weak-key remediation (source contracts only)');
