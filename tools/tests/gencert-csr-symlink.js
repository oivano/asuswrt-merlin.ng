#!/usr/bin/env node
'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.join(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const source = read('release/src/router/httpd/gencert.sh');
const busyboxConfig = read('release/src/router/busybox/config_base');
const init = read('release/src/router/rc/init.c');
const rootprep = read('release/src/router/misc/rootprep.sh');

assert.match(busyboxConfig, /^# CONFIG_MKTEMP is not set$/m);
assert.doesNotMatch(source, /\bmktemp\b/);
assert.match(source, /^cd \/etc$/m);
assert.match(rootprep, /^ln -sf tmp\/etc etc$/m);
assert.match(init, /static const char \*mkd\[\] = \{[\s\S]*?"\/tmp\/etc"[\s\S]*?NULL\s*\};\s*umask\(0\);\s*for \(i = 0; mkd\[i\]; \+\+i\) \{\s*mkdir\(mkd\[i\], 0755\);/);
assert.match(source, /^CSR_FILE=\/etc\/https_srv\.csr$/m);
assert.doesNotMatch(source, /CSR_DIR|CSR_TRY|\/tmp\/(?:gencert\.|https_srv\.csr)/);
assert.match(source, /exec 9>>\/var\/run\/gencert\.lock \|\| exit 1[\s\S]*?flock -n 9/);
assert.match(source, /CSR_FILE=\/etc\/https_srv\.csr\s+rm -f "\$\{CSR_FILE\}" \|\| exit 1\s+cleanup_csr\(\) \{\s*rm -f "\$\{CSR_FILE\}"\s*\}\s*trap cleanup_csr 0/);
assert.match(source, /openssl req -new\s*\\[\s\S]*?-batch -out "\$\{CSR_FILE\}" -key \$\{HTTPD_GEN_KEY\}/);
assert.match(source, /openssl x509 -req\s*\\[\s\S]*?-extfile ssl_server\.ext -in "\$\{CSR_FILE\}"/);
assert(source.indexOf('rm -f "${CSR_FILE}" || exit 1') < source.indexOf('openssl req -new'));

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gencert-csr-test-'));
try {
    const bin = path.join(tempRoot, 'bin');
    const etc = path.join(tempRoot, 'etc');
    const csr = path.join(etc, 'https_srv.csr');
    const log = path.join(tempRoot, 'openssl.log');
    fs.mkdirSync(bin);
    fs.mkdirSync(etc);
    fs.writeFileSync(csr, 'stale request\n');
    for (const file of ['openssl.cnf', 'cacert_gen.pem', 'cakey_gen.pem', 'cacert.pem', 'cakey.pem'])
        fs.writeFileSync(path.join(etc, file), 'fixture\n');

    fs.writeFileSync(path.join(bin, 'nvram'), `#!/bin/sh
case "$1:$2" in
    get:le_enable) echo 0 ;;
    get:http_enable) echo 1 ;;
esac
`, { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'logger'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'openssl'), `#!/bin/sh
operation=$1
shift
output=
input=
request=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -out) output=$2; shift ;;
        -in) input=$2; shift ;;
        -req) request=1 ;;
    esac
    shift
done
case "$operation:$request" in
    req:0)
        [ "$output" = "$TEST_CSR" ] && [ ! -e "$output" ] || exit 10
        printf 'fresh request\\n' > "$output" || exit 11
        printf 'request\\n' >> "$TEST_OPENSSL_LOG" ;;
    x509:1)
        [ "$input" = "$TEST_CSR" ] && [ "$(cat "$input")" = 'fresh request' ] || exit 12
        printf 'signed\\n' >> "$TEST_OPENSSL_LOG"
        printf 'certificate\\n' > "$output" ;;
    x509:0|pkey:0) printf 'public key\\n' ;;
    genrsa:0|ecparam:0) printf 'private key\\n' > "$output" ;;
esac
`, { mode: 0o755 });

    const sandboxSource = source.replaceAll('/etc', etc)
        .replace('/var/run/gencert.lock', path.join(tempRoot, 'gencert.lock'))
        .replaceAll('/tmp/cert.csr', path.join(tempRoot, 'cert.csr'));
    const result = spawnSync('/bin/bash', ['-s'], {
        input: sandboxSource,
        encoding: 'utf8',
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, TEST_CSR: csr, TEST_OPENSSL_LOG: log }
    });
    assert.strictEqual(result.status, 0, result.stderr || result.stdout);
    assert.strictEqual(fs.readFileSync(log, 'utf8'), 'request\nsigned\n');
    assert.strictEqual(fs.readFileSync(path.join(etc, 'cert_gen.pem'), 'utf8'), 'certificate\n');
    assert.strictEqual(fs.existsSync(csr), false, 'exit trap must remove the request');
} finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
}

console.log('gencert CSR fixed-path regression passed');