const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { execFileSync, spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'release/src/router/libovpn/openvpn_setup.c'), 'utf8');
const web = fs.readFileSync(path.join(root, 'release/src/router/httpd/web.c'), 'utf8');
const pkitoolPath = path.join(root, 'release/src/router/easy-rsa/2.0/pkitool');
const pkitool = fs.readFileSync(pkitoolPath, 'utf8');
assert.match(pkitool, /--server\s*\) REQ_EXT="\$REQ_EXT -extensions v3_req"\s*CA_EXT="\$CA_EXT -extensions server"/);
const match = source.match(/static int ovpn_generate_server_certificates\(int unit, int key_size\)\s*\{([\s\S]*?)\n\}/);
assert.ok(match, 'private certificate-script helper exists');
const helper = match[1];
const exportStart = web.indexOf('do_server_ovpn_file(char *url, FILE *stream)');
const exportEnd = web.indexOf('\nstatic void\ndo_upload_server_ovpn_cert_post', exportStart);

assert.ok(exportStart >= 0 && exportEnd > exportStart, 'OpenVPN server export handler exists');
const exportHandler = web.slice(exportStart, exportEnd);

assert.doesNotMatch(web, /OPENVPN_EXPORT_FILE|\/tmp\/server_ovpn\.cert/);
assert.match(exportHandler, /char export_dir\[\] = "\/tmp\/server-ovpn-XXXXXX"/);
assert.match(exportHandler, /mkdtemp\(export_dir\)/);
assert.match(exportHandler, /lstat\(export_dir, &st\)[\s\S]*?st\.st_uid != 0[\s\S]*?st\.st_mode & 077/);
assert.match(exportHandler, /open\(export_file, O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW, 0600\)/);
assert.match(exportHandler, /fstat\(fd, &st\)[\s\S]*?S_ISREG\(st\.st_mode\)[\s\S]*?st\.st_nlink != 1[\s\S]*?fchmod\(fd, 0600\)/);
assert.match(exportHandler, /if \(system\(cmd\) == 0\)\s*do_file\(export_file, stream\)/);
assert.match(exportHandler, /unlink\(export_file\);\s*rmdir\(export_dir\);/);
assert.match(exportHandler, /"extra",\s*"static",/);

const page = fs.readFileSync(path.join(root, 'release/src/router/www/Advanced_VPN_OpenVPN.asp'), 'utf8');
const renewal = page.slice(page.indexOf('function renewCert() {'), page.indexOf('function selectImportFile() {'));
assert.match(renewal, /function renewCert\(\)/);

function exerciseRenewal(unit, mode, scenario) {
    const material = `vpn_crt_server${unit}_${mode === 'secret' ? 'static' : 'ca'}`;
    const pending = [], alerts = [], requests = [];
    let reads = 0;
    const context = {
        openvpn_unit: String(unit),
        confirm: () => true,
        alert: message => alerts.push(message),
        setTimeout: callback => pending.push(callback),
        updateCRTValue: () => { },
        httpApi: { nvramGet: keys => ({ [keys[0]]: '2', isError: false }) },
    };
    context.window = context;
    context.$ = () => ({ hide() { }, show() { } });
    context.$.ajax = options => {
        if (options.url === '/applyapp.cgi') {
            requests.push(JSON.parse(decodeURIComponent(options.data)));
            if (scenario === 'post-error') options.error();
            else options.success({ run_service: requests[0].rc_service });
            return;
        }
        assert.equal(options.url, '/ajax_openvpn_server.asp');
        if (scenario === 'read-error' && reads === 0) {
            options.error();
            return;
        }
        context[material] = [reads++ === 0 || scenario === 'unchanged' ? 'old' : 'new'];
        if (options.success) options.success();
        if (options.complete) options.complete({}, 'success');
    };
    const script = renewal.replace(/<% nvram_get\("vpn_server_crypt"\); %>/g, mode)
        .replace(/<#vpn_ipsec_update_cert_fail#>/g, 'renewal failed');
    vm.runInNewContext(`${script}\nrenewCert();`, context);
    while (pending.length) pending.shift()();
    return { requests, alerts };
}

for (const unit of [1, 2]) {
    for (const mode of ['secret', 'tls']) {
        const { requests, alerts } = exerciseRenewal(unit, mode, 'success');
        assert.equal(requests.length, 1);
        assert.equal(requests[0].rc_service, `restart_vpnserver${unit}`);
        const fields = mode === 'secret' ? ['static'] : ['ca', 'crt', 'key', 'dh', 'crl', 'extra'];
        assert.deepEqual(Object.keys(requests[0]).filter(key => key.startsWith('vpn_crt_')).sort(),
            fields.map(field => `vpn_crt_server${unit}_${field}`).sort());
        assert.match(alerts[0], /Regenerated/);
    }
}
for (const scenario of ['read-error', 'post-error', 'unchanged'])
    assert.deepEqual(exerciseRenewal(1, 'secret', scenario).alerts, ['renewal failed']);

assert.match(helper, /mkdtemp\(directory\)/);
assert.match(helper, /S_ISDIR\(st\.st_mode\).*st\.st_uid != 0/);
assert.match(helper, /st\.st_mode & 0777\) != 0700/);
assert.match(helper, /mkstemp\(script_path\)/);
assert.match(helper, /S_ISREG\(st\.st_mode\).*st\.st_uid != 0/);
assert.match(helper, /st\.st_nlink != 1/);
assert.match(helper, /fchmod\(fd, 0700\)/);
assert.match(helper, /fdopen\(fd, "w"\)/);
assert.match(helper, /ferror\(fp\)/);
assert.match(helper, /result = eval\(script_path\)/);
assert.match(helper, /set -e/);
assert.match(helper, /export HOME=\\"\$KEY_DIR\\"/);
assert.match(source, /if \(ovpn_generate_server_certificates\(unit, sconf->tls_keysize \? 2048 : 1024\) != 0\)[\s\S]*?fclose\(fp_client\);\s*return;/);
assert.ok(helper.indexOf('fclose(fp)') < helper.indexOf('eval(script_path)'), 'script closes before execution');
assert.match(helper, /unlink\(script_path\)/);
assert.match(helper, /rmdir\(directory\)/);
assert.doesNotMatch(source, /\/tmp\/genvpncert\.sh/);
assert.doesNotMatch(helper, /fopen|chmod\(script_path, 0700\)/);
assert.match(source, /ovpn_generate_server_certificates\(unit, sconf->tls_keysize \? 2048 : 1024\)/);
assert.match(helper, /pkitool --initca/);
assert.match(helper, /pkitool --server server/);
assert.match(helper, /pkitool client/);

const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'openvpn-cert-script-'));
try {
    function runGeneratedScript(name, removeHome) {
        const keyDir = path.join(temporary, name);
        fs.mkdirSync(keyDir, { mode: 0o700 });
        const statements = [...helper.matchAll(/fprintf\(fp,\s*("(?:\\.|[^"\\])*")(?:,\s*([^;]+?))?\);/g)];
        assert(statements.length > 10, 'certificate generator script statements');
        let script = statements.map(statement => {
            let value = JSON.parse(statement[1]);
            const argument = statement[2];
            if (argument === 'unit') value = value.replace('%d', '1');
            else if (argument === 'key_size') value = value.replace('%d', '2048');
            else if (argument === 'nvram_safe_get("productid")') value = value.replace('%s', 'DSL-AC68U');
            else assert.equal(argument, undefined, `unexpected script argument: ${argument}`);
            return value;
        }).join('');
        if (removeHome) script = script.replace('export HOME="$KEY_DIR"\n', '');
        script = script.replace(/\/etc\/openvpn\/server1/g, keyDir)
            .replace('/rom/easy-rsa/openssl-1.0.0.cnf', path.join(root, 'release/src/router/easy-rsa/2.0/openssl-1.0.0.cnf'))
            .replace(/\/rom\/easy-rsa\/pkitool/g, pkitoolPath);
        const result = spawnSync('/bin/sh', [], { input: script, env: { HOME: '/proc', PATH: process.env.PATH }, encoding: 'utf8' });
        assert.equal(result.error, undefined);
        return { result, keyDir };
    }
    const oldHome = runGeneratedScript('readonly-home', true);
    assert.notEqual(oldHome.result.status, 0, 'old script must fail with an unwritable HOME');
    const serviceHome = runGeneratedScript('service-home', false);
    assert.equal(serviceHome.result.status, 0, serviceHome.result.stderr);
    for (const [file, purpose] of [['server.crt', 'sslserver'], ['client.crt', 'sslclient']])
        execFileSync('openssl', ['verify', '-CAfile', path.join(serviceHome.keyDir, 'ca.crt'),
            '-purpose', purpose, path.join(serviceHome.keyDir, file)], { stdio: 'pipe' });

    const generatedKeys = path.join(temporary, 'generated-keys');
    fs.mkdirSync(generatedKeys);
    fs.writeFileSync(path.join(generatedKeys, 'index.txt'), '');
    fs.writeFileSync(path.join(generatedKeys, 'serial'), '1000\n');
    const environment = {
        ...process.env, OPENSSL: 'openssl', GREP: 'grep', KEY_DIR: generatedKeys,
        KEY_CONFIG: path.join(root, 'release/src/router/easy-rsa/2.0/openssl-1.0.0.cnf'),
        KEY_SIZE: '2048', CA_EXPIRE: '3650', KEY_EXPIRE: '3650', KEY_COUNTRY: 'TW',
        KEY_PROVINCE: 'TW', KEY_CITY: 'Taipei', KEY_ORG: 'ASUS',
        KEY_EMAIL: 'me@asusrouter.lan', KEY_OU: 'Home/Office', KEY_CN: 'DSL-AC68U'
    };
    execFileSync('/bin/sh', [pkitoolPath, '--initca'], { env: environment, stdio: 'pipe' });
    execFileSync('/bin/sh', [pkitoolPath, '--server', 'server'], { env: environment, stdio: 'pipe' });
    execFileSync('/bin/sh', [pkitoolPath, 'client'], { env: { ...environment, KEY_CN: '' }, stdio: 'pipe' });
    for (const [file, purpose] of [['server.crt', 'sslserver'], ['client.crt', 'sslclient']])
        execFileSync('openssl', ['verify', '-CAfile', path.join(generatedKeys, 'ca.crt'),
            '-purpose', purpose, path.join(generatedKeys, file)], { stdio: 'pipe' });

    const failedKeys = path.join(temporary, 'failed-keys');
    fs.mkdirSync(failedKeys);
    fs.writeFileSync(path.join(failedKeys, 'ca.crt'), 'fixture');
    fs.writeFileSync(path.join(failedKeys, 'ca.key'), 'fixture');
    const failedGeneration = spawnSync('/bin/sh', [pkitoolPath, '--server', 'server'], {
        env: {
            ...process.env, OPENSSL: '/bin/false', GREP: 'grep', KEY_DIR: failedKeys,
            KEY_CONFIG: path.join(root, 'release/src/router/easy-rsa/2.0/openssl-1.0.0.cnf'),
            KEY_SIZE: '2048', KEY_CN: 'test', KEY_ORG: 'test', KEY_EXPIRE: '3650'
        },
        encoding: 'utf8',
    });
    assert.equal(failedGeneration.error, undefined);
    assert.notEqual(failedGeneration.status, 0, 'failed certificate request must report failure');

    const list = exportHandler.match(/char \*lists\[\] = \{([\s\S]*?)NULL/);
    assert(list, 'export archive list exists');
    const suffixes = [...list[1].matchAll(/"([a-z_]+)"/g)].map(entry => entry[1]);
    const archiveDir = path.join(temporary, 'archive-input');
    fs.mkdirSync(archiveDir);
    for (const suffix of ['static', 'ca', 'extra'])
        fs.writeFileSync(path.join(archiveDir, `vpn_crt_server1_${suffix}`), `fixture ${suffix}\n`);
    const archive = path.join(temporary, 'server_ovpn.cert');
    const entries = suffixes.map(suffix => `vpn_crt_server1_${suffix}`)
        .filter(name => fs.existsSync(path.join(archiveDir, name)));
    execFileSync('tar', ['czf', archive, '-C', archiveDir, ...entries]);
    const archived = execFileSync('tar', ['tzf', archive], { encoding: 'utf8' }).trim().split('\n');
    assert.deepEqual(archived.sort(), ['vpn_crt_server1_ca', 'vpn_crt_server1_extra', 'vpn_crt_server1_static']);

    const target = path.join(temporary, 'target');
    const legacy = path.join(temporary, 'genvpncert.sh');
    const originalTarget = 'target sentinel\n';
    fs.writeFileSync(target, originalTarget);
    fs.symlinkSync(target, legacy);

    const writePrivateScript = () => {
        const directory = fs.mkdtempSync(path.join(temporary, 'private-'));
        assert.equal(fs.statSync(directory).mode & 0o777, 0o700);
        const filename = path.join(directory, 'genvpncert.XXXXXX');
        const descriptor = fs.openSync(filename,
            fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW,
            0o600);
        try {
            fs.fchmodSync(descriptor, 0o700);
            fs.writeSync(descriptor, '#!/bin/sh\n');
            const stat = fs.fstatSync(descriptor);
            assert.equal(stat.nlink, 1);
            assert.equal(stat.mode & 0o777, 0o700);
        } finally {
            fs.closeSync(descriptor);
        }
        return { directory, filename };
    };

    const first = writePrivateScript();
    assert.equal(fs.readFileSync(target, 'utf8'), originalTarget);
    assert.equal(fs.lstatSync(legacy).isSymbolicLink(), true);
    fs.rmSync(first.directory, { recursive: true });

    fs.unlinkSync(legacy);
    const attackerContent = 'attacker-owned file\n';
    fs.writeFileSync(legacy, attackerContent, { mode: 0o600 });
    const second = writePrivateScript();
    assert.equal(fs.readFileSync(legacy, 'utf8'), attackerContent);
    fs.rmSync(second.directory, { recursive: true });
    console.log('PASS: private exclusive script creation leaves legacy symlink targets and files unchanged');
} finally {
    fs.rmSync(temporary, { recursive: true, force: true });
}