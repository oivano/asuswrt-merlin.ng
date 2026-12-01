const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const services = read('release/src/router/rc/services.c');
const dhcp = read('release/src/router/rc/udhcpc.c');
const init = read('release/src/router/rc/init.c');
const makefile = read('release/src-rt/Makefile');
const baseConfig = read('release/src/router/busybox/config_base');

assert.match(services, /_start_telnetd\(int force\)\s*\{\s*return 1;\s*#if 0/);
assert.match(services, /int start_telnetd6\(void\)\s*\{\s*return 1;\s*\}/);
assert.match(services, /start_telnetd\(void\)\s*\{\s*return _start_telnetd\(0\);\s*\}/);
assert.doesNotMatch(dhcp, /restart_telnet6_if_lan_v6addr_changed|start_telnetd6/);
assert.doesNotMatch(services, /notify_rc\("restart_telnetd"\)/);
assert.match(init, /init_nvram2\(\);\s*nvram_set\("telnetd_enable", "0"\);/);

const accountStart = services.indexOf('/* Shell user */');
const accountEnd = services.indexOf('#ifdef RTCONFIG_SAMBASRV', accountStart);
assert.ok(accountStart >= 0 && accountEnd > accountStart);
const account = services.slice(accountStart, accountEnd);
assert.doesNotMatch(account, /telnetd_enable/);
assert.match(account, /if \(nvram_get_int\("sshd_enable"\) && nvram_get_int\("sshd_pass"\)\)/);
assert.match(account, /#else\s*if \(0\) \{\s*#endif/);

const optionsStart = makefile.indexOf('define BusyboxOptions');
const branchStart = makefile.indexOf('if [ "$(DSL)" = "y" ]; then', optionsStart);
const branchEnd = makefile.indexOf('\n\tfi;\n\tif [ "$(USB)"', branchStart);
assert.ok(optionsStart >= 0 && branchStart > optionsStart && branchEnd > branchStart);
const fragment = makefile.slice(branchStart, branchEnd)
    .replaceAll('$(DSL_TCLINUX)', 'y')
    .replaceAll('$(DSL)', 'y')
    .replaceAll('$(1)', '"$CONFIG_FILE"')
    .replace(/\\\n/g, '\n')
    .replace(/\\\s*$/, '');
assert.doesNotMatch(makefile.slice(optionsStart, makefile.indexOf('\nendef', optionsStart)),
    /echo "CONFIG_TELNETD=y"/);
assert.match(read('release/src-rt/platform.mak'), /define platformBusyboxOptions\s*endef/);

const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'telnet-config-'));
try {
    const configFile = path.join(directory, 'config');
    for (const initial of [baseConfig, baseConfig + '\nCONFIG_TELNETD=y\n']) {
        fs.writeFileSync(configFile, initial);
        const run = spawnSync('/bin/sh', ['-c', fragment], {
            env: { ...process.env, CONFIG_FILE: configFile }, encoding: 'utf8',
        });
        assert.equal(run.status, 0, run.stderr);
        const generated = fs.readFileSync(configFile, 'utf8');
        for (const symbol of ['TELNET', 'TFTP', 'FEATURE_TFTP_GET', 'FEATURE_TFTP_PUT']) {
            assert.match(generated, new RegExp(`^CONFIG_${symbol}=y$`, 'm'));
        }
        for (const symbol of ['TELNETD', 'FEATURE_TELNETD_STANDALONE', 'FEATURE_TELNETD_INETD_WAIT']) {
            assert.match(generated, new RegExp(`^# CONFIG_${symbol} is not set$`, 'm'));
            assert.doesNotMatch(generated, new RegExp(`^CONFIG_${symbol}=y$`, 'm'));
        }
    }
} finally {
    fs.rmSync(directory, { recursive: true, force: true });
}

console.log('PASS: telnet source contracts and DSL BusyBox configuration fragment; not firmware or hardware execution');