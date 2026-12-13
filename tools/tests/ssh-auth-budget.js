const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const listener = read('release/src/router/dropbear/src/svr-main.c');
const localOptions = read('release/src/router/dropbear/localoptions.h');
const session = read('release/src/router/dropbear/src/common-session.c');
const ssh = read('release/src/router/rc/ssh.c');
const ui = read('release/src/router/www/Advanced_System_Content.asp');
const auth = read('release/src/router/dropbear/src/svr-authpasswd.c');
const httpd = read('release/src/router/httpd/httpd.c');
const sharedBudget = read('release/src/router/shared/login_budget.c');
const defaults = read('release/src/router/shared/defaults.c');
const configDefaults = read('release/src/router/cfg_mnt/cfg_param.h');
const constants = Object.fromEntries([...listener.matchAll(/^#define (SSH_SOURCE_\w+) (\d+)$/gm)]
    .map(match => [match[1], Number(match[2])]));
assert.deepEqual(constants, {
    SSH_SOURCE_SLOTS: 64, SSH_SOURCE_CONNECTIONS: 20, SSH_SOURCE_WINDOW: 60, SSH_SOURCE_BLOCK: 300,
});
const functionStart = listener.indexOf('static int ssh_source_allowed(');
const functionEnd = listener.indexOf('\nstatic void main_noinetd(', functionStart);
assert.ok(functionStart > 0 && functionEnd > functionStart);
let body = listener.slice(functionStart, functionEnd);
body = body.replace(/static int ssh_source_allowed\(const char \*host, time_t now\)/,
    'function ssh_source_allowed(host, now)')
    .replace(/struct ssh_source_budget \*budget = NULL;/, 'let budget = null;')
    .replace(/struct ssh_source_budget \*oldest = NULL;/, 'let oldest = null;')
    .replace(/size_t source_index;/, 'let source_index;')
    .replace(/struct ssh_source_budget \*entry = &ssh_source_budgets\[source_index\];/,
        'let entry = ssh_source_budgets[source_index];')
    .replace(/sizeof\(ssh_source_budgets\[0\]\.host\)/g, '128')
    .replace(/strlen\(host\)/g, 'host.length')
    .replace(/strcmp\(([^,]+), host\)/g, '($1 === host ? 0 : 1)')
    .replace(/strcpy\(budget->host, host\);/, 'budget.host = host;')
    .replace(/->/g, '.')
    .replace(/\bNULL\b/g, 'null');
const makeLimiter = () => {
    const context = vm.createContext({
        ...constants,
        ssh_source_budgets: Array.from({ length: constants.SSH_SOURCE_SLOTS }, () => ({
            host: '', started: 0, blocked_until: 0, connections: 0,
        })),
    });
    vm.runInContext(body, context);
    return context.ssh_source_allowed;
};

for (const source of ['192.0.2.1', '2001:db8::1', '::ffff:192.0.2.1']) {
    const allowed = makeLimiter();
    const burst = constants.SSH_SOURCE_CONNECTIONS;
    for (let attempt = 0; attempt < burst; attempt++) assert.equal(allowed(source, 100 + attempt), 1);
    assert.equal(allowed(source, 100 + burst), 0);
    assert.equal(allowed(source, 100 + burst + 299), 0);
    assert.equal(allowed('198.51.100.2', 101 + burst), 1);
    assert.equal(allowed(source, 100 + burst + 300), 1);
}
const expiry = makeLimiter();
for (let attempt = 0; attempt < constants.SSH_SOURCE_CONNECTIONS; attempt++) assert.equal(expiry('192.0.2.1', 0), 1);
assert.equal(expiry('192.0.2.1', 60), 1);
const full = makeLimiter();
for (let source = 0; source < 64; source++) {
    for (let attempt = 0; attempt < constants.SSH_SOURCE_CONNECTIONS; attempt++) assert.equal(full(`2001:db8::${source}`, 100), 1);
    assert.equal(full(`2001:db8::${source}`, 100), 0);
}
assert.equal(full('198.51.100.1', 101), 1,
    'a new source remains admissible when every slot is blocked');
assert.equal(full('198.51.100.2', 399), 1,
    'table saturation must not deny unrelated sources during the block window');
assert.equal(full('2001:db8::1', 101), 0);
assert.equal(full('198.51.100.1', 400), 1);
assert.equal(makeLimiter()(null, 0), 0);
assert.equal(makeLimiter()('x'.repeat(128), 0), 0);

assert.match(localOptions, /#define MAX_UNAUTH_PER_IP 3/);
assert.match(localOptions, /#define MAX_UNAUTH_CLIENTS 30/);
assert.match(localOptions, /#define AUTH_TIMEOUT 30/);
assert.match(session, /elapsed\(now, ses\.connect_time\) >= AUTH_TIMEOUT/);
assert.match(session, /update_timeout\(AUTH_TIMEOUT, now, ses\.connect_time, &timeout\)/);
const unauthGuard = listener.match(/if \((num_unauthed_total >= MAX_UNAUTH_CLIENTS\s+\|\| num_unauthed_for_addr >= MAX_UNAUTH_PER_IP)\)/)[1];
const unauthRejected = (total, perSource) => vm.runInNewContext(unauthGuard, {
    num_unauthed_total: total, MAX_UNAUTH_CLIENTS: 30,
    num_unauthed_for_addr: perSource, MAX_UNAUTH_PER_IP: 3,
});
assert.equal(unauthRejected(9, 0), false);
assert.equal(unauthRejected(29, 0), false);
assert.equal(unauthRejected(30, 0), true);
assert.equal(unauthRejected(9, 3), true);

const admission = listener.indexOf('if (!ssh_source_allowed(source_key, monotonic_now()))');
assert.ok(admission > listener.indexOf('childsock = accept('));
assert.ok(admission < listener.indexOf('fork_ret = fork();'));
assert.match(listener, /#if NON_INETD_MODE\s+#define SSH_SOURCE_SLOTS/);
assert.match(listener, /getaddrstring\(&remoteaddr, &remote_host, NULL, 0\)/);
assert.match(listener, /entry->connections && now >= entry->blocked_until &&\s*\(!oldest \|\| entry->last_seen < oldest->last_seen\)/);
assert.doesNotMatch(listener, /if \(entry->connections && \(!oldest/);
assert.match(ssh, /if \(nvram_get_int\("sshd_enable"\) == 1 \|\| !nvram_get_int\("sshd_pass"\)\)\s+dropbear_argv\[index\+\+\] = "-s"/);
assert.doesNotMatch(ssh, /"-i"/);
assert.match(sharedBudget, /#define LOGIN_BUDGET_CAPACITY 5/);
assert.match(sharedBudget, /#define LOGIN_BUDGET_REFILL_SECONDS 30/);
assert.match(sharedBudget, /file_lock\("httpd-login-budget"\)/);
assert.match(httpd, /httpd_login_attempt_admit\(unsigned int \*retry_after\)\s*\{[\s\S]*?scope = LOGIN_BUDGET_LAN;[\s\S]*?scope = LOGIN_BUDGET_WAN;[\s\S]*?scope = LOGIN_BUDGET_UNKNOWN;[\s\S]*?return shared_login_attempt_admit\(scope, retry_after\);\s*\}/);
const passwordAdmission = auth.indexOf('shared_login_attempt_admit(LOGIN_BUDGET_SSH, &retry_after)');
const passwordVerification = auth.indexOf('testcrypt = crypt(password, passwdcrypt)');
assert(passwordAdmission >= 0 && passwordAdmission < passwordVerification);
assert.match(auth.slice(auth.indexOf('password = buf_getstring'), passwordAdmission), /if \(valid_user\)/);
assert.match(defaults, /\{ "sshd_pass", "0",/);
assert.match(configDefaults, /\{ "sshd_pass",\s*FT_TIME,\s*SUBFT_SSH_SERVER,\s*"0"\}/);
for (const mode of [1, 2]) {
    for (const passwords of [0, 1]) {
        const expression = ssh.match(/if \((nvram_get_int\("sshd_enable"\).*?)\)\s+dropbear_argv\[index\+\+\] = "-s"/)[1];
        const keyOnly = vm.runInNewContext(expression, {
            nvram_get_int: name => name === 'sshd_enable' ? mode : passwords,
        });
        assert.equal(Boolean(keyOnly), mode === 1 || passwords === 0);
    }
}
const handler = ui.slice(ui.indexOf('function check_sshd_enable('), ui.indexOf('/*function sshd_remote_access('));
for (const mode of ['0', '1', '2']) {
    const controls = [{ checked: true, disabled: false }, { checked: false }];
    const elements = {};
    const context = vm.createContext({
        document: {
            form: { sshd_pass: controls },
            getElementById: id => elements[id] || (elements[id] = { style: {} }),
        }
    });
    vm.runInContext(handler, context);
    context.check_sshd_enable(mode);
    assert.equal(controls[0].disabled, mode === '1');
    assert.equal(controls[1].checked, mode === '1');
    assert.equal(elements.auth_keys_tr.style.display, mode === '0' ? 'none' : '');
    context.check_sshd_enable('2');
    assert.equal(controls[0].disabled, false);
}
const keyGuard = ui.match(/if\((document\.form\.sshd_enable\.value != "0"[^\n]+)\)\{/)[1];
for (const mode of ['0', '1', '2']) {
    for (const passwords of [true, false]) {
        for (const keys of ['', ' \t\n', 'ssh-ed25519 fixture']) {
            const rejects = vm.runInNewContext(keyGuard, {
                document: {
                    form: {
                        sshd_enable: { value: mode }, sshd_pass: [{ checked: passwords }, { checked: !passwords }],
                        sshd_authkeys: { value: keys },
                    }
                }
            });
            assert.equal(rejects, mode !== '0' && (mode === '1' || !passwords) && keys.trim() === '');
        }
    }
}
assert.match(ui, />LAN & WAN \(key only\)<\/option>/);
assert.doesNotMatch(ui, /<%\s*nvram_\w+\(\s*"\s+[^"\n]*"/);
console.log('SSH source budget, shared password throttle, key-only default, WAN policy and UI checks passed (not compiled C or firmware).');