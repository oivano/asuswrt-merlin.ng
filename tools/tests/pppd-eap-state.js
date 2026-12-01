const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const eap = read('release/src/router/pppd/pppd/eap.c');
const header = read('release/src/router/pppd/pppd/eap.h');
const utils = read('release/src/router/pppd/pppd/utils.c');
const options = read('release/src/router/pppd/pppd/options.c');

assert.match(header, /eapInitial\s*=\s*0,[\s\S]*?eapPending,[\s\S]*?eapClosed,[\s\S]*?eapListen,/);
assert.match(eap, /EAP discarding unwanted Identify \\"%\.\*q\\"", len,\s*inp/);
assert.match(options, /OPT_A2STRVAL[\s\S]*?printer\(arg, "%q", p\);/);

const dispatchStart = eap.indexOf('switch (code)', eap.indexOf('\neap_input('));
const dispatchEnd = eap.indexOf('\n\tdefault:', dispatchStart);
assert.ok(dispatchStart >= 0 && dispatchEnd > dispatchStart);
const dispatch = eap.slice(dispatchStart, dispatchEnd).replaceAll('esp->', 'esp.') + '\n}';
const execute = new Function('code', 'esp', 'inp', 'id', 'len', 'eapClosed',
    'EAP_REQUEST', 'EAP_RESPONSE', 'EAP_SUCCESS', 'EAP_FAILURE',
    'eap_request', 'eap_response', 'eap_success', 'eap_failure', dispatch);
for (const [code, handler, side] of [[1, 'request', 'client'], [2, 'response', 'server'], [4, 'failure', 'client']]) {
    for (let client = 0; client <= 3; client++) {
        for (let server = 0; server <= 3; server++) {
            const calls = [];
            const record = name => () => calls.push(name);
            execute(code, { es_client: { ea_state: client }, es_server: { ea_state: server } },
                null, 0, 0, 2, 1, 2, 3, 4,
                record('request'), record('response'), record('success'), record('failure'));
            assert.deepEqual(calls, (side === 'client' ? client : server) > 2 ? [handler] : []);
        }
    }
}

const scanStart = utils.indexOf("if (fillch == '0' && prec >= 0)");
const scanEnd = utils.indexOf('while (n > 0 && buflen > 0)', scanStart);
assert.ok(scanStart >= 0 && scanEnd > scanStart);
const scan = utils.slice(scanStart, scanEnd).replace('strlen((char *)p)', 'strlen(p)');
const lengthFor = new Function('p', 'prec', 'fillch', 'strlen', `let n; ${scan} return n;`);
const guarded = bytes => new Proxy(bytes, {
    get(target, property) {
        if (typeof property === 'string' && /^\d+$/.test(property)) {
            assert.ok(Number(property) < target.length, `read beyond packet at ${property}`);
        }
        return target[property];
    },
});
const strlen = bytes => {
    let length = 0;
    while (bytes[length] !== 0) length++;
    return length;
};
for (const length of [0, 1, 2, 16, 255, 4096]) {
    const bytes = guarded(new Uint8Array(length).fill(65));
    assert.equal(lengthFor(bytes, length, ' ', strlen), length);
    assert.equal(lengthFor(bytes, length, '0', strlen), length);
}
assert.equal(lengthFor(guarded(Uint8Array.of(65, 0, 66)), 3, ' ', strlen), 1);
assert.equal(lengthFor(guarded(Uint8Array.of(65, 0, 66)), 3, '0', strlen), 3);
assert.equal(lengthFor(guarded(Uint8Array.of(65, 0)), -1, ' ', strlen), 1);
console.log('pppd EAP dispatch and quoted-string precision checks passed');