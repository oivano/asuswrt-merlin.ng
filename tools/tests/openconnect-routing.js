const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const script = read('release/src/router/openconnect/vpnc-script');
const control = read('release/src/router/rc/rc_openconnect.c');
const wan = read('release/src/router/rc/wan.c');
const services = read('release/src/router/rc/services.c');

const extractShellFunction = name => {
    const match = script.match(new RegExp(`^\\t${name}\\(\\) \\{[\\s\\S]*?^\\t\\}`, 'm'));
    assert.ok(match, `${name} function exists`);
    return match[0];
};
const setDefaultRoute = extractShellFunction('set_default_route');
const setNetworkRoute = extractShellFunction('set_network_route');
const setExcludeRoute = extractShellFunction('set_exclude_route');

const runRouteFunctions = redirect => spawnSync('/bin/sh', ['-c', [
    'IPROUTE=ip',
    'ip() { printf "%s\\n" "$*"; }',
    'ASUSWRT_OPENCONNECT_UNIT=1',
    `ASUSWRT_OPENCONNECT_REDIRECT_GATEWAY=${redirect}`,
    'TUNDEV=tun11',
    setDefaultRoute,
    setNetworkRoute,
    setExcludeRoute,
    'set_default_route',
    'set_network_route 192.168.50.0 255.255.255.0 24 tun11',
    'set_exclude_route 192.168.50.0 255.255.255.0 24'
].join('\n')], { encoding: 'utf8' });

let result = runRouteFunctions(0);
assert.equal(result.status, 0, result.stderr);
assert.doesNotMatch(result.stdout, /route replace default/);
assert.match(result.stdout, /route replace 192\.168\.50\.0\/24 dev tun11 table 301/);
assert.match(result.stdout, /rule add to 192\.168\.50\.0\/24 table 301 priority 8101/);
assert.match(result.stdout, /rule add to 192\.168\.50\.0\/24 lookup main priority 8001/);
assert.doesNotMatch(result.stdout, /route add .*192\.168\.50\.0/);

result = runRouteFunctions(1);
assert.equal(result.status, 0, result.stderr);
assert.match(result.stdout, /route replace default dev tun11 table 301/);
assert.match(result.stdout, /rule add table 301 priority 8201/);
assert.doesNotMatch(result.stdout, /route replace default dev tun11\n/);

const connect = script.slice(script.indexOf('do_connect() {'), script.indexOf('\ndo_disconnect() {'));
assert.ok(connect.indexOf('rule add to "$1" lookup main priority "$PROTECT_PREF"') <
    connect.indexOf('do_ifconfig'));
assert.match(connect, /route show table main/);
assert.match(script, /ASUSWRT_OPENCONNECT_ACCEPT_DNS/);
assert.match(script, /ASUSWRT_OPENCONNECT_ACCEPT_DOMAIN/);
assert.match(script, /openconnect_dnsmasq_update/);
assert.match(control, /nvram_pf_get_int\(varname, "redirect_gateway"\) == 1/);
assert.match(control, /nvram_pf_get_int\(varname, "accept_dns"\) == 1/);
assert.match(control, /nvram_pf_get_int\(varname, "accept_domain"\) == 1/);
assert.match(control, /inet_pton\(AF_INET, server/);
assert.match(control, /inet_pton\(AF_INET6, server/);
assert.match(control, /openconnect_valid_dns_domain/);
assert.match(control, /server=\/%s\/%s/);
assert.match(wan, /write_openconnect_resolv_dnsmasq\(fp_servers\)/);
assert.match(services, /write_openconnect_resolv_dnsmasq\(fp\)/);
assert.match(services, /openconnect_dnsmasq_update/);
assert.match(control, /route.*flush.*table/);
assert.match(control, /SIGKILL/);

const page = read('release/src/router/www/Advanced_OpenConnect_Content.asp');
const pageScript = page.match(/<script>\s*([\s\S]*?)<\/script>/)[1].replace(/<%[\s\S]*?%>/g, '');

for (const unit of [1, 2]) {
    const calls = [];
    const form = {
        action_script: { value: '' }, action_wait: { value: '' },
        openconnect_client_unit: { value: '' }, client_unit_select: { value: '' },
        openconnect_clientx_eas: { value: '' }, openconnect_client_x_eas: {},
        submit() { calls.push('submit'); }
    };
    const fields = ['enable', 'server', 'port', 'protocol', 'username', 'password', 'authgroup',
        'interface', 'disable_ipv6', 'reconnect_timeout', 'background', 'ca', 'cert', 'key'];
    for (const field of fields) {
        form[`openconnect_client${unit}_${field}`] = { value: field === 'server' ? 'vpn.example.com' : '0', disabled: true };
        form[`openconnect_client_${field}`] = { value: '' };
    }
    const switchClasses = new Set();
    const switchElement = {
        classList: {
            add: value => switchClasses.add(value),
            remove: value => switchClasses.delete(value),
            contains: value => switchClasses.has(value)
        },
        setAttribute(name, value) { this[name] = value; }
    };
    const elements = {
        radio_openconnect_enable: switchElement,
        openconnect_client_protocol: { options: [] },
        openconnect_client_ca_textarea: {}, openconnect_client_cert_textarea: {},
        openconnect_client_key_textarea: {}
    };
    const context = {
        document: { form, getElementById: id => elements[id] },
        parent: { showLoading() { calls.push('loading'); } },
        show_menu() {}, setRadioValue() {}, getRadioValue() { return 0; },
        openvpnd_support: false, vpnc_support: false, ipsec_cli_support: false,
        Option: function (label, value) { this.value = value; },
        validator: { domainName: () => '', ipv4_addr: () => true, range: () => true },
        alert() {}
    };
    vm.createContext(context);
    vm.runInContext(pageScript, context);
    context.openconnect_client_unit = String(unit);
    context.initial();
    assert.equal(switchElement['aria-checked'], 'false');
    context.toggleOpenConnectService();
    assert.equal(switchElement['aria-checked'], 'true');
    assert.equal(form.action_script.value, `start_openconnect_client${unit}`);
    assert.equal(form[`openconnect_client${unit}_enable`].value, '1');
    assert.deepEqual(calls, ['submit', 'loading']);

    calls.length = 0;
    form[`openconnect_client${unit}_server`].disabled = true;
    form.openconnect_client_server.value = '';
    context.toggleOpenConnectService();
    assert.equal(switchElement['aria-checked'], 'false');
    assert.equal(form.action_script.value, `stop_openconnect_client${unit}`);
    assert.equal(form[`openconnect_client${unit}_enable`].value, '0');
    assert.equal(form[`openconnect_client${unit}_server`].disabled, true);
    assert.deepEqual(calls, ['submit', 'loading']);

    calls.length = 0;
    form.openconnect_client_server.focus = () => {};
    assert.equal(context.toggleOpenConnectService(), false);
    assert.equal(switchElement['aria-checked'], 'false');
    assert.equal(form.openconnect_client_enable.value, '0');
    assert.deepEqual(calls, []);

    form[`openconnect_client${unit}_enable`].value = '1';
    context.initial();
    assert.equal(switchElement['aria-checked'], 'true');

    const dispatch = services.match(new RegExp(`else if \\(strcmp\\(script, "openconnect_client${unit}"\\) == 0\\) \\{([\\s\\S]*?)(?=\\n\\t\\} else|\\n\\t\\}\\n#endif)`));
    assert.ok(dispatch, `normalized service handler for unit ${unit}`);
    assert.match(dispatch[1], new RegExp(`action & RC_SERVICE_STOP[\\s\\S]*?stop_openconnect_client\\(${unit}\\)`));
    assert.match(dispatch[1], new RegExp(`action & RC_SERVICE_START[\\s\\S]*?start_openconnect_client\\(${unit}\\)`));
}
assert.match(services, /strncmp\(cmd\[0\], "start_", 6\)[\s\S]*?script = &cmd\[0\]\[6\]/);
assert.match(services, /strncmp\(cmd\[0\], "stop_", 5\)[\s\S]*?script = &cmd\[0\]\[5\]/);
assert.match(services, /strncmp\(cmd\[0\], "restart_", 8\)[\s\S]*?script = &cmd\[0\]\[8\]/);

console.log('OpenConnect routing and DNS policy checks passed');