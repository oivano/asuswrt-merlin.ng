const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const net = require('node:net');

const page = fs.readFileSync(path.join(__dirname, '../../release/src/router/www/Advanced_VPN_OpenVPN.asp'), 'utf8');
const start = page.indexOf('function applyRule(){');
const end = page.indexOf('\nfunction addRow(', start);
assert(start >= 0 && end > start);
const source = page.slice(start, end)
    .replace(/<% nvram_get\("lan_ipaddr"\); %>/g, '192.168.1.1')
    .replace(/<% nvram_get\("dhcp_start"\); %>/g, '192.168.1.100')
    .replace(/<% nvram_get\("dhcp_end"\); %>/g, '192.168.1.200')
    .replace(/<%[\s\S]*?%>/g, '')
    .replace(/<#[\s\S]*?#>/g, 'invalid');

function applyWithIPv6(mode, addresses, script = source) {
    const form = {
        vpn_server_if: { value: 'tun' },
        vpn_server_crypt: { value: mode },
        vpn_server_sn: { value: '10.8.0.0', focus() { }, select() { } },
        vpn_server_nm: { value: '255.255.255.0' },
        vpn_server_port: { value: '1194' },
        vpn_server_verb: { value: '3' },
    };
    const alerts = [];
    const passedValidation = new Error('passed validation');
    const context = {
        document: { form, get openvpnTLSKeyForm() { throw passedValidation; } },
        validator: { numberRange: () => true, ipRange: () => true, maskRange: () => true, subnetAndMaskCombination: () => true },
        wan_proto: '', isSupport: () => true,
        getRadioValue: input => input.value,
        validateDataCipherList: () => true,
        httpApi: { nvramGet: () => ({ ipv6_service: 'native' }) },
        alert: message => alerts.push(message),
        $: selector => ({
            val: () => {
                if (selector === 'input[name="vpn_server_ip6"]:checked') return '1';
                if (selector === 'input[name="vpn_server_if"]:checked') return 'tun';
                if (selector === 'input[name="vpn_server_crypt"]:checked') return mode;
                const match = selector.match(/^input\[name='([^']+)'\]$/);
                return match ? addresses[match[1]] : undefined;
            },
            filter() { return this; },
            focus() { },
        }),
    };
    try {
        vm.runInNewContext(`${script}\napplyRule();`, context);
        return { alerts, passed: false };
    } catch (error) {
        if (error !== passedValidation) throw error;
        return { alerts, passed: true };
    }
}

assert.equal(applyWithIPv6('tls', { vpn_server_sn6: 'invalid' }).passed, false);
assert.equal(applyWithIPv6('tls', { vpn_server_sn6: '2001:db8::/64' }).passed, true);
assert.equal(applyWithIPv6('secret', { vpn_server_local6: 'invalid', vpn_server_remote6: '2001:db8::2' }).passed, false);
assert.equal(applyWithIPv6('secret', { vpn_server_local6: '2001:db8::1', vpn_server_remote6: 'invalid' }).passed, false);
assert.equal(applyWithIPv6('secret', { vpn_server_local6: '2001:db8::1', vpn_server_remote6: '2001:db8::2' }).passed, true);
const oldSelectors = source.replace(/input\[name="vpn_server_if"\]:checked/g, 'select[name=vpn_server_if] option')
    .replace(/input\[name="vpn_server_crypt"\]:checked/g, 'select[name=vpn_server_crypt] option');
assert.equal(applyWithIPv6('tls', { vpn_server_sn6: 'invalid' }, oldSelectors).passed, true,
    'negative control must reproduce the old skipped validation');
const setup = fs.readFileSync(path.join(__dirname, '../../release/src/router/libovpn/openvpn_setup.c'), 'utf8');
assert.match(setup, /!ovpn_valid_ccd_entry\(cname, addr, netmask\)[\s\S]*?fopen\(cname, "a"\)/);
const ccd = setup.match(/static int ovpn_valid_ccd_entry\([\s\S]*?\n\}/)[0];
assert.match(ccd, /!strcmp\(name, "\."\).*?"\.\."/);
assert.match(ccd, /\*character < 32 \|\| \*character == 127 \|\| \*character == '\/'/);
assert.equal((ccd.match(/inet_pton\(AF_INET,/g) || []).length, 2);
const validCCD = (name, address, mask) => !!name && name !== '.' && name !== '..' &&
    !/[\x00-\x1f\x7f/]/.test(name) && net.isIPv4(address) && net.isIPv4(mask);
assert(validCCD('office.example', '10.10.0.0', '255.255.255.0'));
for (const name of ['', '.', '..', '../../config', 'office\nroute'])
    assert(!validCCD(name, '10.10.0.0', '255.255.255.0'));
assert(!validCCD('office', '10.10.0.0\nroute 0.0.0.0', '255.255.255.0'));
assert(!validCCD('office', '10.10.0.0', '255.255.255.0\npush'));
const renderStart = page.indexOf('function allowed_openvpn_clientlist(){');
const renderEnd = page.indexOf('\nfunction del_openvpnRow(', renderStart);
assert(renderStart >= 0 && renderEnd > renderStart);
const output = {};
const renderContext = {
    openvpn_clientlist_array: '<1>office & test>10.10.0.0>255.255.255.0>1',
    htmlEnDeCode: { htmlEncode: value => value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') },
    document: { getElementById: () => output },
};
vm.runInNewContext(`${page.slice(renderStart, renderEnd)}\nallowed_openvpn_clientlist();`, renderContext);
assert.match(output.innerHTML, /office &amp; test/);
assert.match(page, /openvpn_clientlist_table"\)\.rows\[i\]\.cells\[j\]\.textContent/);
assert.match(page, /openvpn_clientlist_table"\)\.rows\[k\]\.cells\[j\]\.textContent/);
assert.match(page, /Controls which routes connected clients use; it does not change the server address in the exported profile\./);
assert.match(page, /exported profile uses the configured DDNS hostname after a successful update; otherwise it uses the current WAN IP\./);
assert.match(page, /href="\/Advanced_ASUSDDNS_Content\.asp"/);
const web = fs.readFileSync(path.join(__dirname, '../../release/src/router/httpd/web.c'), 'utf8');
assert.match(web, /!strcmp\(file, "openvpn_connected"\)[\s\S]*?dump_file_filter_mode\(wp, filename, NULL, 1\)/);
const statusStart = page.search(/function openvpnd_connected_status\(\)\s*\{/);
const statusEnd = page.indexOf('function applyRule()', statusStart);
assert(statusStart >= 0 && statusEnd > statusStart);
const name = "client');alert(1);//";
const statusCell = { innerHTML: '', appendChild(link) { this.link = link; } };
const statusContext = {
    openvpnd_connected_clients: [{ username: name }],
    document: {
        getElementById: id => id === 'openvpnd_clientlist_table' ? { rows: [{ cells: [{}, { title: name }] }] } : statusCell,
        createElement: () => ({}),
    },
    showOpenVPNClients: username => username,
};
vm.runInNewContext(`${page.slice(statusStart, statusEnd).replace(/<#[\s\S]*?#>/g, 'Connected')}\nopenvpnd_connected_status();`, statusContext);
assert.equal(statusCell.link.onclick(), name);
assert.equal(statusCell.link.textContent, 'Connected');
assert(!statusCell.innerHTML.includes(name));
assert.match(page, /htmlEnDeCode\.htmlEncode\(openvpnd_connected_clients\[i\]\.VPNIP\)/);
assert.match(page, /htmlEnDeCode\.htmlEncode\(openvpnd_connected_clients\[i\]\.remoteIP\)/);
function pageFunction(name, next) {
    const first = page.indexOf(`function ${name}(`);
    const last = page.indexOf(`function ${next}(`, first);
    assert(first >= 0 && last > first, `missing ${name}`);
    return page.slice(first, last).replace(/<#[\s\S]*?#>/g, 'invalid');
}
const importScript = pageFunction('importCert', 'callback_upload_cert');
for (const [filename, shouldSubmit] of [['C:\\fakepath\\router.v1.cert', true], ['backup.CERT', true], ['backup.cert.txt', false], ['', false]]) {
    let submitted = false;
    const context = {
        document: { import_cert_form: { import_cert_file: { value: filename }, submit: () => { submitted = true; } } },
        alert() { }, showLoading() { },
    };
    vm.runInNewContext(`${importScript}\nimportCert();`, context);
    assert.equal(submitted, shouldSubmit, filename);
}
const keysScript = pageFunction('save_keys', 'update_vpn_client_state');
for (const unit of [1, 2]) {
    let submitted = false;
    const form = { submit: () => { submitted = true; } };
    for (const field of ['ca', 'crt', 'key', 'dh', 'crl', 'static', 'extra']) {
        form[`edit_vpn_crt_server_${field}`] = { value: `fixture-${field}` };
        form[`vpn_crt_server${unit}_${field}`] = { value: '', disabled: true };
    }
    vm.runInNewContext(`${keysScript}\nsave_keys();`, { document: { openvpnTLSKeyForm: form }, openvpn_unit: String(unit), cancel_Key_panel() { } });
    assert(submitted);
    for (const field of ['ca', 'crt', 'key', 'dh', 'crl', 'static', 'extra']) {
        assert.equal(form[`vpn_crt_server${unit}_${field}`].value, `fixture-${field}`);
        assert.equal(form[`vpn_crt_server${unit}_${field}`].disabled, false);
    }
}
const resetScript = pageFunction('defaultSettings', 'enable_server_igncrt');
for (const unit of [1, 2]) {
    let submitted = false, enabled;
    const form = { vpn_server_custom3: { value: 'custom' }, action_script: { value: '' }, VPNServer_enable: { value: '1' }, submit: () => { submitted = true; } };
    vm.runInNewContext(`${resetScript}\ndefaultSettings();`, { document: { form }, openvpn_unit: unit, confirm: () => true, enable_openvpn: value => { enabled = value; }, parent: { showLoading() { } } });
    assert(submitted);
    assert.equal(form.action_script.value, `stop_vpnserver${unit};clearvpnserver${unit}`);
    assert.equal(enabled, 0);
}
const exportScript = pageFunction('exportCert', 'renewCert');
const exportContext = { location: { href: '' } };
vm.runInNewContext(`${exportScript}\nexportCert();`, exportContext);
assert.equal(exportContext.location.href, 'server_ovpn.cert');
console.log('OpenVPN server UI action, IPv6 validation and CCD/status checks passed (mocked UI and source contracts)');