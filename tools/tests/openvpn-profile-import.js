const assert = require('assert');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '../..');
const optionsPath = path.join(root, 'release/src/router/libovpn/openvpn_options.c');
const setupPath = path.join(root, 'release/src/router/libovpn/openvpn_setup.c');
const headerPath = path.join(root, 'release/src/router/libovpn/openvpn_options.h');
const uiPaths = [
    'release/src/router/www/Advanced_VPNClient_Content.asp',
    'release/src/router/www/Advanced_VPNClientFusion_Content.asp',
    'release/src/router/www/Advanced_OpenVPNClient_Content.asp'
].map(file => path.join(root, file));
const optionsSource = fs.readFileSync(optionsPath, 'utf8');
const setupSource = fs.readFileSync(setupPath, 'utf8');
const headerSource = fs.readFileSync(headerPath, 'utf8');
const uiSources = uiPaths.map(file => fs.readFileSync(file, 'utf8'));

const policy = optionsSource.match(/ovpn_option_is_unsafe\(const char \*option\)\s*\{([\s\S]*?)\n\}/);
assert(policy, 'unsafe OpenVPN option classifier exists');
const allowed = [...policy[1].matchAll(/"([^"]+)"/g)].map(match => match[1]);
const inlinePolicy = optionsSource.match(/ovpn_inline_file_allowed\(const char \*option\)\s*\{([\s\S]*?)\n\}/);
assert(inlinePolicy, 'inline credential block allowlist exists');
const inlineAllowed = [...inlinePolicy[1].matchAll(/"([^"]+)"/g)].map(match => match[1]);

function isUnsafe(option) {
    if (option.startsWith('--')) option = option.slice(2);
    return !allowed.includes(option);
}

for (const option of [
    'up', 'down', 'route-up', 'route-pre-down', 'ipchange', 'tls-verify',
    'auth-user-pass-verify', 'client-connect', 'client-disconnect', 'learn-address',
    'plugin', 'script-security', 'management', 'management-client', 'log',
    'log-append', 'status', 'writepid', 'chroot', 'setenv', 'setenv-safe',
    'config', 'cd', 'daemon', 'dev-node', 'iproute', 'pkcs12', 'askpass',
    'dev-type', 'tls-export-cert', 'auth-gen-token-secret', 'tmp-dir', 'dns-updown',
    'engine', 'pkcs11-providers', 'providers', 'unknown-directive'
]) {
    assert(isUnsafe(option), `${option} must be rejected`);
}
assert(isUnsafe('--up'), 'double-dash option spelling must be rejected');
for (const option of [
    'client', 'proto', 'remote', 'cipher', 'auth', 'redirect-gateway',
    'connect-retry', 'tls-version-min', 'verify-x509-name', 'dhcp-option'
]) {
    assert(!isUnsafe(option), `${option} must remain importable`);
}

assert(headerSource.includes('#define VPN_UPLOAD_REJECTED_OPTIONS (1<<6)'),
    'rejected-option upload status bit is defined');
assert(/if\s*\(ovpn_option_is_unsafe\(p\[0\]\)\)[\s\S]*?return VPN_UPLOAD_REJECTED_OPTIONS;/.test(optionsSource),
    'profile importer rejects unsafe options before custom fall-through');
assert(setupSource.includes('return ovpn_option_is_unsafe(option);'),
    'client custom writer uses the same unsafe-option policy');
assert.deepEqual(inlineAllowed, [
    'ca', 'cert', 'key', 'tls-auth', 'tls-crypt', 'tls-crypt-v2',
    'secret', 'crl-verify', 'extra-certs'
], 'only credential-bearing inline blocks are accepted');
assert.match(optionsSource, /p\[1\] && streq\(p\[1\], INLINE_FILE_TAG\)[\s\S]*?ovpn_inline_file_allowed\(p\[0\]\)[\s\S]*?return VPN_UPLOAD_REJECTED_OPTIONS;/,
    'non-credential inline block bodies are consumed and rejected');
assert.match(optionsSource, /strchr\(p\[i\], '\\r'\) \|\| strchr\(p\[i\], '\\n'\)/,
    'multiline non-inline parameters are rejected');
assert.match(optionsSource, /Rejected multiline custom option/,
    'custom storage independently rejects CR/LF parameters');
const customFilter = setupSource.match(/client_custom_line_is_unsafe\(const char \*line, size_t length\)\s*\{([\s\S]*?)\n\}/);
assert(customFilter, 'client custom-line filter exists');
const managedOptions = [...customFilter[1].matchAll(/"([^\"]+)"/g)].map(match => match[1]);
for (const option of [
    'dev', 'dev-type', 'auth-user-pass', 'ca', 'cert', 'key', 'secret',
    'crl-verify', 'extra-certs', 'tls-auth', 'tls-crypt', 'tls-crypt-v2'
]) {
    assert(managedOptions.includes(option), `${option} must not be emitted from custom config`);
}
const customLineIsDropped = line => managedOptions.includes(line.trim().split(/\s+/, 1)[0]);
for (const line of [
    'dev tun11; touch /tmp/pwn', 'dev-type tun', 'auth-user-pass /etc/shadow',
    'ca /etc/shadow', 'key /tmp/provider.key'
]) {
    assert(customLineIsDropped(line), `${line} must be omitted from generated config`);
}
assert(!customLineIsDropped('remote vpn.example 1194'), 'ordinary custom options remain supported');

const clientWriterStart = setupSource.indexOf('int ovpn_write_client_config(');
const clientWriterEnd = setupSource.indexOf('\nvoid ovpn_write_client_keys', clientWriterStart);
assert(clientWriterStart >= 0 && clientWriterEnd > clientWriterStart, 'client config writer exists');
const clientWriter = setupSource.slice(clientWriterStart, clientWriterEnd);
const customIndex = clientWriter.indexOf('write_client_custom(fp, cconf->custom)');
const dnsDisableIndex = clientWriter.indexOf('dns-updown disable');
const upIndex = clientWriter.indexOf('up \'ovpn-up %d client\'');
const scriptSecurityIndex = clientWriter.indexOf('script-security 2');
assert(customIndex >= 0 && customIndex < upIndex, 'custom config is written before router hooks');
assert(dnsDisableIndex > customIndex && dnsDisableIndex < upIndex,
    'DNS user hooks are disabled after custom config and before router hooks');
assert(upIndex >= 0 && scriptSecurityIndex > upIndex,
    'router hooks and script-security follow custom config');
for (const [index, source] of uiSources.entries()) {
    assert(source.includes('Unsafe directives were rejected'),
        `${uiPaths[index]} reports rejected unsafe directives`);
}

console.log('OpenVPN profile import and generated-hook contracts passed');