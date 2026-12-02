const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
function read(name) {
    return fs.readFileSync(path.join(root, 'release/src/router/openconnect', name), 'utf8');
}
function between(source, start, end) {
    const from = source.indexOf(start);
    assert(from >= 0, `${start} present`);
    const to = source.indexOf(end, from);
    assert(to > from, `${end} follows ${start}`);
    return source.slice(from, to);
}

const library = read('library.c');
const install = between(library, 'int install_vpn_opts(', 'vpninfo->ip_info = *ip_info;');
const mtuCheck = install.indexOf('if (ip_info->mtu < 0 || ip_info->mtu > 65535)');
assert(mtuCheck > install.indexOf('after_ip_checks:'), 'server MTU is checked on every install path');
assert.match(install.slice(mtuCheck, mtuCheck + 200), /return -EINVAL;/, 'out-of-range MTU fails the connection');

const internal = read('openconnect-internal.h');
const alloc = between(internal, 'static inline struct pkt *alloc_pkt(', 'static inline void free_pkt(');
const guard = alloc.indexOf('if (len < 0 || len > INT_MAX - (int)sizeof(struct pkt))');
assert(guard >= 0 && guard < alloc.indexOf('int alloc_len = sizeof(struct pkt) + len;'),
    'alloc_pkt rejects lengths that would wrap before computing alloc_len');
assert.match(alloc.slice(guard, guard + 100), /return NULL;/);

for (const [file, start, field, len] of [
    ['cstp.c', 'int cstp_mainloop(', 'cstp_pkt', 'receive_mtu'],
    ['gpst.c', 'int gpst_mainloop(', 'cstp_pkt', 'receive_mtu'],
    ['dtls.c', 'int dtls_mainloop(', 'dtls_pkt', 'len'],
    ['esp.c', 'int esp_mainloop(', 'dtls_pkt', 'len'],
]) {
    const loop = between(read(file), start, `alloc_pkt(vpninfo, ${len})`);
    assert.match(loop, new RegExp(`vpninfo->${field}->alloc_len < sizeof\\(struct pkt\\) \\+ ${len}\\)`),
        `${file} replaces a cached receive buffer smaller than the current MTU`);
}

for (const [file, start, pkt] of [
    ['pulse.c', 'int pulse_mainloop(', 'pkt'],
    ['oncp.c', 'int oncp_mainloop(', 'vpninfo->cstp_pkt'],
]) {
    const source = read(file);
    const loop = source.slice(source.indexOf(start));
    const clamp = loop.indexOf(`receive_mtu = MIN(receive_mtu, ${pkt}->alloc_len - (int)sizeof(struct pkt));`);
    assert(clamp >= 0, `${file} bounds reassembly by the buffer capacity`);
    assert(clamp < loop.indexOf(file === 'pulse.c' ? 'ssl_nonblock_read' : 'oncp_record_read'),
        `${file} clamps before reading`);
}

const INT_MAX = 2 ** 31 - 1;
const PKT_HEADER = 36;
function wrappedAllocLen(len) {
    return ((PKT_HEADER + len) | 0);
}
function allocPktAccepts(len) {
    return !(len < 0 || len > INT_MAX - PKT_HEADER);
}
function installAccepts(mtu) {
    return !(mtu < 0 || mtu > 65535);
}

assert.ok(wrappedAllocLen(2147483620) < 0, 'unpatched sum wraps negative');
assert.equal(allocPktAccepts(2147483620), false);
assert.equal(allocPktAccepts(-1), false);
assert.equal(allocPktAccepts(INT_MAX - PKT_HEADER), true);
assert.equal(installAccepts(2147483620), false);
assert.equal(installAccepts(-1), false);
for (const mtu of [0, 576, 1280, 1400, 1500, 9000, 65535])
    assert.equal(installAccepts(mtu), true, `MTU ${mtu} still accepted`);
assert.ok(Math.max(16384, 65535) + 16 + PKT_HEADER < INT_MAX, 'header arithmetic stays positive');
