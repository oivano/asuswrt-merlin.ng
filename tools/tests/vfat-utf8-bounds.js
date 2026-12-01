const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const kernel = 'release/src-rt-6.x.4708/linux/linux-2.6.36/';
const read = file => fs.readFileSync(path.join(root, kernel, file), 'utf8');
const nls = read('fs/nls/nls_base.c');
const fat = read('fs/fat/namei_vfat.c');
const nvram = read('arch/arm/plat-brcm/nvram_linux.c');
const header = read('include/linux/nls.h');

assert.match(header, /utf8s_to_utf16s\(const u8 \*s, int len,\s*enum utf16_endian endian, wchar_t \*pwcs, int maxlen\)/);
assert.match(fat, /utf8s_to_utf16s\(name, len, UTF16_HOST_ENDIAN,\s*\(wchar_t \*\)outname, FAT_LFN_LEN \+ 2\)/);
assert.match(fat, /if \(\*outlen < 0\)\s*return \*outlen;\s*else if \(\*outlen > FAT_LFN_LEN\)\s*return -ENAMETOOLONG;/);
assert.match(nvram, /utf8s_to_utf16s\(xfrstr, strlen\(xfrstr\), UTF16_HOST_ENDIAN, unibuf,\s*ARRAY_SIZE\(unibuf\)\)/);
assert.match(nvram, /__u16 unibuf\[1024\]/);
assert.match(nls, /EXPORT_SYMBOL\(utf8s_to_utf16s\)/);
assert.match(nls, /case UTF16_LITTLE_ENDIAN:\s*\*s = __cpu_to_le16\(c\);/);
assert.match(nls, /case UTF16_BIG_ENDIAN:\s*\*s = __cpu_to_be16\(c\);/);

const start = nls.indexOf('int utf8s_to_utf16s(');
const end = nls.indexOf('EXPORT_SYMBOL(utf8s_to_utf16s);', start);
assert.ok(start >= 0 && end > start);
let body = nls.slice(nls.indexOf('{', start) + 1, nls.lastIndexOf('}', end));
function replaceOnce(pattern, replacement) {
    assert.match(body, pattern);
    body = body.replace(pattern, replacement);
}
replaceOnce(/u16 \*op;\s*int size;\s*unicode_t u;/, 'let op, size, u;');
replaceOnce(/op = pwcs;/, 'op = 0;');
replaceOnce(/while \(len > 0 && \*s\)/, 'while (len > 0 && s[index])');
replaceOnce(/if \(\*s & 0x80\)/, 'if (s[index] & 0x80)');
replaceOnce(/size = utf8_to_utf32\(s, len, &u\);/, '[size, u] = decode(s, index, len);');
replaceOnce(/s \+= size;/, 'index += size;');
replaceOnce(/put_utf16\(op\+\+, \*s\+\+, endian\);/, 'write(op++, s[index++]);');
body = body.replace(/put_utf16\(op\+\+, ([\s\S]*?), endian\);/g, 'write(op++, $1);');
replaceOnce(/return op - pwcs;/, 'return op;');
assert.doesNotMatch(body, /\*op|\*s|wchar_t|pwcs/);

const convert = new Function('s', 'len', 'maxlen', 'write', 'decode',
    'const EINVAL = 22, ENAMETOOLONG = 36, PLANE_SIZE = 0x10000, ' +
    'SURROGATE_PAIR = 0xd800, SURROGATE_LOW = 0x400, SURROGATE_BITS = 0x3ff; ' +
    'let index = 0; ' + body);

function decode(input, index, len) {
    const first = input[index];
    const size = first >= 0xf0 && first <= 0xf4 ? 4 :
        first >= 0xe0 && first <= 0xef ? 3 :
            first >= 0xc2 && first <= 0xdf ? 2 : 0;
    if (!size || size > len) return [-1, 0];
    try {
        const text = new TextDecoder('utf-8', { fatal: true }).decode(input.subarray(index, index + size));
        return [size, text.codePointAt(0)];
    } catch {
        return [-1, 0];
    }
}

function run(input, capacity, len = input.length) {
    const output = [];
    const result = convert(input, len, capacity, (offset, value) => {
        assert.ok(offset < capacity, `write beyond ${capacity} UTF-16 units`);
        output[offset] = value;
    }, decode);
    return { result, output };
}
const bytes = text => Buffer.from(text, 'utf8');
const fatResult = input => {
    const converted = run(input, 257);
    return converted.result > 255 ? -36 : converted.result;
};

assert.equal(fatResult(bytes('a'.repeat(255))), 255);
for (const length of [256, 257, 258, 2049, 4095])
    assert.equal(fatResult(bytes('a'.repeat(length))), -36);
assert.equal(fatResult(bytes('a'.repeat(253) + '😀')), 255);
assert.equal(fatResult(bytes('a'.repeat(254) + '😀')), -36);
assert.equal(fatResult(bytes('a'.repeat(256) + '😀')), -36);
assert.deepEqual(run(bytes('😀'), 2), { result: 2, output: [0xd83d, 0xde00] });
assert.deepEqual(run(bytes('😀'), 1), { result: -36, output: [] });
assert.deepEqual(run(bytes('é'), 0), { result: -36, output: [] });
assert.deepEqual(run(bytes('a'), 0), { result: -36, output: [] });
assert.equal(run(bytes('é'), 1).result, 1);
assert.equal(run(Buffer.from([0xf0, 0x9f]), 257).result, -22);
assert.equal(run(Buffer.from([0xc0, 0x80]), 257).result, -22);
assert.equal(run(Buffer.from([0]), 0, 0).result, 0);
assert.equal(run(bytes('a'.repeat(1024)), 1024).result, 1024);
assert.equal(run(bytes('a'.repeat(1025)), 1024).result, -36);

const unsafe = new Function('s', 'len', 'maxlen', 'write', 'decode',
    'const EINVAL = 22, ENAMETOOLONG = 36, PLANE_SIZE = 0x10000, ' +
    'SURROGATE_PAIR = 0xd800, SURROGATE_LOW = 0x400, SURROGATE_BITS = 0x3ff; ' +
    'let index = 0; ' + body.replace(/if \(maxlen < [12]\)\s*return -ENAMETOOLONG;/g, ''));
assert.throws(() => unsafe(bytes('a'.repeat(258)), 258, 257,
    offset => assert.ok(offset < 257), decode));

console.log('PASS: VFAT UTF-8 conversion source contracts and translated bounds checks; not compiled C');