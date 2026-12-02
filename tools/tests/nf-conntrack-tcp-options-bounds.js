const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname,
    '../../release/src-rt-6.x.4708/linux/linux-2.6.36/net/netfilter/nf_conntrack_proto_tcp.c'), 'utf8');

function functionBody(text, name, next) {
    const start = text.indexOf(`static void ${name}(`);
    assert(start >= 0, `missing ${name}`);
    const end = text.indexOf(next, start + 1);
    assert(end > start, `missing end of ${name}`);
    return text.slice(start, end);
}

function checkGuards(body) {
    assert.match(body, /while \(length > 0\)\s*\{\s*int opcode\s*=\s*\*ptr\+\+;/);
    assert.match(body, /case TCPOPT_EOL:\s*return;/);
    assert.match(body, /case TCPOPT_NOP:[^\n]*\n\s*length--;\s*continue;/);
    assert.match(body, /default:\s*if \(length < 2\)\s*return;\s*opsize\s*=\s*\*ptr\+\+;\s*if \(opsize < 2\)[^\n]*\n\s*return;\s*if \(opsize > length\)\s*return;/);
    assert.match(body, /ptr \+= opsize - 2;\s*length -= opsize;/);
}

const optionsBody = functionBody(source, 'tcp_options', 'static void tcp_sack(');
const sackBody = functionBody(source, 'tcp_sack', '#ifdef CONFIG_NF_NAT_NEEDED');
for (const body of [optionsBody, sackBody]) {
    checkGuards(body);
    assert.throws(() => checkGuards(body.replace('if (length < 2)', 'if (length < 1)')));
    assert.throws(() => checkGuards(body.replace(/if \(opsize > length\)\s*return;/,
        'if (opsize > length) break;')));
}
assert.match(optionsBody, /opcode == TCPOPT_SACK_PERM\s*&& opsize == TCPOLEN_SACK_PERM/);
assert.match(optionsBody, /opcode == TCPOPT_WINDOW\s*&& opsize == TCPOLEN_WINDOW/);
assert.match(optionsBody, /if \(state->td_scale > 14\)[\s\S]*?state->td_scale = 14;/);
assert.match(sackBody, /opsize >= \(TCPOLEN_SACK_BASE\s*\+ TCPOLEN_SACK_PERBLOCK\)/);
assert.match(sackBody, /!\(\(opsize - TCPOLEN_SACK_BASE\)\s*% TCPOLEN_SACK_PERBLOCK\)/);
assert.match(sackBody, /get_unaligned_be32\(\(__be32 \*\)\(ptr\+i\)\+1\)/);

function parse(bytes, mode, initialSack = 0) {
    let offset = 0;
    let remaining = bytes.length;
    const result = { scale: 0, windowScale: false, sackPermitted: false, sack: initialSack };
    function read(index) {
        assert(index >= 0 && index < bytes.length, `out-of-bounds read at ${index}/${bytes.length}`);
        return bytes[index];
    }
    while (remaining > 0) {
        const opcode = read(offset++);
        if (opcode === 0) return result;
        if (opcode === 1) {
            remaining--;
            continue;
        }
        if (remaining < 2) return result;
        const size = read(offset++);
        if (size < 2 || size > remaining) return result;
        if (mode === 'options' && opcode === 4 && size === 2)
            result.sackPermitted = true;
        else if (mode === 'options' && opcode === 3 && size === 3) {
            result.scale = Math.min(read(offset), 14);
            result.windowScale = true;
        } else if (mode === 'sack' && opcode === 5 && size >= 10 && (size - 2) % 8 === 0) {
            for (let index = 0; index < size - 2; index += 8) {
                const edge = ((read(offset + index + 4) * 0x1000000) +
                    (read(offset + index + 5) << 16) +
                    (read(offset + index + 6) << 8) + read(offset + index + 7)) >>> 0;
                if (((edge - result.sack) | 0) > 0) result.sack = edge;
            }
            return result;
        }
        offset += size - 2;
        remaining -= size;
    }
    return result;
}

for (let length = 1; length <= 40; length++) {
    for (let prefix = 0; prefix < length; prefix++) {
        for (const opcode of [2, 3, 4, 5, 8, 30, 255]) {
            const bytes = Buffer.alloc(length, 0x7f);
            bytes.fill(1, 0, prefix);
            bytes[prefix] = opcode;
            if (prefix === length - 1) {
                parse(bytes, 'options');
                parse(bytes, 'sack');
                continue;
            }
            for (let size = 0; size <= 255; size++) {
                bytes[prefix + 1] = size;
                parse(bytes, 'options');
                parse(bytes, 'sack');
            }
        }
    }
}

const syn = Buffer.from([2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7]);
assert.deepEqual(parse(syn, 'options'),
    { scale: 7, windowScale: true, sackPermitted: true, sack: 0 });
assert.equal(parse(Buffer.from([3, 3, 255]), 'options').scale, 14);
const sack = Buffer.from([1, 1, 5, 18, 0, 0, 0, 10, 0, 0, 0, 20,
    0, 0, 0, 30, 0, 0, 0, 40]);
assert.equal(parse(sack, 'sack', 5).sack, 40);
assert.equal(parse(sack.subarray(0, sack.length - 1), 'sack', 5).sack, 5);
assert.equal(parse(Buffer.from([4, 2, 3]), 'options').sackPermitted, true);
assert.equal(parse(Buffer.from([3, 4, 7]), 'options').windowScale, false);

console.log('PASS: conntrack TCP option bounds (source contracts and model; not kernel execution)');