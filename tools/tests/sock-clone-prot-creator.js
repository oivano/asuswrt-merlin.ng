const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root,
    'release/src-rt-6.x.4708/linux/linux-2.6.36/net/core/sock.c'), 'utf8');
const start = source.indexOf('struct sock *sk_clone(');
const end = source.indexOf('EXPORT_SYMBOL_GPL(sk_clone);', start);
assert.notEqual(start, -1);
assert.notEqual(end, -1);
const clone = source.slice(start, end).replace(/\/\*[\s\S]*?\*\//g, '');

function verifyCloneContract(body) {
    assert.match(body, /struct proto \*prot = sk->sk_prot;/);
    assert.match(body, /newsk = sk_prot_alloc\(prot, priority, sk->sk_family\);/);
    assert.match(body, /sock_copy\(newsk, sk\);\s*newsk->sk_prot_creator = prot;/);
    assert.equal((body.match(/\bsk->sk_prot\b/g) || []).length, 1);
    assert.equal((body.match(/\bnewsk->sk_prot_creator\s*=/g) || []).length, 1);
}

verifyCloneContract(clone);
assert.throws(() => verifyCloneContract(clone.replace('newsk->sk_prot_creator = prot;', '')),
    'inherited creator must not pass the contract');
assert.throws(() => verifyCloneContract(clone.replace('sk_prot_alloc(prot,',
    'sk_prot_alloc(sk->sk_prot,')), 'allocation must use the captured protocol');
assert.match(source, /memcpy\(&nsk->sk_copy_start, &osk->sk_copy_start,/);
assert.match(source, /sk_prot_free\(sk->sk_prot_creator, sk\);/);

function cloneModel(parent) {
    const allocatedBy = parent.prot;
    const child = { ...parent, creator: allocatedBy };
    return { allocatedBy, freedBy: child.creator };
}

for (const parent of [
    { prot: 'TCP', creator: 'TCPv6' },
    { prot: 'TCP', creator: 'TCP' },
    { prot: 'TCPv6', creator: 'TCPv6' },
]) {
    const child = cloneModel(parent);
    assert.equal(child.freedBy, child.allocatedBy);
}

console.log('PASS: socket clone protocol ownership source/model checks; not compiled-kernel execution');