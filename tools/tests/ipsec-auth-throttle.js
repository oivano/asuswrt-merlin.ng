const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const manager = read('release/src/router/strongswan/src/libcharon/sa/ike_sa_manager.c');
const managerHeader = read('release/src/router/strongswan/src/libcharon/sa/ike_sa_manager.h');
const eap = read('release/src/router/strongswan/src/libcharon/plugins/eap_mschapv2/eap_mschapv2.c');
const xauth = read('release/src/router/strongswan/src/libcharon/plugins/xauth_generic/xauth_generic.c');

const constants = name => Number(manager.match(new RegExp(`#define ${name} (\\d+)`))[1]);
assert.equal(constants('AUTH_ATTEMPT_SOURCES'), 256);
assert.equal(constants('AUTH_ATTEMPT_USERS'), 1024);
assert.equal(constants('AUTH_ATTEMPT_LIMIT'), 5);
assert.equal(constants('AUTH_ATTEMPT_WINDOW'), 900);
assert.equal(constants('AUTH_ATTEMPT_COOLDOWN'), 300);
assert.match(manager, /auth_attempt_mutex = mutex_create\(MUTEX_TYPE_DEFAULT\)/);
assert.doesNotMatch(manager, /allowed = allowed && entry != NULL;/,
    'source-table exhaustion must not deny IKE independently of the username budget');
assert.match(manager, /\.auth_attempt_allowed = _auth_attempt_allowed/);
assert.match(manager, /\.auth_attempt_failed = _auth_attempt_failed/);
assert.match(manager, /\.auth_attempt_succeeded = _auth_attempt_succeeded/);
assert.match(manager, /entry->source->ip_equals\(entry->source, key\)/);
assert.match(manager, /if \(entry->blocked_until > now\)\s*\{\s*continue;/,
    'active cooldowns must not be evicted under table pressure');
assert.doesNotMatch(manager.slice(manager.indexOf('METHOD(ike_sa_manager_t, auth_attempt_allowed'),
        manager.indexOf('METHOD(ike_sa_manager_t, auth_attempt_failed')),
    /find_auth_user_attempt\([^)]*TRUE/,
    'only failed attempts may allocate (and recycle) username slots');
assert.match(manager, /user_entry = find_auth_user_attempt\(this, source, user, TRUE, now\)/,
    'username accounting must continue when the source table is saturated');
assert.doesNotMatch(manager, /allowed = allowed && user_entry != NULL;/,
    'username-table exhaustion must not deny untracked usernames');
assert.match(manager, /oldest = oldest_blocked;/,
    'a saturated username table must recycle the oldest lockout');
assert.match(manager, /auth_user_attempts\[AUTH_ATTEMPT_USERS\]/);
assert.match(manager, /entry->user->equals\(entry->user, user\) &&\s*entry->source->ip_equals\(entry->source, key\)/,
    'username lockouts must be keyed on username and source');
assert.match(managerHeader, /identification_t \*user/);
assert.match(manager, /time_monotonic\(NULL\)/);
assert.match(managerHeader, /auth_attempt_allowed/);

const bodyAfter = (source, marker) => {
    const start = source.indexOf(marker);
    assert.notEqual(start, -1, `missing ${marker}`);
    const open = source.indexOf('{', start);
    let depth = 0;
    for (let i = open; i < source.length; i++) {
        if (source[i] === '{') depth++;
        if (source[i] === '}' && --depth === 0) return source.slice(open + 1, i);
    }
    assert.fail(`unterminated function ${marker}`);
};

const eapCheck = bodyAfter(eap, 'static status_t process_server_response');
const xauthCheck = bodyAfter(xauth, 'METHOD(xauth_method_t, process_server, status_t');
for (const [name, body, credentialCheck] of [
    ['EAP-MSCHAPv2', eapCheck, 'get_nt_hash(this, this->server, userid, &nt_hash)'],
    ['XAuth', xauthCheck, 'create_shared_enumerator(lib->credmgr'],
]) {
    assert.ok(body.indexOf('auth_attempt_allowed') < body.indexOf(credentialCheck),
        `${name} gate must precede credential evaluation`);
    assert.match(body, /get_other_host\(ike_sa\)/, `${name} must key the remote source`);
    assert.match(body, /auth_attempt_failed/, `${name} must account for bad credentials`);
    assert.match(body, /auth_attempt_succeeded/, `${name} success must clear failures`);
}

const limit = constants('AUTH_ATTEMPT_LIMIT');
const windowSeconds = constants('AUTH_ATTEMPT_WINDOW');
const cooldownSeconds = constants('AUTH_ATTEMPT_COOLDOWN');
const sourceCapacity = constants('AUTH_ATTEMPT_SOURCES');
const userCapacity = constants('AUTH_ATTEMPT_USERS');
const sourceRecords = new Map();
const userRecords = new Map();
const getRecord = (records, capacity, key, now, recycleBlocked = false) => {
    let record = records.get(key);
    if (record) return record;
    if (records.size >= capacity) {
        const entries = [...records.entries()];
        const replaceable = entries
            .filter(([, value]) => value.blockedUntil <= now)
            .sort((left, right) => left[1].lastSeen - right[1].lastSeen)[0] ||
            (recycleBlocked ? entries
                .sort((left, right) => left[1].blockedUntil - right[1].blockedUntil)[0] : null);
        if (!replaceable) return null;
        records.delete(replaceable[0]);
    }
    record = { firstFailure: now, lastSeen: now, failures: 0, blockedUntil: 0 };
    records.set(key, record);
    return record;
};
const userKey = (source, user) => `${source}|${user}`;
const allowed = (source, user, now) => {
    const sourceRecord = getRecord(sourceRecords, sourceCapacity, source, now);
    const userRecord = userRecords.get(userKey(source, user));
    for (const record of [sourceRecord, userRecord].filter(Boolean)) {
        if (record.blockedUntil > now) return false;
        if (record.blockedUntil || now - record.firstFailure >= windowSeconds) {
            record.failures = 0;
            record.firstFailure = now;
            record.blockedUntil = 0;
        }
        record.lastSeen = now;
    }
    return true;
};
const failed = (source, user, now) => {
    for (const [records, capacity, key, recycleBlocked] of [
        [sourceRecords, sourceCapacity, source, false],
        [userRecords, userCapacity, userKey(source, user), true],
    ]) {
        const record = getRecord(records, capacity, key, now, recycleBlocked);
        if (!record || record.blockedUntil > now) continue;
        if (now - record.firstFailure >= windowSeconds) {
            record.failures = 0;
            record.firstFailure = now;
        }
        record.failures++;
        record.lastSeen = now;
        if (record.failures >= limit) record.blockedUntil = now + cooldownSeconds;
    }
};
const succeeded = (source, user) => {
    sourceRecords.delete(source);
    userRecords.delete(userKey(source, user));
};

for (let attempt = 0; attempt < limit; attempt++) {
    assert.equal(allowed('198.51.100.10', 'alice', 100), true, 'initial credential checks proceed');
    failed('198.51.100.10', 'alice', 100 + attempt);
}
assert.equal(allowed('198.51.100.10', 'alice', 110), false,
    'new IKE_SA from the same source is rejected before credential evaluation');
assert.equal(allowed('198.51.100.11', 'alice', 110), true,
    'a username lockout from one source does not extend to other sources');
assert.equal(allowed('198.51.100.11', 'bob', 110), true,
    'an unrelated username remains able to authenticate');
assert.equal(allowed('198.51.100.10', 'alice', 404), true, 'cooldown expiry allows attempts again');
succeeded('198.51.100.10', 'alice');
assert.equal(allowed('198.51.100.10', 'alice', 405), true, 'success clears source and username records');

for (let source = 0; source < sourceCapacity; source++) {
    const address = `198.51.100.${source}`;
    for (let attempt = 0; attempt < limit; attempt++) {
        assert.equal(allowed(address, `locked-${source}`, 1000), true);
        failed(address, `locked-${source}`, 1000 + attempt);
    }
}
assert.equal(sourceRecords.size, sourceCapacity, 'source table is filled with active lockouts');
assert.equal(allowed('203.0.113.1', 'new-user', 1010), true,
    'a new source can proceed when all source slots are locked');
assert.equal(allowed('198.51.100.0', 'locked-0', 1010), false,
    'a previously blocked source keeps its lockout after table saturation');
assert.equal(allowed('203.0.113.1', 'locked-0', 1010), true,
    'a username locked from one source can authenticate from a new source');

for (let user = 0; user < userCapacity; user++) {
    const address = `10.${user >> 8}.${user & 255}.1`;
    for (let attempt = 0; attempt < limit; attempt++) {
        allowed(address, `flood-${user}`, 2000);
        failed(address, `flood-${user}`, 2000 + attempt);
    }
}
assert.equal([...userRecords.values()].filter(record => record.blockedUntil > 2010).length, userCapacity,
    'username table is filled with active lockouts');
assert.equal(allowed('192.0.2.1', 'carol', 2010), true,
    'an untracked username is not refused when every username slot is locked');
for (let attempt = 0; attempt < limit; attempt++) failed('192.0.2.1', 'carol', 2010 + attempt);
assert.equal(allowed('192.0.2.1', 'carol', 2020), false,
    'a username admitted under table pressure is still throttled for its source');
assert.equal(allowed('192.0.2.2', 'carol', 2020), true,
    'that lockout does not extend to other sources');

console.log('IPsec auth throttle source contracts and policy model passed (not compiled C or live IKE).');