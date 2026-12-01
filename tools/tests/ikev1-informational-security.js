const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const read = file => fs.readFileSync(path.join(root, 'release/src/router/strongswan/src/libcharon', file), 'utf8');
const message = read('encoding/message.c');
const informational = read('sa/ikev1/tasks/informational.c');
const manager = read('sa/ikev1/task_manager_v1.c');
const ike = read('sa/ike_sa.c');
const nativeTest = read('tests/suites/test_ike_delete.c');

const parse = message.slice(message.indexOf('METHOD(message_t, parse_body'), message.indexOf('static status_t add_fragment'));
assert.match(parse, /this->hash_verified = FALSE;/);
assert.match(parse, /if \(keymat_v1->get_hash_phase2[\s\S]*?first_payload != PLV1_HASH[\s\S]*?return VERIFY_ERROR;[\s\S]*?!chunk_equals_const\(hash, other_hash\)[\s\S]*?return FAILED;[\s\S]*?this->hash_verified = TRUE;/);
assert.match(message, /\.has_verified_hash = _has_verified_hash/);

const handler = informational.slice(informational.indexOf('METHOD(task_t, process_r'), informational.indexOf('METHOD(task_t, build_r'));
assert.match(handler, /if \(!message->has_verified_hash\(message\)\)[\s\S]*?type < 16384[\s\S]*?status = FAILED;[\s\S]*?continue;[\s\S]*?type == INITIAL_CONTACT_IKEV1/);
assert.match(handler, /case PLV1_DELETE:\s*if \(!message->has_verified_hash\(message\)\)[\s\S]*?continue;[\s\S]*?isakmp_delete_create/);
const redirect = handler.slice(handler.indexOf('else if (type == UNITY_LOAD_BALANCE)'), handler.indexOf('else if (type < 16384)'));
const redirectGuard = redirect.match(/if \((!this->ike_sa->get_id[\s\S]*?!this->ike_sa->get_peer_cfg\(this->ike_sa\))\)\s*\{/);
assert(redirectGuard);
assert(redirect.indexOf('continue;') < redirect.indexOf('set_other_host'));
assert(redirect.indexOf('set_other_host') < redirect.indexOf('->reauth'));
const redirectExpr = redirectGuard[1]
    .replace(/this->ike_sa->get_id\(this->ike_sa\)->is_initiator\(\s*this->ike_sa->get_id\(this->ike_sa\)\)/g, 'initiator')
    .replace(/this->ike_sa->get_state\(this->ike_sa\)/g, 'state')
    .replace(/this->ike_sa->get_peer_cfg\(this->ike_sa\)/g, 'configured');
for (const initiator of [false, true]) {
    for (const state of ['connecting', 'established', 'rekeying']) {
        for (const configured of [false, true]) {
            const rejected = vm.runInNewContext(redirectExpr, { initiator, state, configured, IKE_ESTABLISHED: 'established' });
            assert.equal(rejected, !(initiator && state === 'established' && configured));
        }
    }
}

const reauth = ike.slice(ike.indexOf('METHOD(ike_sa_t, reauth'), ike.indexOf('static bool is_task_queued'));
const reauthGuard = reauth.match(/if \((!this->peer_cfg\s*\|\|[\s\S]*?!this->ike_sa_id->is_initiator\(this->ike_sa_id\)\))\)\s*\{[\s\S]*?return DESTROY_ME;/);
assert(reauthGuard);
assert(reauth.indexOf('return DESTROY_ME;') < reauth.indexOf('reset(this, TRUE)'));
const reauthExpr = reauthGuard[1].replace(/this->peer_cfg/g, 'configured')
    .replace(/this->state/g, 'state')
    .replace(/this->ike_sa_id->is_initiator\(this->ike_sa_id\)/g, 'initiator');
for (const configured of [false, true]) {
    for (const initiator of [false, true]) {
        for (const state of ['connecting', 'established']) {
            const rejected = vm.runInNewContext(reauthExpr, { configured, initiator, state, IKE_CONNECTING: 'connecting' });
            assert.equal(rejected, !configured || (state === 'connecting' && !initiator));
        }
    }
}

const queue = manager.slice(manager.indexOf('METHOD(task_manager_t, queue_ike, void'), manager.indexOf('METHOD(task_manager_t, queue_ike_reauth'));
assert.match(queue, /get_peer_cfg\(this->ike_sa\);\s*if \(!peer_cfg\)[\s\S]*?return;[\s\S]*?queue_task\([\s\S]*?peer_cfg->has_option/);
const request = manager.slice(manager.indexOf('static status_t process_request'), manager.indexOf('static status_t process_response'));
assert.match(request, /!message->has_verified_hash\(message\)[\s\S]*?task->process\(task, message\)[\s\S]*?task->destroy\(task\);[\s\S]*?return status == SUCCESS \? SUCCESS : DESTROY_ME;[\s\S]*?process_dpd\(this, message\)/);
const dispatch = manager.slice(manager.indexOf('METHOD(task_manager_t, process_message'), manager.indexOf('METHOD(task_manager_t, queue_task_delayed'));
assert(dispatch.indexOf('!msg->has_verified_hash(msg)') < dispatch.indexOf('for (i = 0; i < MAX_OLD_HASHES; i++)'));
assert.match(dispatch, /!msg->has_verified_hash\(msg\)[\s\S]*?process_request\(this, msg\)[\s\S]*?return SUCCESS;[\s\S]*?update_hosts/);
assert.match(dispatch, /informational_parsed = TRUE;[\s\S]*?!msg->has_verified_hash\(msg\)[\s\S]*?process_request\(this, msg\)[\s\S]*?return SUCCESS;[\s\S]*?have_task_queued\(this, TASK_AGGRESSIVE_MODE\)[\s\S]*?queue_message/);
assert.match(dispatch, /if \(!informational_parsed\)[\s\S]*?parse_message\(this, msg\)/);
const parseMessage = manager.slice(manager.indexOf('static status_t parse_message'), manager.indexOf('static void schedule_half_open_timeout'));
assert.equal((parseMessage.match(/if \(msg->get_exchange_type\(msg\) != INFORMATIONAL_V1\)\s*\{\s*send_notify/g) || []).length, 5);
assert.match(nativeTest, /ike_sa_create\(id, FALSE, IKEV1\)[\s\S]*?set_state\(sa, IKE_CONNECTING\)[\s\S]*?get_peer_cfg\(sa\)[\s\S]*?ck_assert_int_eq\(DESTROY_ME, sa->reauth\(sa\)\)/);
assert.match(nativeTest, /sa->reset\(sa, FALSE\)[\s\S]*?set_peer_cfg\(sa, peer\)[\s\S]*?ck_assert_int_eq\(DESTROY_ME, sa->reauth\(sa\)\)/);
assert.match(nativeTest, /tcase_add_test\(tc, test_ikev1_responder_reauth_without_config\)/);
console.log('IKEv1 informational security source and guard checks passed');