const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root,
    'release/src-rt-6.x.4708/linux/linux-2.6.36/kernel/futex.c'), 'utf8');
const code = source.replace(/\/\*[\s\S]*?\*\//g, '');

function body(name) {
    const start = code.search(new RegExp(`\\n(?:static )?[^\\n;]*\\b${name}\\(`));
    assert(start >= 0, `${name} present`);
    const open = code.indexOf('{', start);
    let depth = 0;
    for (let i = open; i < code.length; i++) {
        if (code[i] === '{') depth++;
        else if (code[i] === '}' && --depth === 0)
            return code.slice(open, i + 1);
    }
    throw new Error(`${name} unterminated`);
}

const update = body('pi_state_update_owner');
assert.match(update, /list_del_init\(&pi_state->list\);[\s\S]*pi_state->owner = new_owner;\s*if \(new_owner\) \{[\s\S]*list_add\(&pi_state->list, &new_owner->pi_state_list\);/,
    'owner update moves pi_state between owner lists and tolerates NULL');

const fixup = body('fixup_pi_state_owner');
assert.match(fixup, /handle_fault:[\s\S]*if \(pi_state->owner != oldowner\)\s*return 0;\s*if \(!ret\)\s*goto retry;\s*pi_state_update_owner\(pi_state, rt_mutex_owner\(&pi_state->pi_mutex\)\);\s*return ret;\s*\}$/,
    'unresolvable fault makes pi_state->owner the rt_mutex owner');

const lockPi = body('futex_lock_pi');
assert.doesNotMatch(lockPi, /rt_mutex_unlock/,
    'futex_lock_pi never unlocks the rt_mutex after a failed fixup');

const waitPi = body('futex_wait_requeue_pi');
assert.doesNotMatch(waitPi, /rt_mutex_unlock|rt_mutex_owner\(pi_mutex\)/,
    'WAIT_REQUEUE_PI fault path neither unlocks nor dereferences pi_mutex');
assert.match(waitPi, /unqueue_me_pi\(&q\);\s*\}\s*if \(ret == -EINTR\)/,
    'WAIT_REQUEUE_PI keeps the -EINTR translation');

const wake = body('wake_futex_pi');
assert.match(wake, /if \(pi_state->owner != current\)\s*return -EINVAL;/,
    'only the pi_state owner may hand over the rt_mutex');
assert.doesNotMatch(wake, /FUTEX_OWNER_DIED/,
    'unlock always rewrites the owner TID, even with OWNER_DIED set');

const unlockPi = body('futex_unlock_pi');
assert.match(unlockPi, /\n\tret = unlock_futex_pi\(uaddr, uval\);/,
    'no-waiter unlock always clears the owner TID');

const atomic = body('futex_lock_pi_atomic');
assert.match(atomic, /if \(unlikely\(!curval\)\)\s*return futex_top_waiter\(hb, key\) \? -EINVAL : 1;/,
    '0 -> TID acquisition is rejected while kernel waiters exist');
assert.match(atomic, /if \(unlikely\(force_take\)\)/,
    'TID 0 takeover only after lookup found no kernel state');
assert.match(atomic, /if \(!\(curval & FUTEX_TID_MASK\)\) \{\s*force_take = 1;\s*goto retry;/,
    'takeover requires a zero owner TID');

const lookup = body('lookup_pi_state');
assert.match(lookup, /if \(uval & FUTEX_OWNER_DIED\) \{\s*if \(!pi_state->owner\) \{\s*if \(pid\)\s*return -EINVAL;\s*goto out_state;\s*\}\s*if \(!pid\)\s*goto out_state;\s*\} else if \(!pi_state->owner\) \{\s*return -EINVAL;\s*\}\s*if \(pid != task_pid_vnr\(pi_state->owner\)\)\s*return -EINVAL;\s*out_state:/,
    'existing pi_state is only shared when the user TID matches its owner');
assert.match(lookup, /p = futex_find_get_task\(pid\);\s*if \(!p\)\s*return -ESRCH;\s*if \(unlikely\(p->flags & PF_KTHREAD\)\) \{\s*put_task_struct\(p\);\s*return -EPERM;\s*\}/,
    'pi_state never attaches to a kernel thread');

console.log('futex PI owner-fixup source contracts passed');
