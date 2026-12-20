const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const negprotPath = path.join(root, 'release/src/router/samba-3.6.x_opwrt/source/source3/smbd/negprot.c');
const processPath = path.join(root, 'release/src/router/samba-3.6.x_opwrt/source/source3/smbd/process.c');
const globalsPath = path.join(root, 'release/src/router/samba-3.6.x_opwrt/source/source3/smbd/globals.h');

const negprot = fs.readFileSync(negprotPath, 'utf8');
const processSource = fs.readFileSync(processPath, 'utf8');
const globals = fs.readFileSync(globalsPath, 'utf8');

const failureBranch = negprot.slice(
    negprot.indexOf('} else {', negprot.indexOf('if(choice != -1)', negprot.indexOf('void reply_negprot'))),
    negprot.indexOf('DEBUG( 5, ( "negprot index=%d\\n", choice )', negprot.indexOf('void reply_negprot'))
);

assert(failureBranch.includes('No protocol supported'), 'negative negotiation branch must still log failure');
assert(failureBranch.includes('srv_send_smb(sconn,'), 'negative negotiation must send refusal');
assert(failureBranch.indexOf('srv_send_smb(sconn,') < failureBranch.indexOf('exit_server_cleanly("no acceptable protocol offered")'),
    'negative negotiation must send refusal before closing');
assert(failureBranch.includes('TALLOC_FREE(req->outbuf)'), 'negative negotiation must free output after sending');

assert(globals.includes('bool smb1_negotiated;'), 'server connection must track successful SMB1 negotiation');
assert(negprot.includes('sconn->smb1_negotiated = true;'), 'successful SMB1 negotiation must set connection state');
assert(processSource.includes('CVAL(inbuf, smb_com) != 0x72'), 'SMB1 negotiation command detection must remain present');
assert(processSource.includes('!sconn->smb1_negotiated'), 'pre-negotiation SMB1 packets must be guarded');
assert(processSource.includes('exit_server_cleanly("SMB1 packet received before successful negotiation")'),
    'pre-negotiation SMB1 packets must close the connection');

console.log('PASS: SMB1 min-protocol negotiation source contracts');
