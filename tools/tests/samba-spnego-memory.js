const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const parserPath = 'release/src/router/samba-3.6.x_opwrt/source/libcli/auth/spnego_parse.c';
const serverPath = 'release/src/router/samba-3.6.x_opwrt/source/source3/rpc_server/dcesrv_spnego.c';
const parser = fs.readFileSync(path.join(root, parserPath), 'utf8');
const server = fs.readFileSync(path.join(root, serverPath), 'utf8');

assert.doesNotMatch(parser, /talloc(?:_realloc)?\(NULL,[\s\S]*?const char \*/,
    'mechTypes must not be allocated from the top-level talloc context');
assert.match(parser, /token->mechTypes = talloc_array\(mem_ctx, const char \*, 2\)/,
    'mechTypes array is rooted in the caller memory context');
assert.match(parser, /talloc_realloc\(mem_ctx,[\s\S]*?token->mechTypes,[\s\S]*?const char \*, i\+2\)/,
    'mechTypes reallocations preserve caller context ownership');
assert.match(parser, /asn1_read_OID\(asn1, mem_ctx, &oid\)/,
    'each mechTypes OID is rooted in the caller memory context');
assert.match(parser, /i >= ASN1_MAX_OIDS - 1/,
    'oversized mechTypes lists are rejected by the existing ASN.1 OID bound');
assert.match(parser, /token->mechTypes\[i\] = NULL;/,
    'mechTypes arrays retain a null terminator');
assert.match(parser, /case SPNEGO_NEG_TOKEN_INIT:[\s\S]*?for \(i = 0; spnego->negTokenInit\.mechTypes\[i\]; i\+\+\)[\s\S]*?talloc_free\(discard_const\(spnego->negTokenInit\.mechTypes\[i\]\)\)/,
    'spnego_free_data releases decoded OID strings explicitly');

assert.match(server, /ZERO_STRUCT\(sp_in\);/,
    'the decoded SPNEGO union is initialized before parsing');
const stepStart = server.indexOf('NTSTATUS spnego_server_step(');
assert.ok(stepStart >= 0, 'spnego_server_step exists');
const stepBody = server.slice(stepStart);
assert.match(stepBody, /spnego_free_data\(&sp_in\);/,
    'server step frees the decoded SPNEGO data');
assert.match(stepBody, /status = NT_STATUS_INVALID_PARAMETER;\s*goto done;/,
    'wrong AUTH_DONE state reaches the cleanup path');
assert.doesNotMatch(stepBody.slice(0, stepBody.indexOf('done:')), /data_blob_free\(&token_in\)/,
    'token_in alias is not freed separately before sp_in cleanup');

console.log('PASS: Samba SPNEGO parser ownership and server cleanup source contracts');
