const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const web = fs.readFileSync(path.join(root, 'release/src/router/httpd/web.c'), 'utf8');
const parserStart = web.indexOf('get_ipsec_conn_info(struct json_object *ipsec_conn_obj');
const parserEnd = web.indexOf('\nstatic int\n', parserStart + 1);
const parser = web.slice(parserStart, parserEnd);

assert.match(parser, /ipsec_status_read_line\(p_fp, line, sizeof\(line\)\)/);
assert.match(parser, /ipsec_status_parse_peer\(line, ipaddr, sizeof\(ipaddr\), peer_identity, sizeof\(peer_identity\)\)/);
assert.match(parser, /snprintf\(access_key, sizeof\(access_key\), "%s\|%s", profile_name, ipaddr\)/);
assert.doesNotMatch(parser, /fgets\(line, sizeof\(line\), p_fp\)|strncpy\(/);
assert.match(parser, /struct json_object \*ipsec_conn_array = NULL;/);
assert.ok(parser.indexOf('popen(cmd, "r")') < parser.indexOf('ipsec_conn = json_object_new_array()'));
for (const category of ['h2n', 'h2nv2', 'other']) {
    assert.match(parser, new RegExp(`if\\(json_object_array_length\\(ipsec_profile_${category}_array\\)\\)[\\s\\S]*?else\\s+json_object_put\\(ipsec_profile_${category}_array\\);`));
}

const extractFunction = name => {
    const namePosition = web.indexOf(`${name}(`);
    const start = web.lastIndexOf('\n', namePosition) + 1;
    assert.notEqual(start, -1, `missing ${name}`);
    const open = web.indexOf('{', start);
    let depth = 0;
    for (let index = open; index < web.length; index++) {
        if (web[index] === '{') depth++;
        if (web[index] === '}' && --depth === 0) return web.slice(start, index + 1);
    }
    assert.fail(`unterminated ${name}`);
};

const helpers = ['ipsec_status_copy_span', 'ipsec_status_parse_peer', 'ipsec_status_read_line', 'ipsec_status_copy_value', 'ipsec_status_format_elapsed', 'ipsec_status_access_sessions_begin', 'ipsec_status_access_sessions_clear_unseen', 'ipsec_status_access_reset', 'ipsec_status_access_start', 'ipsec_status_format_access_time']
    .map(extractFunction).join('\n');
const harness = `
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define IPSEC_ACCESS_START_LIMIT 32
typedef struct {
    char key[128];
    time_t start;
    int seen;
} ipsec_access_start_t;
static ipsec_access_start_t ipsec_access_starts[IPSEC_ACCESS_START_LIMIT];
${helpers}
int main(void)
{
    char address[16] = {0}, identity[33] = {0}, line[1024] = {0};
    char access_time[64] = {0}, rekey_time[64] = {0}, fresh_time[64] = {0}, elapsed[64] = {0}, long_identity[401], oversized[601];
    FILE *stream;
    const char *valid = "Host-to-Netv2[1]: ESTABLISHED, 2 hours, 192.0.2.1[local]...198.51.100.7[peer]\\n";

    assert(ipsec_status_parse_peer(valid, address, sizeof(address), identity, sizeof(identity)));
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 2 hours ago, 192.0.2.1[local]...198.51.100.7[peer]\\n", "Host-to-Netv2|198.51.100.7|peer", access_time, sizeof(access_time));
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 10 minutes ago, 192.0.2.1[local]...198.51.100.7[peer]\\n", "Host-to-Netv2|198.51.100.7|peer", rekey_time, sizeof(rekey_time));
    assert(strlen(access_time) > 0);
    assert(strcmp(access_time, rekey_time) == 0);
    ipsec_status_format_elapsed(elapsed, sizeof(elapsed), 90061);
    assert(strcmp(elapsed, "1 day, 1 hour") == 0);
    ipsec_status_format_elapsed(elapsed, sizeof(elapsed), 3661);
    assert(strcmp(elapsed, "1 hour, 1 minute") == 0);
    ipsec_status_format_elapsed(elapsed, sizeof(elapsed), 61);
    assert(strcmp(elapsed, "1 minute, 1 second") == 0);
    ipsec_status_format_elapsed(elapsed, sizeof(elapsed), 1);
    assert(strcmp(elapsed, "1 second") == 0);
    ipsec_status_access_sessions_begin();
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 10 minutes ago, 192.0.2.1[local]...198.51.100.7[peer]\\n", "Host-to-Netv2|198.51.100.7|peer", rekey_time, sizeof(rekey_time));
    ipsec_status_access_sessions_clear_unseen();
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 9 minutes ago, 192.0.2.1[local]...198.51.100.7[peer]\\n", "Host-to-Netv2|198.51.100.7|peer", rekey_time, sizeof(rekey_time));
    assert(strcmp(access_time, rekey_time) == 0);
    ipsec_status_access_sessions_begin();
    ipsec_status_access_sessions_clear_unseen();
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 1 minute ago, 192.0.2.1[local]...198.51.100.7[peer]\\n", "Host-to-Netv2|198.51.100.7|peer", fresh_time, sizeof(fresh_time));
    assert(strcmp(access_time, fresh_time) != 0);
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 5 minutes ago, 192.0.2.1[local]...198.51.100.7[peer-a]\\n", "Host-to-Netv2|198.51.100.7", access_time, sizeof(access_time));
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 4 minutes ago, 192.0.2.1[local]...198.51.100.7[peer-b]\\n", "Host-to-Netv2|198.51.100.7", rekey_time, sizeof(rekey_time));
    assert(strcmp(access_time, rekey_time) == 0);
    ipsec_status_access_reset("Host-to-Netv2|198.51.100.7");
    ipsec_status_format_access_time("Host-to-Netv2[1]: ESTABLISHED 1 minute ago, 192.0.2.1[local]...198.51.100.7[peer-b]\\n", "Host-to-Netv2|198.51.100.7", fresh_time, sizeof(fresh_time));
    assert(strcmp(access_time, fresh_time) != 0);
    assert(strcmp(address, "198.51.100.7") == 0);
    assert(strcmp(identity, "peer") == 0);

    memset(long_identity, 'A', sizeof(long_identity) - 1);
    long_identity[sizeof(long_identity) - 1] = '\\0';
    snprintf(line, sizeof(line), "Host-to-Netv2[1]: CONNECTING, 1 second, 192.0.2.1[local]...198.51.100.7[%s]\\n", long_identity);
    assert(ipsec_status_parse_peer(line, address, sizeof(address), identity, sizeof(identity)));
    assert(strlen(identity) == sizeof(identity) - 1);

    snprintf(line, sizeof(line), "Host-to-Netv2[1]: CONNECTING, 1 second, 192.0.2.1[local]...198.51.100.7[%s[,]]\\n", long_identity);
    assert(!ipsec_status_parse_peer(line, address, sizeof(address), identity, sizeof(identity)));
    assert(!ipsec_status_parse_peer("Host-to-Netv2[1]: CONNECTING, x]", address, sizeof(address), identity, sizeof(identity)));
    assert(!ipsec_status_parse_peer("  Remote EAP identity: [1]: CONNECTING, 1 second, 192.0.2.1[local]...198.51.100.7[peer]\\n", address, sizeof(address), identity, sizeof(identity)));
    memset(line, 'B', 400);
    memcpy(line, "Remote XAuth identity: ", 23);
    line[400] = '\\n';
    line[401] = '\\0';
    ipsec_status_copy_value(identity, sizeof(identity), line, "Remote XAuth identity:");
    assert(strlen(identity) == sizeof(identity) - 1);

    memset(oversized, 'X', sizeof(oversized) - 1);
    memcpy(oversized + sizeof(oversized) - 1 - 10, "CONNECTING", 10);
    oversized[sizeof(oversized) - 1] = '\\n';
    stream = tmpfile();
    assert(stream != NULL);
    assert(fwrite(oversized, 1, sizeof(oversized), stream) == sizeof(oversized));
    assert(fwrite(valid, 1, strlen(valid), stream) == strlen(valid));
    rewind(stream);
    assert(ipsec_status_read_line(stream, line, 512) == -1);
    assert(line[0] == '\\0');
    assert(ipsec_status_read_line(stream, line, 512) == 1);
    assert(strcmp(line, valid) == 0);
    assert(ipsec_status_read_line(stream, line, 512) == 0);
    fclose(stream);
    return 0;
}
`;

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipsec-statusall-'));
try {
    const sourcePath = path.join(tempDir, 'test.c');
    const binaryPath = path.join(tempDir, 'test');
    fs.writeFileSync(sourcePath, harness);
    const compile = spawnSync('cc', [
        '-std=c99', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
        '-fno-omit-frame-pointer', sourcePath, '-o', binaryPath
    ], { encoding: 'utf8' });
    assert.equal(compile.status, 0, compile.stderr || compile.stdout);
    const run = spawnSync(binaryPath, [], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr || run.stdout);
} finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
}

console.log('PASS: statusall peer parsing and overlong-line handling under ASan/UBSan');