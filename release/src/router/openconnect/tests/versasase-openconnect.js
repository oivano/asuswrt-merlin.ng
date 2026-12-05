'use strict';

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '../../../../..');

function read(relative) {
  return fs.readFileSync(path.join(root, relative), 'utf8');
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

const library = read('release/src/router/openconnect/library.c');
const makefile = read('release/src/router/openconnect/Makefile.am');
const makefileTemplate = read('release/src/router/openconnect/Makefile.in');
const header = read('release/src/router/openconnect/openconnect-internal.h');
const source = read('release/src/router/openconnect/versasase.c');
const cli = read('release/src/router/openconnect/vsacli');
const routerMakefile = read('release/src/router/Makefile');

assert(/\.name = "versasase"/.test(library), 'OpenConnect protocol name versasase is missing');
assert(/\.obtain_cookie = versasase_obtain_cookie/.test(library), 'Versa cookie callback is not registered');
assert(/\.udp_protocol = "DTLS"/.test(library), 'Versa DTLS transport is not declared');
assert(/lib_srcs_cisco =.*versasase\.c/.test(makefile), 'versasase.c is missing from the build');
assert(/lib_srcs_cisco =.*versasase\.c/.test(makefileTemplate), 'versasase.c is missing from the generated build template');
const ciscoObjects = makefileTemplate.match(/^am__objects_10 = ((?:[^\n]*\\\n)*[^\n]*)/m);
assert(ciscoObjects && /\blibopenconnect_la-versasase\.lo\b/.test(ciscoObjects[1]), 'Versa object is missing from the library');
assert(/\$\(am__objects_10\)/.test(makefileTemplate.match(/^am__objects_42 = ((?:[^\n]*\\\n)*[^\n]*)/m)?.[1] || ''), 'Cisco objects are missing from the library');
assert(/^libopenconnect_la-versasase\.lo: versasase\.c$/m.test(makefileTemplate), 'Versa compile rule is missing');
assert(/^@am__fastdepCC_TRUE@.*-c -o libopenconnect_la-versasase\.lo .*versasase\.c$/m.test(makefileTemplate), 'Versa fast dependency compile command is missing');
assert(/^@am__fastdepCC_FALSE@.*-c -o libopenconnect_la-versasase\.lo .*versasase\.c$/m.test(makefileTemplate), 'Versa fallback compile command is missing');
assert(/int versasase_obtain_cookie/.test(header), 'Versa callback declaration is missing');
assert(/#include <config\.h>\s*\n\s*#include "openconnect-internal\.h"/.test(source), 'Versa must include config.h before the internal header');
assert(source.includes('/secure-access/services/gateway'), 'Versa gateway endpoint is missing');
assert(source.includes('"prelogin"') && source.includes('"login"'), 'Versa prelogin/login exchange is missing');
assert(source.includes('versa_parse_action_status(body, "prelogin")'), 'Versa login is not gated on successful prelogin');
assert(!source.includes('detect_trusted_network=true'), 'Unsupported detect_trusted_network parameter is present');
assert(source.includes('"cookie"') && source.includes('"tunnel-password"'), 'Versa XML credential parsing is missing');
assert(source.includes('http_add_cookie(vpninfo, "webvpn"'), 'CSTP cookie mapping is missing');
assert(cli.includes('TRANSPORT=ssl-dtls') && !/\bswanctl\b/.test(cli), 'Versa CLI must be SSL/DTLS-only');
assert(cli.includes('vsacli register'), 'Canonical vsacli register command is missing');
assert(/usr\/sbin\/vsacli/.test(read('release/src/router/Makefile')), 'vsacli firmware install name is missing');
assert(cli.includes('--json'), 'JSON status/list support is missing');
assert(cli.includes('--enterprise'), 'Enterprise selection is missing');
assert(!/anyconnect\|nc\|gp\|pulse\|fortinet/.test(cli), 'Generic OpenConnect protocols must not be advertised by vsacli');
assert(cli.includes('--profile'), 'Profile selection is missing');
assert(cli.includes('--group'), 'Gateway group selection is missing');
assert(cli.includes('delete') && cli.includes('list_profiles'), 'Delete/list commands are missing');
assert(routerMakefile.includes('openconnect/vsacli $(INSTALLDIR)/openconnect/usr/sbin/vsacli'), 'Canonical vsacli is missing from firmware install');
assert(!routerMakefile.includes('/usr/sbin/versasase'), 'Legacy versasase CLI alias is present');
assert(cli.includes('openconnect_client1_server') && cli.includes('openconnect_client1_password'), 'NVRAM-backed registration is missing');
assert(cli.includes('/sbin/rc start_openconnect_client1') && cli.includes('/sbin/rc stop_openconnect_client1'), 'NVRAM OpenConnect lifecycle integration is missing');
assert(source.includes('OPENCONNECT_PROTO_VERSASASE') || read('release/src/router/rc/rc_openconnect.h').includes('VERSASASE'), 'Versa protocol enum is missing');
assert(read('release/src/router/rc/rc_openconnect.c').includes('"versasase"'), 'Versa protocol parser is missing');
assert(read('release/src/router/rc/rc_openconnect.c').includes('--servercert'), 'Server certificate pin support is missing');
assert(read('release/src/router/rc/rc_openconnect.c').includes('--no-dtls'), 'DTLS disable support is missing');
assert(!source.includes('bcmnvram.h'), 'Versa OpenConnect source must not depend on router-only bcmnvram.h');
assert(read('release/src/router/rc/rc_openconnect.c').includes('argv[argc++] = "--cookie"'), 'Persisted Versa cookie reuse is missing');
assert(read('release/src/router/shared/defaults.c').includes('openconnect_client1_cookie'), 'Versa cookie NVRAM key is missing');
assert(read('release/src/router/openconnect/vpnc-script').includes('openconnect_up_client'), 'Tunnel up lifecycle hook is missing');
assert(read('release/src/router/openconnect/vpnc-script').includes('openconnect_down_client'), 'Tunnel down lifecycle hook is missing');
assert(read('release/src/router/rc/services.c').includes('openconnect_up_handler(1)'), 'NVRAM tunnel up status handler is missing');
assert(read('release/src/router/rc/services.c').includes('openconnect_down_handler(1)'), 'NVRAM tunnel down status handler is missing');
assert(cli.includes('openconnect_client1_state') && cli.includes('openconnect_client1_errno'), 'NVRAM status reporting is missing');
assert(cli.includes('reconcile_status') && cli.includes('/var/run/openconnect_1.pid'), 'Stale NVRAM status reconciliation is missing');
assert(cli.includes('"profiles":%d') && cli.includes('"gateway":"%s"'), 'JSON list profile parity is missing');
const asp = read('release/src/router/www/Advanced_OpenConnect_Content.asp');
assert(asp.includes('["versasase", "Versa Secure Access"]'), 'Versa protocol is missing from the UI');
assert(asp.includes('openconnect_client_servercert'), 'Server certificate pin UI is missing');
assert(asp.includes('openconnect_client_disable_dtls'), 'DTLS control is missing from the UI');
assert(asp.includes('openconnect_client_redirect_gateway') && asp.includes('openconnect_client_accept_dns') && asp.includes('openconnect_client_accept_domain'), 'Routing/DNS controls are missing from the UI');
assert(makefile.includes('EXTRA_DIST += vsacli'), 'CLI is missing from the source distribution');

console.log('versasase-openconnect source contracts pass');
