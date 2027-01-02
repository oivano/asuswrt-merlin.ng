'use strict';

const assert = require('assert');
const fs = require('fs');

const files = {
  customReceive: 'release/src/router/802.1x/ieee802_1x.c',
  customVerify: 'release/src/router/802.1x/radius.c',
  customClient: 'release/src/router/802.1x/radius_client.c',
  wpaVerify: 'release/src/router/wpa_supplicant/src/radius/radius.c',
  wpaClient: 'release/src/router/wpa_supplicant/src/radius/radius_client.c',
};

const text = Object.fromEntries(
  Object.entries(files).map(([key, path]) => [key, fs.readFileSync(path, 'utf8')])
);

assert(text.customReceive.includes('if (Radius_msg_verify(msg, shared_secret, shared_secret_len, req))'));
assert(!text.customReceive.includes('Allowing RADIUS Access-Reject'));
assert(!text.customReceive.includes('RADIUS_ATTR_EAP_MESSAGE, NULL, 0) < 0'));

for (const key of ['customVerify', 'wpaVerify']) {
  assert(text[key].includes('attr->length != sizeof(*attr) + MD5_MAC_LEN'));
  assert(text[key].includes('Invalid Message-Authenticator length'));
}

for (const key of ['customClient', 'wpaClient']) {
  assert(text[key].includes('for (r = '));
  assert(text[key].includes('if (r == req)'));
  assert(text[key].includes('case RADIUS_RX_QUEUED'));
  assert(text[key].includes('Remove ACKed RADIUS packet from retransmit list'));
}

// a response no handler accepts leaves the request linked for retransmission;
// freeing it there would leave a dangling entry on the list
const customTail = text.customClient.slice(text.customClient.indexOf('No RADIUS RX handler found'));
assert(!/^\s*Radius_client_msg_free\(req\);/m.test(customTail.slice(0, customTail.indexOf(' fail:'))));

console.log('radius-security-backport: PASS');
