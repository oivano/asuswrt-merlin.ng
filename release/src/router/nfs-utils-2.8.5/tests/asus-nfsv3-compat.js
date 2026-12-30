const assert = require('assert');
const fs = require('fs');
const path = require('path');

const router = path.resolve(__dirname, '../..');
const source = path.join(router, 'nfs-utils-2.8.5');
const read = file => fs.readFileSync(path.join(source, file), 'utf8');
const makefile = fs.readFileSync(path.join(router, 'Makefile'), 'utf8');
const usb = fs.readFileSync(path.join(router, 'rc/usb.c'), 'utf8');
const kernel = fs.readFileSync(path.join(router, '../../src-rt-6.x.4708/linux/linux-2.6.36/config_base.6a'), 'utf8');

assert.match(read('configure.ac'), /AC_INIT\(\[linux nfs-utils\],\[2\.8\.5\]/);
assert.match(makefile, /obj-\$\(RTCONFIG_NFS\)\s*\+=\s*nfs-utils-2\.8\.5\b/);
assert.doesNotMatch(makefile, /obj-\$\(RTCONFIG_NFS\)\s*\+=\s*nfs-utils-1\.3\.4\b/);
for (const option of ['nfsv4', 'ipv6', 'tirpc', 'gss', 'mount', 'junction'])
  assert.ok(makefile.includes(`--disable-${option}`), option);
for (const binary of ['nfsd/nfsd', 'mountd/mountd', 'exportfs/exportfs',
  'showmount/showmount', 'statd/statd', 'statd/sm-notify'])
  assert.ok(makefile.includes(`nfs-utils-2.8.5/utils/${binary}`), binary);

assert.match(kernel, /^CONFIG_NFSD_V3=y$/m);
assert.match(kernel, /^# CONFIG_NFSD_V4 is not set$/m);
assert.match(usb, /eval\("\/usr\/sbin\/nfsd", "-V 2"\)/);
assert.match(usb, /eval\("\/usr\/sbin\/nfsd", "-N 2"\)/);
assert.match(usb, /eval\("\/usr\/sbin\/mountd", "-V 2"\)/);
assert.match(usb, /eval\("\/usr\/sbin\/mountd", "-N 2"\)/);

const nfsd = read('utils/nfsd/nfsd.c');
assert.match(nfsd, /case 'N':[\s\S]*?case 3:\s*case 2:\s*NFSCTL_VERUNSET\(versbits, c\)/);
assert.match(nfsd, /case 'V':[\s\S]*?case 3:\s*case 2:\s*NFSCTL_VERSET\(versbits, c\)/);
assert.match(read('support/include/nfs/nfs.h'), /#ifdef ASUS_NFSV3_ONLY\s*#define NFSCTL_PROTODEFAULT\s+\(NFSCTL_TCPBIT \| NFSCTL_UDPBIT\)/);
assert.doesNotMatch(read('utils/mountd/mountd.c'), /\bO_PATH\b/);

const callback = read('utils/statd/callback.c');
assert.match(callback, /sap == NULL \|\| !nfs_is_v4_loopback\(sap\)/);
assert.ok(callback.indexOf('!nfs_is_v4_loopback(sap)') < callback.indexOf('ha_callout("sm-notify"'));
assert.match(read('utils/statd/statd.c'), /"\/var\/run\/rpc\.statd\.pid"/);
assert.match(read('utils/statd/sm-notify.c'), /"\/var\/run\/sm-notify\.pid"/);
assert.match(read('support/misc/xstat.c'), /#ifndef AT_NO_AUTOMOUNT\s*#define AT_NO_AUTOMOUNT 0/);

console.log('NFSv3 firmware compatibility source contracts passed');