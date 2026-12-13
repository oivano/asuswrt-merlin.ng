const assert = require('assert');
const fs = require('fs');

const source = fs.readFileSync('release/src/router/rc/firewall.c', 'utf8');
assert(!source.includes('BWDPI_FILTER'), 'DSL firewall rules do not use BWDPI');
const fallback = source.slice(source.indexOf('static int apply_filter_fallback('), source.indexOf('\nvoid rule_apply_checking('));
assert(fallback.includes(':INPUT DROP [0:0]\\n:FORWARD DROP [0:0]'));
for (const chain of ['INPUT', 'FORWARD']) {
    const invalid = fallback.indexOf(`-A ${chain} -m state --state INVALID -j DROP`);
    const guest = fallback.indexOf(`-A ${chain} -m mark --mark %s/%s -j DROP`);
    const established = fallback.indexOf(`-A ${chain} -m state --state RELATED,ESTABLISHED -j ACCEPT`);
    const lan = fallback.indexOf(`-A ${chain} -i %s -j ACCEPT`);
    assert(invalid >= 0 && invalid < established && guest >= 0 && guest < established && established < lan);
    assert(fallback.includes(`"-A", "${chain}", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"`));
    assert(fallback.includes(`"-A", "${chain}", "-i", lan_if, "-j", "ACCEPT"`));
}
const restoreNd = fallback.indexOf('-A INPUT -p ipv6-icmp --icmpv6-type %s -j ACCEPT');
const restoreInvalid = fallback.indexOf('fprintf(fp, "-A INPUT -m state --state INVALID -j DROP');
assert(restoreNd >= 0 && restoreNd < restoreInvalid, 'restore fallback accepts neighbor discovery before INVALID drops');
assert(fallback.includes('static const char *icmpv6_types[] = { "133", "134", "135", "136" }'));
const emergencyNd = fallback.indexOf('eval(iptables, "-A", "INPUT", "-p", "ipv6-icmp", "--icmpv6-type", icmpv6_types[icmpv6_index]');
const emergencyInvalid = fallback.indexOf('eval(iptables, "-A", "INPUT", "-m", "state", "--state", "INVALID"');
assert(emergencyNd >= 0 && emergencyNd < emergencyInvalid);
assert(!fallback.includes('-A FORWARD -p ipv6-icmp --icmpv6-type %s -j ACCEPT'));
assert(!fallback.includes('eval(iptables, "-A", "FORWARD", "-p", "ipv6-icmp", "--icmpv6-type", icmpv6_types[icmpv6_index]'));
assert(!fallback.includes('-A FORWARD -i %s -o %s -j ACCEPT'));
assert(fallback.includes('snprintf(guest_mask, sizeof(guest_mask), "%s/%s", guest_mark, guest_mark)'));
for (const chain of ['input', 'forward']) {
    assert(fallback.includes(`if (${chain}_policy == 0) {`));
}
const diagnostic = source.slice(source.lastIndexOf('static int log_restore_failure('), source.indexOf('\nvoid rule_apply_checking('));
assert(!source.includes('"--test", failed'));
assert(diagnostic.includes('count < 3'));
assert(diagnostic.includes('"%s.failed.log", rule_path'));
assert(source.includes('static int restore_filter_rules(const char *rule_path, int ipv6)'));
assert(source.includes('ret = _eval(argv, have_log ? redirect : NULL, 0, NULL)'));
assert(source.includes('!strcmp(rule_name, "filter.default") || !strcmp(rule_name, "filter_ipv6.default")'));
assert(source.includes('? 1 : 3'));
assert(source.includes('attempt + 1 < max_attempts'));
assert(source.includes('rename(log_path, failed_log)'));
assert(source.includes('argv[1] = failed'));
assert(source.includes('eval("cp", rule_path, failed)'));
assert(!source.includes('eval("iptables-restore", FIREWALL_RULES("filter_rules"))'));
assert(!source.includes('eval("ip6tables-restore", FIREWALL_RULES("filter_rules_ipv6"))'));
assert(source.indexOf('log_restore_failure(rule_path, failed)') < source.indexOf('apply_filter_fallback(ipv6)', source.indexOf('void rule_apply_checking(')));
const ssh = source.slice(source.indexOf('static void write_ssh_wan_limits('), source.indexOf('\n#endif', source.indexOf('static void write_ssh_wan_limits(')));
assert(ssh.includes('if (xt_match_available("xt_hashlimit"))'));
assert(ssh.includes('--hashlimit-above 6/min --hashlimit-burst 5'));
assert(ssh.includes('--hashlimit-mode srcip --hashlimit-srcmask %d'));
assert(ssh.includes('-m recent --name ssh_wan%d --update --seconds 60 --hitcount 7 -j DROP'));
assert(ssh.includes('-m recent --name ssh_wan%d --set'));
assert(source.includes('static int xt_match_available(const char *match)'));
assert(source.includes('"/sys/module/%s/initstate"'));
assert(source.includes('xt_hashlimit unavailable; using reduced rate limits'));
assert(source.includes('xt_match_available("xt_hashlimit")'));
assert(source.includes('modprobe("xt_hashlimit")'));
assert(source.includes('modprobe("xt_length")'));
const startFirewall = source.slice(source.indexOf('int start_firewall(int wanunit, int lanunit)'));
const hashlimitLoad = startFirewall.indexOf('modprobe("xt_hashlimit")');
const lengthLoad = startFirewall.indexOf('modprobe("xt_length")');
const firstFilterWriter = startFirewall.indexOf('filter_setting(');
assert(hashlimitLoad >= 0 && hashlimitLoad < firstFilterWriter);
assert(lengthLoad >= 0 && lengthLoad < firstFilterWriter);
const echoRules = source.slice(source.indexOf('static void write_ipv6_forward_icmp_rules('), source.indexOf('\n#endif', source.indexOf('static void write_ipv6_forward_icmp_rules(')));
assert.match(echoRules, /if \(xt_match_available\("xt_hashlimit"\)\)/);
assert.match(echoRules, /const char \*lan_echo_limit = "-m limit --limit 20\/s --limit-burst 40"/);
assert(echoRules.includes('"-m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 2 "'));

const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const audit = path.resolve('tools/check-firewall-modules.py');
const config = fs.readFileSync('release/src-rt-6.x.4708/linux/linux-2.6/config_base.6a', 'utf8');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'firewall-module-audit-'));
const sourceFile = path.join(temp, 'firewall.c');
const configFile = path.join(temp, 'config');
function runAudit(modifiedSource, modifiedConfig) {
    fs.writeFileSync(sourceFile, modifiedSource);
    fs.writeFileSync(configFile, modifiedConfig);
    return spawnSync('python3', [audit, '--source', sourceFile, '--config', configFile], { encoding: 'utf8' });
}
try {
    assert.strictEqual(runAudit(source, config).status, 0);
    let result = runAudit(source.replace('modprobe("xt_hashlimit");', ''), config);
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, /-m hashlimit/);
    result = runAudit(source.replace('modprobe("ipt_REDIRECT");', ''), config);
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, /-j REDIRECT/);
    result = runAudit(source, config.replace('CONFIG_NETFILTER_XT_MATCH_STATE=y', '# CONFIG_NETFILTER_XT_MATCH_STATE is not set'));
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, /-m state/);
    for (const rule of [
        'fprintf(fp, "-A INPUT -m imaginary -j IMAGINARY\\n");',
        'eval("iptables", "-A", "INPUT", "-m", "imaginary", "-j", "IMAGINARY");',
    ]) {
        result = runAudit(source + '\n' + rule + '\n', config);
        assert.notStrictEqual(result.status, 0);
        assert.match(result.stderr, /-m imaginary/);
        assert.match(result.stderr, /-j IMAGINARY/);
    }
    for (const target of ['EXTMARK', 'SKIPLOG', 'BWDPI_FILTER']) {
        result = runAudit(source + `\nfprintf(fp, "-A INPUT -j ${target}\\n");\n`, config);
        assert.notStrictEqual(result.status, 0);
        assert(result.stderr.includes(`-j ${target}`));
    }
} finally {
    fs.rmSync(temp, { recursive: true, force: true });
}
// The fallback keeps the containment drops of the normal rule sets, ahead of the LAN accept.
const fallbackLanAccept = fallback.indexOf('fprintf(fp, "-A FORWARD -i %s -j ACCEPT');
const fallbackModemDrop = fallback.indexOf('fprintf(fp, "-A FORWARD -d 169.254.0.1/32 -j DROP');
assert(fallbackModemDrop >= 0 && fallbackModemDrop < fallbackLanAccept, 'restore fallback drops the DSL modem address before the LAN accept');
const fallbackStatdDrop = fallback.indexOf('fprintf(fp, "-A INPUT ! -i lo -p tcp --dport %s -j DROP\\n", NFS_STATD_PORT)');
assert(fallbackStatdDrop >= 0 && fallbackStatdDrop < fallback.indexOf('fprintf(fp, "-A INPUT -i %s -j ACCEPT'), 'restore fallback drops statd before the LAN accept');
const emergencyModemDrop = fallback.indexOf('eval(iptables, "-A", "FORWARD", "-d", "169.254.0.1/32", "-j", "DROP")');
assert(emergencyModemDrop >= 0 && emergencyModemDrop < fallback.indexOf('eval(iptables, "-A", "FORWARD", "-i", lan_if, "-j", "ACCEPT")'), 'emergency fallback drops the DSL modem address before the LAN accept');
for (const proto of ['tcp', 'udp']) {
    const emergencyStatd = fallback.indexOf(`eval(iptables, "-A", "INPUT", "!", "-i", "lo", "-p", "${proto}", "--dport", NFS_STATD_PORT, "-j", "DROP")`);
    assert(emergencyStatd >= 0 && emergencyStatd < fallback.indexOf('eval(iptables, "-A", "INPUT", "-i", lan_if, "-j", "ACCEPT")'), `emergency fallback drops statd ${proto} before the LAN accept`);
}
console.log('firewall fallback connectivity contracts passed');