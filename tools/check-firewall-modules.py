#!/usr/bin/env python3
"""Audit literal firewall.c extensions against the DSL kernel and startup loads."""

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument('--source', type=pathlib.Path, default=ROOT / 'release/src/router/rc/firewall.c')
parser.add_argument('--config', type=pathlib.Path, default=ROOT / 'release/src-rt-6.x.4708/linux/linux-2.6/config_base.6a')
args = parser.parse_args()
source = args.source.read_text()
config = dict(re.findall(r'^(CONFIG_[A-Z0-9_]+)=(\w+)$', args.config.read_text(), re.M))
makefile = (ROOT / 'release/src-rt-6.x.4708/Makefile').read_text()
target = (ROOT / 'release/src-rt/target.mak').read_text()

start = source.index('int start_firewall(int wanunit, int lanunit)')
end = source.index('\nstatic int disable_inbound_nat(', start)
loads = set(re.findall(r'\bmodprobe(?:_q)?\("([A-Za-z0-9_]+)"\)', source[start:end]))
known = {'RTCONFIG_BCMARM': True, 'RTCONFIG_LANTIQ': False, 'HND_ROUTER': False}
active = True
stack = []
lines = []
for line in source.splitlines(keepends=True):
    directive = re.match(r'^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)', line)
    if directive:
        kind, expression = directive.groups()
        expression = expression.strip()
        if kind in ('if', 'ifdef', 'ifndef'):
            condition = None
            if kind == 'if' and expression == '0':
                condition = False
            elif kind in ('ifdef', 'ifndef') and expression in known:
                condition = known[expression] if kind == 'ifdef' else not known[expression]
            elif kind == 'if':
                defined = re.fullmatch(r'defined\((\w+)\)', expression)
                if defined and defined.group(1) in known:
                    condition = known[defined.group(1)]
            stack.append((active, condition))
            active = active and condition is not False
        elif kind == 'else' and stack:
            parent, condition = stack[-1]
            active = parent and condition is not True
        elif kind == 'elif' and stack:
            parent, _ = stack[-1]
            stack[-1] = (parent, None)
            active = parent
        elif kind == 'endif' and stack:
            active, _ = stack.pop()
        continue
    if active:
        lines.append(line)
iptables_source = re.sub(r'eval\("ebtables"\s*,.*?\);', '', ''.join(lines), flags=re.S)
matches = set(re.findall(r'-m[ \t]+([A-Za-z][A-Za-z0-9_]*)', iptables_source))
matches.update(re.findall(r'"-m"\s*,\s*"([A-Za-z][A-Za-z0-9_]*)"', iptables_source))
jumps = set(re.findall(r'-j[ \t]+([A-Za-z][A-Za-z0-9_]*)', iptables_source))
jumps.update(re.findall(r'"-j"\s*,\s*"([A-Za-z][A-Za-z0-9_]*)"', iptables_source))

chains = set('ACCESS_RESTRICTION default_block FUPNP GAME_VSERVER ICMP_V6 ICMP_V6_FORWARD ICMP_V6_LOCAL LOCALSRV MAPE OVPNCF OVPNCI OVPNSF OVPNSI PUPNP SSH_REMOTE_LIMIT SSLVPNCF SSLVPNCI SSLVPNSF SSLVPNSI UPNP VPNCF VSERVER VUPNP WGCF WGCI WGSF WGSI YADNS YADNSF YADNSI'.split())
verdicts = {'ACCEPT', 'DROP', 'RETURN'}
special_matches = {'tcp': ('CONFIG_NETFILTER_XTABLES', 'xt_tcpudp'),
                   'udp': ('CONFIG_NETFILTER_XTABLES', 'xt_tcpudp'),
                   'ttl': ('CONFIG_NETFILTER_XT_MATCH_HL', 'xt_hl'),
                   'hl': ('CONFIG_NETFILTER_XT_MATCH_HL', 'xt_hl')}
targets = {
    'CLASSIFY': [('CONFIG_NETFILTER_XT_TARGET_CLASSIFY', 'xt_CLASSIFY')],
    'DNAT': [('CONFIG_NF_NAT', 'iptable_nat')],
    'HL': [('CONFIG_NETFILTER_XT_TARGET_HL', 'xt_HL')],
    'LOG': [('CONFIG_IP_NF_TARGET_LOG', 'ipt_LOG'), ('CONFIG_IP6_NF_TARGET_LOG', 'ip6t_LOG')],
    'REJECT': [('CONFIG_IP_NF_TARGET_REJECT', 'ipt_REJECT'), ('CONFIG_IP6_NF_TARGET_REJECT', 'ip6t_REJECT')],
    'MASQUERADE': [('CONFIG_IP_NF_TARGET_MASQUERADE', 'ipt_MASQUERADE')],
    'MARK': [('CONFIG_NETFILTER_XT_TARGET_MARK', 'xt_MARK')],
    'NETMAP': [('CONFIG_IP_NF_TARGET_NETMAP', 'ipt_NETMAP')],
    'NOTRACK': [('CONFIG_NETFILTER_XT_TARGET_NOTRACK', 'xt_NOTRACK')],
    'REDIRECT': [('CONFIG_IP_NF_TARGET_REDIRECT', 'ipt_REDIRECT')],
    'TCPMSS': [('CONFIG_NETFILTER_XT_TARGET_TCPMSS', 'xt_TCPMSS')],
    'TRIGGER': [('CONFIG_IP_NF_TARGET_TRIGGER', 'ipt_TRIGGER')],
    'TTL': [('CONFIG_NETFILTER_XT_TARGET_HL', 'xt_HL')],
}

errors = []


def check(name, symbol, module):
    value = config.get(symbol)
    if symbol == 'CONFIG_NETFILTER_XT_MATCH_POLICY' and value != 'y':
        ipsec_branch = re.search(r'if \[ "\$\(IPSEC\)" = "y" \].*?echo "CONFIG_NETFILTER_XT_MATCH_POLICY=y"', makefile, re.S)
        if ipsec_branch and re.search(r'\bIPSEC=STRONGSWAN\b', target):
            return
    if value == 'y' or (value == 'm' and module in loads):
        return
    errors.append('{}: {}={} requires built-in support or modprobe("{}")'.format(name, symbol, value or 'unset', module))


for name in sorted(matches):
    symbol, module = special_matches.get(name, ('CONFIG_NETFILTER_XT_MATCH_' + name.upper(), 'xt_' + name))
    check('-m ' + name, symbol, module)
for name in sorted(jumps - chains - verdicts):
    if name not in targets:
        errors.append('-j {}: unknown target or chain; classify it explicitly'.format(name))
        continue
    for symbol, module in targets[name]:
        check('-j ' + name, symbol, module)

if errors:
    print('\n'.join(errors), file=sys.stderr)
    sys.exit(1)
print('Firewall literal extensions: {} matches and {} jumps checked'.format(len(matches), len(jumps)))