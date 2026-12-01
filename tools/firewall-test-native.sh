#!/bin/sh
set -u

if [ "${1:-}" != "--run" ] || [ "$(nvram get productid)" != "DSL-AC68U" ]; then
	echo "Run on TEST-RTR as root: sh firewall-test-native.sh --run" >&2
	exit 2
fi
if [ "$(awk '/^Uid:/ { print $2 }' /proc/self/status)" != 0 ] || [ "$(nvram get restart_fwl)" = 1 ]; then
	echo "Root access and an idle firewall are required" >&2
	exit 2
fi

umask 077
work="/tmp/firewall-native-test.$$"
mkdir "$work" || exit 1
old_pppoe=$(nvram get wan0_pppoe_ifname)
old_ipv6=$(nvram get ipv6_service)
pppoe_present=0
ipv6_present=0
nvram show 2>/dev/null | grep -q '^wan0_pppoe_ifname=' && pppoe_present=1
nvram show 2>/dev/null | grep -q '^ipv6_service=' && ipv6_present=1
marker="firewall-native-test-$$"
rules=/tmp/ppp/firewall/filter_rules_ipv6
changed=0

restart_and_wait() {
	touch "$work/time" || return 1
	sleep 2
	service restart_firewall || return 1
	count=0
	while [ "$count" -lt 90 ]; do
		if [ /tmp/ppp/firewall/filter_rules -nt "$work/time" ] &&
		   [ "$(nvram get restart_fwl)" = 0 ]; then
			return 0
		fi
		sleep 1
		count=$((count + 1))
	done
	return 1
}

cleanup() {
	trap - EXIT HUP INT TERM
	if [ "$changed" = 1 ]; then
		if [ "$pppoe_present" = 1 ]; then nvram set "wan0_pppoe_ifname=$old_pppoe"; else nvram unset wan0_pppoe_ifname; fi
		if [ "$ipv6_present" = 1 ]; then nvram set "ipv6_service=$old_ipv6"; else nvram unset ipv6_service; fi
		if ! restart_and_wait; then
			echo "FAIL: restoring firewall did not complete; inspect router immediately" >&2
			rm -f "$work/time"
			rmdir "$work"
			exit 1
		fi
	fi
	rm -f "$work/time"
	rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

changed=1
nvram set 'wan0_pppoe_ifname=' || exit 1
nvram set 'ipv6_service=dhcp6' || exit 1
logger -t firewall-native-test "$marker" || exit 1
if ! restart_and_wait; then
	echo "FAIL: firewall restart did not complete" >&2
	exit 1
fi
if [ ! "$rules" -nt "$work/time" ] ||
   ! grep -q '^\*filter$' "$rules" || ! grep -q '^COMMIT$' "$rules"; then
	echo "FAIL: fresh IPv6 filter rules were not generated" >&2
	exit 1
fi
logs=$(
	for prefix in /tmp /jffs; do
		for file in "$prefix/syslog.log-1" "$prefix/syslog.log"; do
			[ ! -r "$file" ] || cat "$file"
		done
	done
)
if ! printf '%s\n' "$logs" | grep -Fq "$marker"; then
	echo "FAIL: syslog marker missing" >&2
	exit 1
fi
if printf '%s\n' "$logs" | awk -v marker="$marker" 'index($0, marker) { seen=1; next } seen && /filter fallback/ { found=1 } END { exit !found }'; then
	echo "FAIL: firewall reported filter fallback" >&2
	exit 1
fi
echo "PASS: native IPv6 filter generated and applied without fallback"