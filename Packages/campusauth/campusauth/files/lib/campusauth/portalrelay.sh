#!/bin/sh
# SPDX-License-Identifier: MIT
# The kernel timeout is authoritative. Never reissue a grant at boot.
. /lib/functions/network.sh
. /lib/campusauth/common.sh
umask 077
ca_init_runtime || exit 1
state=/tmp/campusauth/portalrelay.state
exec 8>/var/lock/campusguard-nft.lock
flock -w 2 8 || exit 1
now="$(cut -d. -f1 /proc/uptime)" || exit 1
revoke() {
	if nft list set inet campusguard portal_lease >/dev/null 2>&1; then
		nft flush set inet campusguard portal_lease || return 1
	fi
	rm -f "$state"
}
case "${1:-status}" in
	stop) revoke; exit $? ;;
	status)
		if [ -s "$state" ] && read -r id expires tuple < "$state" &&
		   [ "$now" -lt "$expires" ] && nft get element inet campusguard portal_lease "{ $tuple }" >/dev/null 2>&1; then
			printf '{"state":"active","lease_id":"%s","remaining_s":%s}\n' "$id" "$((expires-now))"
		else
			echo '{"state":"inactive","remaining_s":0}'
		fi
		exit 0 ;;
	start) ;;
	*) exit 1 ;;
esac
client="$(uci -q get campusauth.portalrelay.client_ip)"
target="$(uci -q get campusauth.portalrelay.target_ip)"
port="$(uci -q get campusauth.portalrelay.target_port)"
duration="$(uci -q get campusauth.portalrelay.duration)"
[ -n "$client" ] && [ -n "$target" ] || { echo scope_required >&2; exit 1; }
ca_valid_ipv4 "$client" && ca_valid_ipv4 "$target" || exit 1
case "$target" in 0.*|127.*|169.254.*|22[4-9].*|23?.*|24?.*|25?.*) exit 1 ;; esac
case "$port" in 80|443) ;; *) exit 1 ;; esac
case "$duration" in ''|0*|*[!0-9]*|????*) exit 1 ;; esac
[ "$duration" -ge 15 ] && [ "$duration" -le 300 ] || exit 1
network_get_device lan lan || exit 1
read -r idx < "/sys/class/net/$lan/ifindex" || exit 1
mac="$(awk -v ip="$client" -v end="$(($(date +%s)+duration))" '
	$3==ip { n++; if ($1>end) m=tolower($2) }
	END { if (n!=1 || !m) exit 1; print m }' /tmp/dhcp.leases)" || exit 1
printf '%s\n' "$mac" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' || exit 1
ip -4 route get "$client" | awk -v dev="$lan" '$2=="dev" && $3==dev {found=1} END {exit !found}' || exit 1
ip -4 neigh show to "$client" dev "$lan" | grep -Fi "lladdr $mac " | grep -Eq '(REACHABLE|STALE|DELAY|PROBE|PERMANENT)$' || exit 1
tuple="$idx . $mac . $client . $target . $port"
id="$(tr -d '-' </proc/sys/kernel/random/uuid)" || exit 1
remaining=$((now + duration - $(cut -d. -f1 /proc/uptime)))
[ "$remaining" -gt 0 ] || exit 1
batch="flush set inet campusguard portal_lease
add element inet campusguard portal_lease { $tuple timeout ${remaining}s }"
printf '%s\n' "$batch" | nft -c -f - && printf '%s\n' "$batch" | nft -f - || exit 1
nft get element inet campusguard portal_lease "{ $tuple }" >/dev/null &&
	printf '%s %s %s\n' "$id" "$((now+duration))" "$tuple" > "$state.new" &&
	mv "$state.new" "$state" || { revoke; exit 1; }
