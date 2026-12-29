#!/bin/sh
# SPDX-License-Identifier: MIT
# Shared runtime helpers for CampusAuth (0700 tmpfs directory & in-place O_APPEND log rotation)

ca_init_runtime() {
	# A directory created by another user remains theirs even after chmod.
	mkdir -m 0700 /tmp/campusauth 2>/dev/null && return 0
	if [ -L /tmp/campusauth ] || [ ! -d /tmp/campusauth ] ||
	   ! LC_ALL=C ls -nd /tmp/campusauth | awk '$3 == 0 && $1 !~ /^.....w|^........w/ { ok=1 } END { exit !ok }'; then
		echo "Unsafe CampusAuth runtime directory" >&2
		exit 1
	fi
	chmod 700 /tmp/campusauth || exit 1
}

ca_sanitize_line() {
	printf '%s' "$1" | tr -d '\r\n'
}

ca_uci_sq() {
	printf "'%s'" "$(printf '%s' "$1" | tr -d '\r\n' | sed "s/'/'\\\\''/g")"
}

ca_valid_ipv4() {
	local ip="$1" o o1 o2 o3 o4
	case "$ip" in
		*[!0-9.]*|""|.*|*.|*..*) return 1 ;;
	esac
	IFS='.' read -r o1 o2 o3 o4 <<EOF
$ip
EOF
	[ -n "$o1" ] && [ -n "$o2" ] && [ -n "$o3" ] && [ -n "$o4" ] || return 1
	case "${ip#*.}" in
		*.*.*.*) return 1 ;;
	esac
	for o in "$o1" "$o2" "$o3" "$o4"; do
		case "$o" in
			""|0[0-9]*|????*) return 1 ;;
		esac
		[ "$o" -ge 0 ] 2>/dev/null && [ "$o" -le 255 ] 2>/dev/null || return 1
	done
	return 0
}

# Take protocol, link state and lease from the same netifd snapshot.
ca_iface_ipv4() {
	local status ip
	status="$(ubus call "network.interface.$1" status 2>/dev/null)" || return 1
	[ "$(printf '%s' "$status" | jsonfilter -e '@.up')" = true ] || return 1
	[ "$(printf '%s' "$status" | jsonfilter -e '@.proto')" = "$2" ] || return 1
	ip="$(printf '%s' "$status" | jsonfilter -e '@["ipv4-address"][0].address')"
	ca_valid_ipv4 "$ip" && [ "$ip" != 0.0.0.0 ] || return 1
	printf '%s\n' "$ip"
}

ca_switch_iface() {
	local iface="$1" proto="$2" timeout="$3" i=0 up ip
	[ "$(uci -q get "network.$iface.proto")" = "$proto" ] || return 1
	# Require an observed down edge. A new lease may reuse the previous IP.
	ifdown "$iface" >/dev/null 2>&1 || return 1
	while [ "$i" -lt "$timeout" ]; do
		up="$(ubus call "network.interface.$iface" status 2>/dev/null | jsonfilter -e '@.up')"
		[ "$up" = false ] && break
		sleep 1
		i=$((i + 1))
	done
	[ "$up" = false ] || return 1
	ubus call network reload >/dev/null 2>&1 || return 1
	ifup "$iface" >/dev/null 2>&1 || return 1
	while [ "$i" -lt "$timeout" ]; do
		if ip="$(ca_iface_ipv4 "$iface" "$proto")"; then
			printf '%s\n' "$ip" > /tmp/campusauth/wanip || return 1
			log_msg "Interface $iface switched to $proto and obtained IP $ip"
			return 0
		fi
		sleep 1
		i=$((i + 1))
	done
	return 1
}

ca_valid_http_url() {
	local u="$1"
	case "$u" in
		http://*|https://*) ;;
		*) return 1 ;;
	esac
	case "$u" in
		*[[:space:][:cntrl:]]*|*'"'*|*"'"*|*'\'*|*'<'*|*'>'*) return 1 ;;
	esac
	return 0
}

ca_json_esc() {
	printf '%s' "$1" | tr -d '\000-\010\013-\037' |
		sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' |
		awk 'NR > 1 {printf "\\n"} {printf "%s", $0}'
}

# Truncate log in-place without unlinking the inode so long-running C daemons
# holding fd 1/2 with O_APPEND (>>) immediately release tmpfs RAM on 128/256MB routers.
ca_trim_log() {
	local logf="$1"
	local max_bytes="${2:-65536}"
	[ -f "$logf" ] || return 0
	local sz
	sz="$(wc -c < "$logf" 2>/dev/null || echo 0)"
	if [ "${sz:-0}" -gt "$max_bytes" ]; then
		local tmp
		tmp="$(mktemp "${logf}.trim.XXXXXX")" || return 1
		tail -c "$((max_bytes / 2))" "$logf" > "$tmp" && cat "$tmp" > "$logf"
		rm -f "$tmp"
	fi
}

ca_start_log_trimmer() {
	local logf="$1"
	local owner_pid="$$"
	(
		trap 'exit 0' INT TERM
		while sleep 15; do
			kill -0 "$owner_pid" 2>/dev/null || exit 0
			[ -f "$logf" ] || continue
			ca_trim_log "$logf" 65536
		done
	) &
	CA_TRIM_PID=$!
}
