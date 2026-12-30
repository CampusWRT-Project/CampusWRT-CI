#!/bin/sh
# SPDX-License-Identifier: MIT
# Pluggable Web Portal Keepalive & Auto-Relogin Daemon

. /lib/functions.sh

config_load campusguard
config_get cg_mode main mode "single_pc"
config_get pc_ua main pc_ua "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
config_get mb_ua main mb_ua "Mozilla/5.0 (Linux; Android 15; 24129PN74C) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Mobile Safari/537.36"
config_get check_url portal check_url ""
config_get interval portal check_interval "60"
config_get login_url portal login_url ""
config_get login_method portal login_method "GET"
config_get login_data portal login_data ""
config_get_bool use_custom_script portal use_custom_script 0
config_get custom_script portal custom_script ""
FIXED_CUSTOM_SCRIPT="/etc/campusguard/portal-custom.sh"
. /lib/campusguard/common.sh
cg_init_runtime || exit 1
PORTAL_LOG="/tmp/campusguard/portal.log"

valid_http_url() {
	case "$1" in
		http://*|https://*) ;;
		*) return 1 ;;
	esac
	case "$1" in
		*[[:space:][:cntrl:]]*|*'"'*|*"'"*|*'\'*|*'<'*|*'>'*) return 1 ;;
	esac
	return 0
}

if [ "$cg_mode" = "single_mb" ]; then
	probe_ua="$mb_ua"
	login_ua="$mb_ua"
	[ -n "$check_url" ] || check_url="http://connect.rom.miui.com/generate_204"
else
	login_ua="$pc_ua"
	if [ -z "$check_url" ] || [ "$check_url" = "http://connect.rom.miui.com/generate_204" ]; then
		check_url="http://www.msftconnecttest.com/connecttest.txt"
		probe_ua="Microsoft NCSI"
	else
		probe_ua="$pc_ua"
	fi
fi

[ "$interval" -ge 10 ] 2>/dev/null || interval=60

. /lib/functions/network.sh
config_get iface portal iface wan
umask 077
portal_tick() (
	local dev idx code body retry now
	[ ! -f /tmp/campusauth/owners ] || ! grep -Fxq "$iface" /tmp/campusauth/owners || exit 0
	network_flush_cache
	network_get_device dev "$iface" || exit 1
	read -r idx < "/sys/class/net/$dev/ifindex" || exit 1
	exec 6>"/var/lock/campuswrt-recovery-$idx.lock"
	flock -n 6 || exit 0
	now="$(cut -d. -f1 /proc/uptime)"
	retry="/tmp/campusguard/retry-$idx"
	[ ! -s "$retry" ] || [ "$now" -ge "$(cat "$retry")" ] || exit 0
	valid_http_url "$check_url" || exit 1
	body="$(mktemp /tmp/campusguard/probe.XXXXXX)" || exit 1
	trap 'rm -f "$body"' EXIT
	probe_online() {
		code="$(curl -q -4 --noproxy '*' --interface "$dev" --max-filesize 512 -s -A "$probe_ua" -o "$body" -w '%{http_code}' --max-time 5 -- "$check_url")" || return 2
		case "$code:${check_url%%[?#]*}" in
			204:*) [ ! -s "$body" ] ;;
			200:*msftconnecttest*) printf %s 'Microsoft Connect Test' | cmp -s - "$body" ;;
			200:*msftncsi*) printf %s 'Microsoft NCSI' | cmp -s - "$body" ;;
			200:*)
				tr '\r\n' '  ' < "$body" | grep -Eiq \
					'<form[^>]*(login|portal|auth)|<input[^>]*password|<meta[^>]*refresh|(^|[^[:alnum:]_])location([.]href)?[[:space:]]*=|location[.](replace|assign)[[:space:]]*\(' && return 1
				case "$check_url" in *generate_204*) return 2 ;; *) return 0 ;; esac ;;
			301:*|302:*|303:*|307:*|308:*) return 1 ;;
			*) return 2 ;;
		esac
	}
	probe_online && exit 0
	[ "$?" = 1 ] || exit 1
	printf '%s\n' "$((now+120))" > "$retry" || exit 1
	[ ! -f /tmp/campusauth/owners ] || ! grep -Fxq "$iface" /tmp/campusauth/owners || exit 0
	if { [ "$use_custom_script" = 1 ] || [ "$custom_script" = "$FIXED_CUSTOM_SCRIPT" ]; } &&
	   [ -f "$FIXED_CUSTOM_SCRIPT" ] && [ -x "$FIXED_CUSTOM_SCRIPT" ]; then
		"$FIXED_CUSTOM_SCRIPT" > "$PORTAL_LOG" 2>&1 && probe_online
		exit $?
	fi
	valid_http_url "$login_url" || exit 1
	printf 'url = "%s"\n' "$login_url" > "$body" || exit 1
	if [ "$login_method" = POST ]; then
		printf %s "$login_data" | curl -q --noproxy "*" --proto "=http,https" --max-filesize 262144 -A "$login_ua" -K "$body" --interface "$dev" -s -m 10 --data-binary @- -o /dev/null
	else
		curl -q --noproxy "*" --proto "=http,https" --max-filesize 262144 -A "$login_ua" -K "$body" --interface "$dev" -s -m 10 -o /dev/null
	fi || exit 1
	probe_online
)
delay="$interval"
while true; do
	if portal_tick; then
		delay="$interval"
	elif [ "$delay" -lt 900 ]; then
		delay=$((delay * 2))
		[ "$delay" -le 900 ] || delay=900
	fi
	sleep "$delay"
done
