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

valid_http_url "$check_url" || check_url="http://connect.rom.miui.com/generate_204"
host="${check_url#*://}"
host="${host%%[/?#]*}"
logger -t campusguard-portal "Portal keepalive started (interval=${interval}s, host=${host##*@})"
body="$(mktemp /tmp/campusguard/check.XXXXXX)" || exit 1
trap 'rm -f "$body"' EXIT
delay="$interval"

probe_online() {
	code="$(curl -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 -A "$probe_ua" -o "$body" -w '%{http_code}' --max-time 5 -- "$check_url" 2>/dev/null)" || code=000
	[ -n "$code" ] || code=000
	case "${check_url%%[?#]*}" in
		*generate_204*) [ "$code" = 204 ] ;;
		*msftconnecttest*) [ "$code" = 200 ] && grep -qF 'Microsoft Connect Test' "$body" ;;
		*msftncsi.com/ncsi.txt) [ "$code" = 200 ] && grep -qF 'Microsoft NCSI' "$body" ;;
		*)
			[ "$code" = 204 ] && return 0
			[ "$code" = 200 ] || return 1
			# Captive gateways often return a login form or a client-side redirect.
			tr '\r\n' '  ' < "$body" | grep -Eiq \
				'<form[^>]*(login|portal|auth)|<input[^>]*password|<meta[^>]*refresh|(^|[^[:alnum:]_])location([.]href)?[[:space:]]*=|location[.](replace|assign)[[:space:]]*\('
			[ "$?" = 1 ]
			;;
	esac
}

while true; do
	if probe_online; then
		delay="$interval"
	else
		logger -t campusguard-portal "Connectivity check returned HTTP ${code}; attempting portal login"
		if { [ "$use_custom_script" = "1" ] || [ "$custom_script" = "$FIXED_CUSTOM_SCRIPT" ]; } && [ -f "$FIXED_CUSTOM_SCRIPT" ] && [ -x "$FIXED_CUSTOM_SCRIPT" ]; then
			( umask 077 && "$FIXED_CUSTOM_SCRIPT" >"$PORTAL_LOG" 2>&1 ) || true
		elif valid_http_url "$login_url"; then
			if [ "$login_method" = "POST" ]; then
				( umask 077 && printf '%s' "$login_data" | curl -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 -A "$login_ua" -m 10 -X POST --data-binary @- -- "$login_url" >"$PORTAL_LOG" 2>&1 ) || true
			else
				( umask 077 && curl -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 -A "$login_ua" -m 10 -- "$login_url" >"$PORTAL_LOG" 2>&1 ) || true
			fi
		else
			sleep "$interval"
			continue
		fi
		# A login page can itself return 200. Confirm through the probe.
		if probe_online; then
			delay="$interval"
		elif [ "$delay" -lt 900 ]; then
			delay=$((delay * 2))
			[ "$delay" -le 900 ] || delay=900
		fi
	fi
	sleep "$delay"
done
