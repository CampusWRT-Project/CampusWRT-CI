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
mkdir -m 0700 -p /tmp/campusguard
chmod 700 /tmp/campusguard 2>/dev/null || true
PORTAL_LOG="/tmp/campusguard/portal.log"

valid_http_url() {
	case "$1" in
		http://*|https://*) ;;
		*) return 1 ;;
	esac
	case "$1" in
		*' '*|*'	'*|*'
'*|*$(printf '\r')*|*'"'*|*"'"*|*'\\'*|*'<'*|*'>'*) return 1 ;;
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

logger -t campusguard-portal "Portal keepalive started (interval=${interval}s, check=${check_url})"

while true; do
	valid_http_url "$check_url" || check_url="http://connect.rom.miui.com/generate_204"
	code="$(curl -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 -A "$probe_ua" -o /dev/null -w '%{http_code}' --max-time 5 -- "$check_url" 2>/dev/null || true)"
	[ -n "$code" ] || code="000"
	if [ "$code" != "204" ] && [ "$code" != "200" ]; then
		logger -t campusguard-portal "Connectivity check returned HTTP ${code}; attempting portal login"
		if { [ "$use_custom_script" = "1" ] || [ "$custom_script" = "$FIXED_CUSTOM_SCRIPT" ]; } && [ -f "$FIXED_CUSTOM_SCRIPT" ] && [ -x "$FIXED_CUSTOM_SCRIPT" ]; then
			( umask 077 && "$FIXED_CUSTOM_SCRIPT" >"$PORTAL_LOG" 2>&1 ) || true
		elif valid_http_url "$login_url"; then
			if [ "$login_method" = "POST" ]; then
				( umask 077 && printf '%s' "$login_data" | curl -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 -A "$login_ua" -m 10 -X POST --data-binary @- -- "$login_url" >"$PORTAL_LOG" 2>&1 ) || true
			else
				( umask 077 && curl -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 -A "$login_ua" -m 10 -- "$login_url" >"$PORTAL_LOG" 2>&1 ) || true
			fi
		fi
	fi
	sleep "$interval"
done
