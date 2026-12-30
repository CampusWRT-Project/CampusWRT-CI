#!/bin/sh
# SPDX-License-Identifier: MIT
# Dr.COM (DogCom DHCP & PPPoE) Runner

. /lib/functions.sh
. /lib/functions/network.sh
. /lib/campusauth/common.sh

ca_init_runtime
LOG="/tmp/campusauth/dogcom.log"
TMP_CONF="/tmp/campusauth/dogcom.conf"

log_msg() {
	printf '%s [drcom] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG"
	ca_trim_log "$LOG"
}

format_dogcom_kv() {
	local k="$1" v
	v="$(printf '%s' "$2" | tr -d '\r\n')"
	case "$v" in
		*"'"*) printf '%s="%s"\n' "$k" "$(printf '%s' "$v" | tr -d '"')" ;;
		*)     printf "%s='%s'\n" "$k" "$v" ;;
	esac
}

write_dogcom_conf() {
	(
		umask 077
		{
			[ -n "$username" ] && format_dogcom_kv "username" "$username"
			[ -n "$password" ] && format_dogcom_kv "password" "$password"
			if [ -f "$conf_file" ]; then
				if [ -n "$username" ] && [ -n "$password" ]; then
					grep -vE "^[[:space:]]*(username|password)[[:space:]]*=" "$conf_file" || true
				elif [ -n "$username" ]; then
					grep -vE "^[[:space:]]*username[[:space:]]*=" "$conf_file" || true
				elif [ -n "$password" ]; then
					grep -vE "^[[:space:]]*password[[:space:]]*=" "$conf_file" || true
				else
					cat "$conf_file"
				fi
			fi
		} > "$TMP_CONF"
	)
}

DC_PID=""
cleanup() {
	[ -n "${DC_PID:-}" ] && kill "$DC_PID" 2>/dev/null || true
	[ -n "${CA_TRIM_PID:-}" ] && kill "$CA_TRIM_PID" 2>/dev/null || true
	rm -f "$TMP_CONF"
}
ca_start_log_trimmer "$LOG"
trap 'cleanup; exit 0' INT TERM
trap 'cleanup' EXIT

config_load campusauth
config_get mode drcom mode "dhcp"
config_get iface drcom iface "wan"
username="$(ca_credential drcom username)" || exit 1
password="$(ca_credential drcom password)" || exit 1
config_get conf_file drcom conf_file "/etc/campusauth/dogcom.conf"

while true; do
	ca_attempt_begin drcom "$iface" || { sleep 10; continue; }
	if [ "$mode" = "dhcp" ]; then
		network_flush_cache
		wanip=""
		network_get_ipaddr wanip "$iface"
		if [ -z "$wanip" ]; then
			log_msg "Waiting for ${iface} IPv4 address..."
			ca_attempt_finish unavailable
			sleep 2
			continue
		fi
		write_dogcom_conf
		log_msg "Starting dogcom in DHCP mode (iface=${iface}, ip=${wanip})"
		dogcom -m dhcp -c "$TMP_CONF" -e >/dev/null 2>&1 &
		DC_PID=$!
		CA_SUBMITTED=true
		if ca_probe "$CA_DEV" "$(uci -q get campusauth.watchdog.check_url)" "$(uci -q get campusauth.watchdog.sentinel)"; then
			ca_attempt_finish confirmed
		else
			ca_attempt_finish unknown_after_submit
		fi
		wait "$DC_PID" || true
		DC_PID=""
	else
		write_dogcom_conf
		log_msg "Starting dogcom in PPPoE mode"
		dogcom -m pppoe -c "$TMP_CONF" -e >/dev/null 2>&1 &
		DC_PID=$!
		CA_SUBMITTED=true
		if ca_probe "$CA_DEV" "$(uci -q get campusauth.watchdog.check_url)" "$(uci -q get campusauth.watchdog.sentinel)"; then
			ca_attempt_finish confirmed
		else
			ca_attempt_finish unknown_after_submit
		fi
		wait "$DC_PID" || true
		DC_PID=""
	fi
	log_msg "dogcom exited; retrying in 10s..."
	sleep 10
done
