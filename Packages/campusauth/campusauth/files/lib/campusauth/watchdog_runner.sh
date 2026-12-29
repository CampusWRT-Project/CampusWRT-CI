#!/bin/sh
# SPDX-License-Identifier: MIT
# Unified Outer-Network Watchdog for CampusAuth (mentohust / minieap / drcom / atclient / esurfing / weblogin)

. /lib/functions.sh
. /lib/campusauth/common.sh

ONCE=0
[ "${1:-}" = "--once" ] && ONCE=1

ca_init_runtime
LOG="/tmp/campusauth/watchdog.log"

log_msg() {
	printf '%s [watchdog] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG"
	ca_trim_log "$LOG"
}

config_load campusauth
config_get targets watchdog targets "223.5.5.5 119.29.29.29"
config_get check_url watchdog check_url ""
config_get interval watchdog interval "30"
config_get max_fail watchdog max_fail "3"
config_get action watchdog action "ifup_reauth"

case "$interval" in ''|*[!0-9]*) interval=30 ;; esac
[ "$interval" -lt 10 ] && interval=10
case "$max_fail" in ''|*[!0-9]*) max_fail=3 ;; esac
[ "$max_fail" -lt 1 ] && max_fail=1

probe_online() {
	if [ -n "$check_url" ]; then
		ca_valid_http_url "$check_url" || return 1
		local code probe_ua cg_mode
		cg_mode="$(uci -q get campusguard.main.mode || echo single_pc)"
		if [ "$cg_mode" = "single_mb" ]; then
			probe_ua="$(uci -q get campusguard.main.mb_ua || echo 'Mozilla/5.0 (Linux; Android 15; 24129PN74C) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Mobile Safari/537.36')"
		elif printf '%s' "$check_url" | grep -qi 'msftconnecttest\|msftncsi'; then
			probe_ua="Microsoft NCSI"
		else
			probe_ua="$(uci -q get campusguard.main.pc_ua || echo 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36')"
		fi
		local body
		body="$(mktemp /tmp/campusauth/probe.XXXXXX)" || return 1
		code="$(curl -4 -s --proto '=http,https' --proto-redir '=http,https' -A "$probe_ua" -o "$body" -w '%{http_code}' --max-filesize 4096 --max-time 4 -- "$check_url" 2>/dev/null)" || code=000
		case "$check_url" in
			*generate_204*) [ "$code" = 204 ] ;;
			*msftconnecttest*) [ "$code" = 200 ] && [ "$(cat "$body")" = "Microsoft Connect Test" ] ;;
			*msftncsi*) [ "$code" = 200 ] && [ "$(cat "$body")" = "Microsoft NCSI" ] ;;
			*) [ "$code" = 204 ] || [ "$code" = 200 ] ;;
		esac
		local rc=$?
		rm -f "$body"
		return "$rc"
	fi
	for host in $targets; do
		if ping -c 1 -W 3 "$host" >/dev/null 2>&1; then
			return 0
		fi
	done
	return 1
}

trigger_recovery() (
	lock -n /tmp/campusauth/recovery.lock || exit 1
	trap 'lock -u /tmp/campusauth/recovery.lock' EXIT
	log_msg "Connectivity lost (${fail_cnt}/${max_fail} failures) -> executing action=${action}"
	[ -x /lib/campusauth/notify.sh ] && /lib/campusauth/notify.sh outage "校园网断线告警" "看门狗连续 ${fail_cnt} 次探测失败，已自动触发自愈动作：${action}" >/dev/null 2>&1 &
	case "$action" in
		reauth)
			/etc/init.d/campusauth restart >/dev/null 2>&1
			;;
		ifup_reauth)
			/usr/bin/campus-auto-ifup >/dev/null 2>&1
			;;
		reboot)
			local up_s=9999
			[ -r /proc/uptime ] && up_s="$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 9999)"
			if [ "${up_s:-0}" -lt 600 ]; then
				log_msg "Uptime ${up_s}s < 600s boot grace period; downgrading reboot to ifup_reauth to prevent reboot loop"
				/usr/bin/campus-auto-ifup >/dev/null 2>&1
			else
				log_msg "Watchdog triggering scheduled reboot"
				sleep 3
				reboot
			fi
			;;
	esac
)

if [ "$ONCE" = "1" ]; then
	if probe_online; then
		log_msg "Probe OK"
		exit 0
	else
		log_msg "Probe FAILED"
		exit 1
	fi
fi

log_msg "Watchdog started (targets='${targets}' check_url='${check_url}' interval=${interval}s max_fail=${max_fail} action=${action})"
# Save the next allowed recovery before restarting our own supervisor.
state=/tmp/campusauth/watchdog.state
fail_cnt=0
backoff=20
retry_at=0
if [ -f "$state" ]; then
	read -r fail_cnt backoff retry_at < "$state"
	case "$fail_cnt:$backoff:$retry_at" in
		*[!0-9:]*|:*|*::*|*:) fail_cnt=0; backoff=20; retry_at=0 ;;
	esac
fi

save_watchdog() {
	local tmp
	tmp="$(mktemp "$state.XXXXXX")" || return 1
	printf '%s %s %s\n' "$fail_cnt" "$backoff" "$retry_at" > "$tmp" && mv -f "$tmp" "$state" && return 0
	rm -f "$tmp"
	return 1
}

while true; do
	if probe_online; then
		if [ "$fail_cnt" -gt 0 ]; then
			log_msg "Connectivity restored after ${fail_cnt} failed probes"
			[ -x /lib/campusauth/notify.sh ] && /lib/campusauth/notify.sh recover "校园网已自动恢复" "看门狗在 ${fail_cnt} 次探测失败后确认外网已恢复连通。" >/dev/null 2>&1 &
		fi
		fail_cnt=0
		backoff=20
		retry_at=0
		rm -f "$state"
	else
		fail_cnt=$((fail_cnt + 1))
		log_msg "Probe failed (${fail_cnt}/${max_fail})"
		now="$(awk '{print int($1)}' /proc/uptime)"
		if [ "$fail_cnt" -ge "$max_fail" ] && [ "$now" -ge "$retry_at" ]; then
			retry_at=$((now + backoff))
			backoff=$((backoff * 2))
			[ "$backoff" -le 600 ] || backoff=600
			if save_watchdog; then
				trigger_recovery </dev/null >/dev/null 2>&1 &
			else
				log_msg "Unable to persist watchdog state, deferring recovery"
			fi
		else
			save_watchdog || log_msg "Unable to persist watchdog state"
		fi
	fi
	sleep "$interval"
done
