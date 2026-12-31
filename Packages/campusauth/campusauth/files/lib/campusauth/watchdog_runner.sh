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

# config_get writes by variable name. Do not inherit environment values.
targets='' iface='' sentinel='' action='' notify_enabled=0 on_outage=1
config_load campusauth
config_get targets watchdog targets "223.5.5.5 119.29.29.29"
config_get check_url watchdog check_url ""
config_get interval watchdog interval "30"
config_get max_fail watchdog max_fail "3"
config_get action watchdog action "ifup_reauth"
config_get_bool notify_enabled notify enabled 0
config_get_bool on_outage notify on_outage 1

case "$interval" in ''|*[!0-9]*) interval=30 ;; esac
[ "$interval" -lt 10 ] && interval=10
case "$max_fail" in ''|*[!0-9]*) max_fail=3 ;; esac
[ "$max_fail" -lt 1 ] && max_fail=1

. /lib/functions/network.sh
config_get iface watchdog iface wan
config_get sentinel watchdog sentinel ""
probe_online() {
	local dev host
	network_flush_cache
	network_get_device dev "$iface" || return 1
	if [ -n "$check_url" ]; then
		ca_probe "$dev" "$check_url" "$sentinel"
		return $?
	fi
	for host in $targets; do
		ca_valid_ipv4 "$host" || continue
		ping -I "$dev" -c 1 -W 3 "$host" >/dev/null 2>&1 && return 0
	done
	return 1
}

notify_line() {
	local result
	[ -x /lib/campusauth/notify.sh ] || return 1
	result="$(CA_LINE="$iface" /lib/campusauth/notify.sh "$@" 2>/dev/null)" || return 1
	# Disabled events and cooldown suppression return success without a send.
	case "$result" in *'"ok":true'*) return 0 ;; *) return 1 ;; esac
}

trigger_recovery() (
	exec 9>/tmp/campusauth/recovery.lock
	flock -n 9 || exit 75
	log_msg "Connectivity lost on $iface, checking portal before recovery"
	if [ "$notify_enabled:$on_outage:$notified" = 1:1:0 ]; then
		if notify_line outage "校园网断线告警" "看门狗连续 ${fail_cnt} 次探测失败。"; then
			notified=1
			save_watchdog || exit 1
		fi
	fi
	# Only a configured portal adapter may submit after its own captive check.
	# An ambiguous outage never reboots or cycles the last uplink.
	if [ "$(uci -q get campusauth.weblogin.enabled)" = 1 ] &&
	   [ "$(uci -q get campusauth.weblogin.iface || echo wan)" = "$iface" ]; then
		/lib/campusauth/weblogin_runner.sh primary --once >/dev/null 2>&1 || return 1
	fi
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

log_msg "Watchdog started (iface=$iface interval=${interval}s max_fail=${max_fail} action=${action})"
# Save the next allowed recovery before restarting our own supervisor.
case "$iface" in *[!a-zA-Z0-9_-]*|'') exit 1 ;; esac
state="/tmp/campusauth/watchdog-$iface.state"
fail_cnt=0
backoff=20
retry_at=0
incident=0
notified=0
if [ -f "$state" ]; then
	read -r fail_cnt backoff retry_at incident notified < "$state"
	case "$fail_cnt:$backoff:$retry_at" in
		*[!0-9:]*|:*|*::*|*:) fail_cnt=0; backoff=20; retry_at=0 ;;
	esac
fi

[ "$incident" = 1 ] || incident=0
[ "$incident:$notified" = 1:1 ] || notified=0

save_watchdog() {
	local tmp
	tmp="$(mktemp "$state.XXXXXX")" || return 1
	printf '%s %s %s %s %s\n' "$fail_cnt" "$backoff" "$retry_at" "$incident" "$notified" > "$tmp" && mv -f "$tmp" "$state" && return 0
	rm -f "$tmp"
	return 1
}

while true; do
	if probe_online; then
		if [ "$incident" = 1 ]; then
			if [ "$notify_enabled" = 1 ] && { [ "$notified" = 1 ] || [ "$on_outage" = 0 ]; }; then
				notify_line recover "校园网已自动恢复" "看门狗在 ${fail_cnt} 次探测失败后确认外网已恢复连通。" || log_msg "Recovery notification skipped or failed"
			fi
			incident=0
			notified=0
			log_msg "Connectivity restored after ${fail_cnt} failed probes"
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
			incident=1
			if save_watchdog; then
				# Wait for the lock holder to publish the actual send disposition
				# before processing an online sample, including after restart.
				trigger_recovery </dev/null >/dev/null 2>&1 || {
					# Only a busy lock skips the attempt. Actual portal
					# failures must still honor the recovery backoff.
					[ "$?" != 75 ] || retry_at=0
				}
				read -r _ _ _ _ notified < "$state" || notified=0
				[ "$notified" = 1 ] || notified=0
				save_watchdog || log_msg "Unable to persist watchdog state"
			else
				log_msg "Unable to persist watchdog state, deferring recovery"
			fi
		else
			save_watchdog || log_msg "Unable to persist watchdog state"
		fi
	fi
	sleep "$interval"
done
