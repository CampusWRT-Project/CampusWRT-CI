#!/bin/sh
# SPDX-License-Identifier: MIT
# Cron-based Scheduled Network Off/On & Reboot Manager for CampusAuth
# Strictly manages only lines tagged '# campusauth-sched' in /etc/crontabs/root.

. /lib/functions.sh
. /lib/campusauth/common.sh

CRON_FILE="/etc/crontabs/root"
TAG="# campusauth-sched"

_validate_field() {
	local val="$1" min="$2" max="$3"
	[ "$val" = "*" ] && return 0
	case "$val" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$val" -ge "$min" ] && [ "$val" -le "$max" ]
}

ca_apply_schedules() {
	ca_init_runtime || return 1
	local pending=/tmp/campusauth/cron_reload_pending
	mkdir -p /etc/crontabs || return 1

	local tmp failed=0
	tmp="$(mktemp "${CRON_FILE}.campusauth.XXXXXX")" || return 1
	if [ -f "$CRON_FILE" ] && ! sed '/# campusauth-sched$/d' "$CRON_FILE" > "$tmp"; then
		rm -f "$tmp"
		return 1
	fi

	_ca_add_sched() {
		local cfg="$1"
		local en act week hour min cmd
		config_get_bool en "$cfg" enabled 0
		[ "$en" = "1" ] || return 0
		config_get act "$cfg" action ""
		config_get week "$cfg" week "*"
		config_get hour "$cfg" hour "0"
		config_get min "$cfg" minute "0"

		[ "$week" = "7" ] && week="*"
		case "$act" in
			ifdown) cmd="/usr/bin/campus-auto-ifdown" ;;
			ifup)   cmd="/usr/bin/campus-auto-ifup" ;;
			reboot) cmd="sleep 5 && touch /etc/banner && reboot" ;;
			*)      cmd="" ;;
		esac
		if [ -z "$cmd" ] || ! _validate_field "$min" 0 59 ||
		   ! _validate_field "$hour" 0 23 || ! _validate_field "$week" 0 6; then
			echo "Warning: invalid enabled CampusAuth schedule: $cfg" >&2
			failed=1
			return 0
		fi

		printf '%s %s * * %s %s %s\n' "$min" "$hour" "$week" "$cmd" "$TAG" >> "$tmp" || failed=1
	}

	if ! config_load campusauth; then
		rm -f "$tmp"
		return 1
	fi
	config_foreach _ca_add_sched schedule
	if [ "$failed" -ne 0 ]; then
		rm -f "$tmp"
		return 1
	fi

	if ! cmp -s "$CRON_FILE" "$tmp" 2>/dev/null; then
		if ! touch "$pending" || ! mv -f "$tmp" "$CRON_FILE"; then
			rm -f "$tmp"
			return 1
		fi
	else
		rm -f "$tmp"
	fi
	[ -f "$pending" ] || return 0
	/etc/init.d/cron reload >/dev/null 2>&1 || /etc/init.d/cron restart >/dev/null 2>&1 || return 1
	rm -f "$pending"
}
