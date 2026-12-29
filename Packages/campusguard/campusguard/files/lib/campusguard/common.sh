#!/bin/sh
# SPDX-License-Identifier: MIT

cg_init_runtime() {
	mkdir -m 0700 /tmp/campusguard 2>/dev/null && return 0
	[ -d /tmp/campusguard ] && [ ! -L /tmp/campusguard ] &&
		LC_ALL=C ls -nd /tmp/campusguard | awk '$3 == 0 && $1 !~ /^.....w|^........w/ { ok=1 } END { exit !ok }' &&
		chmod 700 /tmp/campusguard
}

cg_valid_ipv4() {
	local octet
	case "$1" in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
	local IFS=.
	set -- $1
	[ "$#" -eq 4 ] || return 1
	for octet in "$@"; do
		case "$octet" in 0[0-9]*|????*) return 1 ;; esac
		[ "$octet" -le 255 ] || return 1
	done
}

cg_valid_mac() {
	case "$1" in *[!0-9A-Fa-f:]*) return 1 ;; esac
	printf '%s' "$1" | grep -qE '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
}

cg_json_esc() {
	printf '%s' "$1" | tr '[:cntrl:]' ' ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}
