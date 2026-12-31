#!/bin/sh
# SPDX-License-Identifier: MIT
# Clean-room DHCP client fingerprint profiles using native OpenWrt netifd UCI options
# (No patching of /lib/netifd/proto/dhcp.sh required; works across x86_64 & ARM)

cg_ensure_pc_hostname() {
	local h
	h="$(uci -q get campusguard.main.pc_hostname)"
	if [ -z "$h" ]; then
		local r
		r="$(tr -dc 'A-Z0-9' </dev/urandom | head -c 8)"
		[ -n "$r" ] || r="A1B2C3D4"
		h="LAPTOP-${r}"
		uci set campusguard.main.pc_hostname="$h" || return 1
		uci commit campusguard || return 1
	fi
	printf '%s' "$h"
}

cg_apply_dhcp_profile() {
	local iface="$1" profile="$2" result hostname vendor opts
	case "$iface" in ''|*[!A-Za-z0-9_]*) return 1 ;; esac
	[ "$(uci -q get "network.$iface.proto")" = dhcp ] || return 0
	case "$profile" in
		windows)
			hostname="$(cg_ensure_pc_hostname)" || return 1
			vendor="MSFT 5.0"
			opts="1 3 6 15 31 33 43 44 46 47 119 121 249 252" ;;
		android)
			hostname="$(uci -q get campusguard.main.mb_hostname || true)"
			hostname="${hostname:-Xiaomi-15}"
			vendor="android-dhcp-16"
			opts="1 3 6 15 26 28 33 51 58 59 43 114 108 121" ;;
		none) ;;
		*) return 1 ;;
	esac
	if [ "$profile" = none ]; then
		result="$(ucode /lib/campusguard/preimage.uc dhcp restore "$iface")" || return 1
	else
		result="$(ucode /lib/campusguard/preimage.uc dhcp apply "$iface" "$hostname" "$vendor" "$opts")" || return 1
	fi
	if [ "$result" = changed ] && [ "$(uci -q get "network.$iface.disabled")" != 1 ]; then
		# OpenWrt procd passes its lock on fd 1000 to BusyBox ash.
		# shellcheck disable=SC3023
		( [ ! -e /proc/self/fd/1000 ] || exec 1000>&-; ifup "$iface" ) </dev/null >/dev/null 2>&1 &
	fi
}
