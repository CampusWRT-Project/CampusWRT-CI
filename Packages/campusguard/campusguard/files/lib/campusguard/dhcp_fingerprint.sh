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

cg_save_dhcp_options() {
	local file="/etc/campusguard/dhcp_orig_${1}.env" tmp key value
	case "$1" in ''|*[!A-Za-z0-9_]*) return 1 ;; esac
	[ -f "$file" ] && return 0
	mkdir -p /etc/campusguard || return 1
	tmp="$(mktemp "$file.XXXXXX")" || return 1
	for key in hostname vendorid reqopts defaultreqopts classlessroute sendclientid; do
		value="$(uci -q get "network.$1.$key" || true)"
		case "$value" in *[[:cntrl:]]*) rm -f "$tmp"; return 1 ;; esac
		printf '%s=%s\n' "$key" "$value" >> "$tmp" || { rm -f "$tmp"; return 1; }
	done
	mv "$tmp" "$file"
}

cg_apply_dhcp_profile() {
	local iface="$1"
	local profile="$2"
	local proto changed=0
	local file="/etc/campusguard/dhcp_orig_${iface}.env" key value
	case "$iface" in ''|*[!A-Za-z0-9_]*) return 1 ;; esac
	case "$profile" in windows|android|none) ;; *) return 1 ;; esac

	proto="$(uci -q get "network.${iface}.proto")"
	[ "$proto" = "dhcp" ] || return 0

	local cur_vid cur_host cur_def cur_cr cur_req cur_cid
	cur_vid="$(uci -q get "network.${iface}.vendorid")"
	cur_host="$(uci -q get "network.${iface}.hostname")"
	cur_def="$(uci -q get "network.${iface}.defaultreqopts")"
	cur_cr="$(uci -q get "network.${iface}.classlessroute")"
	cur_req="$(uci -q get "network.${iface}.reqopts")"
	cur_cid="$(uci -q get "network.${iface}.sendclientid")"

	case "$profile" in
		windows)
			local tgt_host tgt_vid tgt_req
			tgt_host="$(cg_ensure_pc_hostname)" || return 1
			tgt_vid="MSFT 5.0"
			tgt_req="1 3 6 15 31 33 43 44 46 47 119 121 249 252"

			if [ "$cur_vid" != "$tgt_vid" ] || [ "$cur_host" != "$tgt_host" ] || \
			   [ "$cur_def" != "0" ] || [ "$cur_cr" != "0" ] || \
			   [ "$cur_req" != "$tgt_req" ] || [ "$cur_cid" != "hardware" ]; then
				cg_save_dhcp_options "$iface" || return 1
				uci set "network.${iface}.hostname=${tgt_host}" || return 1
				uci set "network.${iface}.vendorid=${tgt_vid}" || return 1
				uci set "network.${iface}.sendclientid=hardware" || return 1
				uci set "network.${iface}.defaultreqopts=0" || return 1
				uci set "network.${iface}.classlessroute=0" || return 1
				uci set "network.${iface}.reqopts=${tgt_req}" || return 1
				changed=1
			fi
			;;
		android)
			local tgt_host tgt_vid tgt_req
			tgt_host="$(uci -q get campusguard.main.mb_hostname)"
			[ -n "$tgt_host" ] || tgt_host="Xiaomi-15"
			tgt_vid="android-dhcp-16"
			tgt_req="1 3 6 15 26 28 33 51 58 59 43 114 108 121"

			if [ "$cur_vid" != "$tgt_vid" ] || [ "$cur_host" != "$tgt_host" ] || \
			   [ "$cur_def" != "0" ] || [ "$cur_cr" != "0" ] || \
			   [ "$cur_req" != "$tgt_req" ] || [ "$cur_cid" != "hardware" ]; then
				cg_save_dhcp_options "$iface" || return 1
				uci set "network.${iface}.hostname=${tgt_host}" || return 1
				uci set "network.${iface}.vendorid=${tgt_vid}" || return 1
				uci set "network.${iface}.sendclientid=hardware" || return 1
				uci set "network.${iface}.defaultreqopts=0" || return 1
				uci set "network.${iface}.classlessroute=0" || return 1
				uci set "network.${iface}.reqopts=${tgt_req}" || return 1
				changed=1
			fi
			;;
		none)
			# Without a snapshot, only remove a recognizable legacy profile.
			if [ ! -f "$file" ]; then
				[ "$cur_cid" = hardware ] || return 0
				case "$cur_vid" in 'MSFT 5.0'|android-dhcp-16) ;; *) return 0 ;; esac
			fi
			for key in hostname vendorid reqopts defaultreqopts classlessroute sendclientid; do
				value=""
				if [ -f "$file" ]; then
					value="$(grep "^$key=" "$file")" || return 1
					value="${value#*=}"
				fi
				if [ -n "$value" ]; then
					uci set "network.$iface.$key=$value" || return 1
				elif uci -q get "network.$iface.$key" >/dev/null; then
					uci -q delete "network.$iface.$key" || return 1
				fi
				changed=1
			done
			;;
		*) return 1 ;;
	esac

	if [ "$changed" -eq 1 ]; then
		uci commit network || return 1
		[ "$profile" != none ] || rm -f "$file" || return 1
		if [ "$(uci -q get "network.$iface.disabled")" != 1 ]; then
			# OpenWrt procd passes its lock on fd 1000 to BusyBox ash.
			# shellcheck disable=SC3023
			( [ ! -e /proc/self/fd/1000 ] || exec 1000>&-; ifup "$iface" ) </dev/null >/dev/null 2>&1 &
		fi
	fi
}
