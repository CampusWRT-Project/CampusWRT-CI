#!/bin/sh
# SPDX-License-Identifier: MIT
# CampusGuard IPv6 Anti-Detection Policy Orchestrator
# Modes:
#   1) ipv6_guard=1                -> Strict IPv4-only (block LAN IPv6 forward + suppress LAN RA/DHCPv6 to prevent leak & Happy Eyeballs stalls)
#   2) ipv6_guard=0, ipv6_nat66=1  -> Single-Terminal NAT66 Disguise (private ULA-only LAN + ra_default=1 + WAN accept_ra=2 + nft masquerade + Hop Limit/DSCP norm)
#   3) ipv6_guard=0, ipv6_nat66=0  -> Native IPv6 passthrough (restore original odhcpd/network settings)

. /lib/functions.sh
. /lib/functions/network.sh

CG_IPV6_BACKUP="/etc/campusguard/ipv6_orig.env"
CG_IPV6_BACKUP_LEGACY="/tmp/campusguard/ipv6_orig.env"

_cg_snapshot_option() {
	local value present=1
	value="$(uci -q get "$2")" || present=0
	case "$value" in *[!A-Za-z0-9_:.@/[:blank:]-]*) return 1 ;; esac
	printf "HAS_%s='%s'\nORIG_%s='%s'\n" "$1" "$present" "$1" "$value"
}

_cg_save_orig_ipv6() {
	[ -f "$CG_IPV6_BACKUP" ] && return 0
	[ -f "$CG_IPV6_BACKUP_LEGACY" ] && return 0
	umask 077
	mkdir -p /etc/campusguard || return 1
	chmod 700 /etc/campusguard || return 1
	local tmp target
	for target in "$CG_IPV6_BACKUP" "$CG_IPV6_BACKUP_LEGACY"; do
		tmp="$(mktemp "${target}.XXXXXX" 2>/dev/null)" || continue
		if {
			echo 'BACKUP_VERSION=3' &&
			_cg_snapshot_option RA dhcp.lan.ra &&
			_cg_snapshot_option DHCPV6 dhcp.lan.dhcpv6 &&
			_cg_snapshot_option NDP dhcp.lan.ndp &&
			_cg_snapshot_option RA_DEF dhcp.lan.ra_default &&
			_cg_snapshot_option IP6CLASS network.lan.ip6class &&
			_cg_snapshot_option ULA network.globals.ula_prefix
		} > "$tmp" && mv -f "$tmp" "$target"; then
			return 0
		fi
		rm -f "$tmp"
	done
	return 1
}

cg_apply_ipv6_policy() {
	local ipv6_guard="${1:-1}"
	local ipv6_nat66="${2:-0}"
	local wan_pc_iface="${3:-wan}"

	if [ "$ipv6_guard" = 0 ] && [ "$ipv6_nat66" = 0 ]; then
		cg_restore_ipv6_policy
		return $?
	fi
	_cg_save_orig_ipv6 || return 1

	local dhcp_changed=0 net_changed=0
	local cur_ra cur_d6 cur_ndp cur_radef cur_ip6cls cur_ula
	cur_ra="$(uci -q get dhcp.lan.ra || true)"
	cur_d6="$(uci -q get dhcp.lan.dhcpv6 || true)"
	cur_ndp="$(uci -q get dhcp.lan.ndp || true)"
	cur_radef="$(uci -q get dhcp.lan.ra_default || true)"
	cur_ip6cls="$(uci -q get network.lan.ip6class || true)"
	cur_ula="$(uci -q get network.globals.ula_prefix || true)"

	if [ "$ipv6_guard" = "1" ]; then
		# Strict IPv4-only leak guard: stop advertising IPv6 on LAN so phones do not stall
		# trying IPv6 first or obtain multiple global SLAAC addresses.
		if [ "$cur_ra" != "disabled" ]; then
			uci -q set dhcp.lan.ra='disabled' && dhcp_changed=1 || return 1
		fi
		if [ "$cur_d6" != "disabled" ]; then
			uci -q set dhcp.lan.dhcpv6='disabled' && dhcp_changed=1 || return 1
		fi
		if [ -n "$cur_ndp" ] && [ "$cur_ndp" != "disabled" ]; then
			uci -q set dhcp.lan.ndp='disabled' && dhcp_changed=1 || return 1
		fi
		if [ -n "$cur_radef" ]; then
			uci -q delete dhcp.lan.ra_default && dhcp_changed=1 || return 1
		fi
	elif [ "$ipv6_nat66" = "1" ]; then
		# Single-Terminal NAT66 Disguise:
		# 1) Force LAN clients onto private ULA prefix ONLY (ip6class='local') so zero global
		#    delegated client addresses leak to upstream;
		# 2) Advertise router as default IPv6 gateway (ra_default=1) so clients route IPv6 via NAT66;
		# 3) Enable forwarding + WAN accept_ra=2 so router retains upstream SLAAC default route.
		if [ -z "$cur_ula" ]; then
			uci -q set network.globals.ula_prefix='fd00:ca10::/48' && net_changed=1 || return 1
		fi
		if [ "$cur_ip6cls" != "local" ]; then
			uci -q delete network.lan.ip6class 2>/dev/null || true
			uci -q add_list network.lan.ip6class='local' && net_changed=1 || return 1
		fi
		if [ "$cur_ra" != "server" ]; then
			uci -q set dhcp.lan.ra='server' && dhcp_changed=1 || return 1
		fi
		if [ "$cur_d6" != "server" ]; then
			uci -q set dhcp.lan.dhcpv6='server' && dhcp_changed=1 || return 1
		fi
		if [ "$cur_radef" != "1" ]; then
			uci -q set dhcp.lan.ra_default='1' && dhcp_changed=1 || return 1
		fi
		if [ -n "$cur_ndp" ] && [ "$cur_ndp" != "disabled" ]; then
			uci -q set dhcp.lan.ndp='disabled' && dhcp_changed=1 || return 1
		fi

		sysctl -qw net.ipv6.conf.all.forwarding=1 2>/dev/null || true
		local wan_dev=""
		network_flush_cache
		network_get_device wan_dev "$wan_pc_iface"
		[ -n "$wan_dev" ] && sysctl -qw "net.ipv6.conf.${wan_dev}.accept_ra=2" 2>/dev/null || true
		sysctl -qw net.ipv6.conf.default.accept_ra=2 2>/dev/null || true
	else
		# Native IPv6 passthrough: restore original settings
		cg_restore_ipv6_policy
		return $?
	fi

	if [ "$net_changed" -eq 1 ]; then
		uci commit network || return 1
		ubus call network reload >/dev/null 2>&1 || return 1
	fi
	if [ "$dhcp_changed" -eq 1 ]; then
		uci commit dhcp || return 1
		if [ -x /etc/init.d/odhcpd ]; then /etc/init.d/odhcpd reload >/dev/null 2>&1 || return 1; fi
	fi
}

_cg_restore_option() {
	local path="$1" present="$2" value="$3" current exists=1 cls
	current="$(uci -q get "$path")" || exists=0
	[ "$present" = "$exists" ] && [ "$current" = "$value" ] && return 0
	if [ "$present" = 0 ]; then
		uci -q delete "$path" || return 1
	elif [ "$path" = network.lan.ip6class ] && [ -n "$value" ]; then
		if [ "$exists" = 1 ]; then uci -q delete "$path" || return 1; fi
		for cls in $value; do
			uci -q add_list "$path=$cls" || return 1
		done
	else
		uci -q set "$path=$value" || return 1
	fi
	case "$path" in network.*) net_changed=1 ;; *) dhcp_changed=1 ;; esac
}

cg_restore_ipv6_policy() {
	local backup_file="" dhcp_changed=0 net_changed=0
	if [ -f "$CG_IPV6_BACKUP" ]; then
		backup_file="$CG_IPV6_BACKUP"
	elif [ -f "$CG_IPV6_BACKUP_LEGACY" ]; then
		backup_file="$CG_IPV6_BACKUP_LEGACY"
	else
		return 0
	fi
	local ORIG_RA="server" ORIG_DHCPV6="server" ORIG_NDP="" ORIG_RA_DEF="" ORIG_IP6CLASS=""
	# Read the existing backup format as data, including pre-upgrade files.
	local key value seen="" version=1
	local HAS_RA=0 HAS_DHCPV6=0 HAS_NDP=0 HAS_RA_DEF=0 HAS_IP6CLASS=0 HAS_ULA=0 ORIG_ULA=""
	while IFS='=' read -r key value; do
		if [ "$key" = BACKUP_VERSION ]; then
			{ [ "$value" = 2 ] || [ "$value" = 3 ]; } && [ -z "$seen" ] && [ "$version" = 1 ] || return 1
			version="$value"
			continue
		fi
		case "$value" in \'*\') value="${value#\'}"; value="${value%\'}" ;; *) return 1 ;; esac
		case "$value" in *[!A-Za-z0-9_:.@/[:blank:]-]*) return 1 ;; esac
		seen="${seen} $key"
		case "$key" in
			HAS_*) [ "$value" = 0 ] || [ "$value" = 1 ] || return 1 ;;
		esac
		case "$key" in
			HAS_ULA) HAS_ULA="$value" ;;
			ORIG_ULA) ORIG_ULA="$value" ;;
			HAS_RA) HAS_RA="$value" ;;
			HAS_DHCPV6) HAS_DHCPV6="$value" ;;
			HAS_NDP) HAS_NDP="$value" ;;
			HAS_RA_DEF) HAS_RA_DEF="$value" ;;
			HAS_IP6CLASS) HAS_IP6CLASS="$value" ;;
			ORIG_RA) ORIG_RA="$value" ;;
			ORIG_DHCPV6) ORIG_DHCPV6="$value" ;;
			ORIG_NDP) ORIG_NDP="$value" ;;
			ORIG_RA_DEF) ORIG_RA_DEF="$value" ;;
			ORIG_IP6CLASS) ORIG_IP6CLASS="$value" ;;
			*) return 1 ;;
		esac
	done < "$backup_file" || return 1
	if [ "$version" = 3 ]; then
		[ "$seen" = " HAS_RA ORIG_RA HAS_DHCPV6 ORIG_DHCPV6 HAS_NDP ORIG_NDP HAS_RA_DEF ORIG_RA_DEF HAS_IP6CLASS ORIG_IP6CLASS HAS_ULA ORIG_ULA" ] || return 1
		# Only undo the prefix we installed. Preserve independent changes.
		if [ "$(uci -q get network.globals.ula_prefix)" = 'fd00:ca10::/48' ]; then
			_cg_restore_option network.globals.ula_prefix "$HAS_ULA" "$ORIG_ULA" || return 1
		fi
	elif [ "$version" = 2 ]; then
		[ "$seen" = " HAS_RA ORIG_RA HAS_DHCPV6 ORIG_DHCPV6 HAS_NDP ORIG_NDP HAS_RA_DEF ORIG_RA_DEF HAS_IP6CLASS ORIG_IP6CLASS" ] || return 1
	else
		[ "$seen" = " ORIG_RA ORIG_DHCPV6 ORIG_NDP ORIG_RA_DEF ORIG_IP6CLASS" ] || return 1
		# Only unversioned snapshots may contain our own post-reboot defaults.
		if [ "$ORIG_RA" = disabled ] && [ "$ORIG_DHCPV6" = disabled ]; then
			ORIG_RA=server
			ORIG_DHCPV6=server
		fi
		[ -n "$ORIG_RA" ] && HAS_RA=1
		[ -n "$ORIG_DHCPV6" ] && HAS_DHCPV6=1
		[ -n "$ORIG_NDP" ] && HAS_NDP=1
		[ -n "$ORIG_RA_DEF" ] && HAS_RA_DEF=1
		[ -n "$ORIG_IP6CLASS" ] && HAS_IP6CLASS=1
	fi

	local dhcp_changed=0 net_changed=0
	_cg_restore_option dhcp.lan.ra "$HAS_RA" "$ORIG_RA" || return 1
	_cg_restore_option dhcp.lan.dhcpv6 "$HAS_DHCPV6" "$ORIG_DHCPV6" || return 1
	_cg_restore_option dhcp.lan.ndp "$HAS_NDP" "$ORIG_NDP" || return 1
	_cg_restore_option dhcp.lan.ra_default "$HAS_RA_DEF" "$ORIG_RA_DEF" || return 1
	_cg_restore_option network.lan.ip6class "$HAS_IP6CLASS" "$ORIG_IP6CLASS" || return 1

	# Retry the reload even after a previous commit succeeded.
	if [ "$net_changed" -eq 1 ]; then uci commit network || return 1; fi
	if [ "$dhcp_changed" -eq 1 ]; then uci commit dhcp || return 1; fi
	ubus call network reload >/dev/null 2>&1 || return 1
	if [ -x /etc/init.d/odhcpd ]; then /etc/init.d/odhcpd reload >/dev/null 2>&1 || return 1; fi
	rm -f "$CG_IPV6_BACKUP" "$CG_IPV6_BACKUP_LEGACY"
}
