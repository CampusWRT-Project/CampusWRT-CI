#!/bin/sh
# SPDX-License-Identifier: MIT
# Cross-architecture WAN Topology Adapter & Dual-Terminal Policy Routing
# Supports both x86 VM dual-vNIC (zero promiscuous mode issues) and ARM single-WAN macvlan.

. /lib/functions.sh
. /lib/functions/network.sh


cg_gen_unicast_mac() {
	# Locally administered unicast MAC (x2:xx:xx:xx:xx:xx)
	local b1 b2 b3 b4 b5
	b1="$(hexdump -n1 -e '1/1 "%02x"' /dev/urandom)"
	b2="$(hexdump -n1 -e '1/1 "%02x"' /dev/urandom)"
	b3="$(hexdump -n1 -e '1/1 "%02x"' /dev/urandom)"
	b4="$(hexdump -n1 -e '1/1 "%02x"' /dev/urandom)"
	b5="$(hexdump -n1 -e '1/1 "%02x"' /dev/urandom)"
	printf '02:%s:%s:%s:%s:%s' "${b1:-aa}" "${b2:-bb}" "${b3:-cc}" "${b4:-dd}" "${b5:-ee}"
}

cg_add_iface_to_wan_zone() {
	local iface="$1"
	local i=0 name nets
	while name="$(uci -q get "firewall.@zone[$i].name")"; do
		if [ "$name" = "wan" ]; then
			nets="$(uci -q get "firewall.@zone[$i].network")"
			case " $nets " in
				*" $iface "*) return 0 ;;
			esac
			uci add_list "firewall.@zone[$i].network=${iface}" || return 1
			uci commit firewall || return 1
			/etc/init.d/firewall reload >/dev/null 2>&1 || return 1
			return 0
		fi
		i=$((i + 1))
	done
	return 1
}

cg_has_upper_devs() {
	local d="$1" u
	for u in "$d"/upper_*; do
		[ -e "$u" ] && return 0
	done
	return 1
}

cg_detect_second_nic() {
	local wan_dev="$1"
	local lan_dev="$2"
	local d name

	for d in /sys/class/net/*; do
		name="$(basename "$d")"
		case "$name" in
			lo|br-*|cg_*|ifb*|docker*|veth*|tun*|tap*|wg*|sit*|gre*|erspan*|ip6tnl*|ip6gre*|ip_vti*|ip6_vti*|teql*|dummy*|bond*|xfrm*|pppoe-*|l2tp-*|wlan*|phy*|ap*) continue ;;
		esac
		[ "$name" = "$wan_dev" ] && continue
		[ "$name" = "$lan_dev" ] && continue
		# Require a real hardware/virtio/platform device backing (excludes kernel pseudo-tunnels like erspan0/gre0)
		[ -e "$d/device" ] || continue
		# Skip bridge slaves (e.g. LAN ports inside br-lan)
		[ -e "$d/master" ] && continue
		# Skip DSA switch CPU conduits (e.g. MT7986 eth0 -> upper_lan1/lan2/lan3) and parent devices with upper links
		cg_has_upper_devs "$d" && continue
		# Found an independent physical/virtual NIC!
		printf '%s' "$name"
		return 0
	done
	return 1
}

cg_is_wifi_sta_iface() {
	local iface="$1"
	case "$iface" in
		wwan|trm_wwan|wifi_wan*) return 0 ;;
	esac
	uci show wireless 2>/dev/null | grep -Eq "^wireless\.[^.]+\.network='${iface}'$" && return 0
	return 1
}

cg_apply_dual_sysctls() {
	local pc_dev="$1"
	local mb_dev="$2"
	# Prevent ARP flux & strict reverse-path drops across wired + Wi-Fi / same-subnet dual WANs
	sysctl -qw net.ipv4.conf.all.arp_ignore=1 2>/dev/null || true
	sysctl -qw net.ipv4.conf.all.arp_announce=2 2>/dev/null || true
	sysctl -qw net.ipv4.conf.all.arp_filter=1 2>/dev/null || true
	sysctl -qw net.ipv4.conf.default.arp_ignore=1 2>/dev/null || true
	sysctl -qw net.ipv4.conf.default.arp_announce=2 2>/dev/null || true
	sysctl -qw net.ipv4.conf.default.arp_filter=1 2>/dev/null || true
	sysctl -qw net.ipv4.conf.all.rp_filter=2 2>/dev/null || true
	sysctl -qw net.ipv4.conf.default.rp_filter=2 2>/dev/null || true
	[ -n "$pc_dev" ] && sysctl -qw "net.ipv4.conf.${pc_dev}.rp_filter=2" 2>/dev/null || true
	[ -n "$mb_dev" ] && sysctl -qw "net.ipv4.conf.${mb_dev}.rp_filter=2" 2>/dev/null || true
}

cg_setup_dual_wan_iface() {
	local wan_pc_iface="$1"
	local wan_mb_iface="$2"
	local topology="$3"
	local custom_dev="$4"
	local mb_mac="$5"
	local changed=0
	local was_new=0
	if ! uci -q get "network.${wan_mb_iface}" >/dev/null; then
		was_new=1
	elif [ "$(uci -q get "network.${wan_mb_iface}.cg_managed")" != 1 ]; then
		# An existing secondary belongs to the user, even without a proto.
		return 0
	fi

	network_flush_cache
	local wan_dev lan_dev
	network_get_physdev wan_dev "$wan_pc_iface"
	[ -n "$wan_dev" ] || wan_dev="$(uci -q get "network.${wan_pc_iface}.device")"
	[ -n "$wan_dev" ] || wan_dev="eth1"
	network_get_device lan_dev lan
	[ -n "$lan_dev" ] || lan_dev="br-lan"

	# Ensure primary wan has explicit metric 10 for clean main-table precedence
	if [ -z "$(uci -q get "network.${wan_pc_iface}.metric")" ]; then
		uci set "network.${wan_pc_iface}.metric=10" || return 1
		changed=1
	fi

	local resolved_topo="$topology"
	local target_dev="$custom_dev"

	if [ "$resolved_topo" = "auto" ]; then
		if cg_is_wifi_sta_iface "$wan_mb_iface"; then
			resolved_topo="wifi_sta"
		elif [ -n "$target_dev" ] && [ -e "/sys/class/net/$target_dev" ]; then
			resolved_topo="dual_nic"
		else
			local cur_mb_dev
			cur_mb_dev="$(uci -q get "network.${wan_mb_iface}.device")"
			if [ -n "$cur_mb_dev" ] && [ "$cur_mb_dev" != "cg_wan_mb" ] && [ -e "/sys/class/net/$cur_mb_dev" ] && [ ! -e "/sys/class/net/$cur_mb_dev/master" ] && ! cg_has_upper_devs "/sys/class/net/$cur_mb_dev"; then
				target_dev="$cur_mb_dev"
				resolved_topo="dual_nic"
			elif target_dev="$(cg_detect_second_nic "$wan_dev" "$lan_dev")"; then
				resolved_topo="dual_nic"
			else
				resolved_topo="macvlan"
			fi
		fi
	fi

	if [ "$resolved_topo" = "wifi_sta" ]; then
		# Existing Wi-Fi STA / travelmate interface (e.g. wwan / trm_wwan):
		# NEVER overwrite its wireless device binding or user-selected protocol.
		local cur_proto
		cur_proto="$(uci -q get "network.${wan_mb_iface}.proto")"
		if [ -z "$cur_proto" ]; then
			uci set "network.${wan_mb_iface}=interface" || return 1
			uci set "network.${wan_mb_iface}.proto=dhcp" || return 1
			[ "$was_new" = 0 ] || uci set "network.${wan_mb_iface}.cg_managed=1" || return 1
			changed=1
		fi
		if [ "$(uci -q get "network.${wan_mb_iface}.disabled")" = 1 ]; then
			uci -q delete "network.${wan_mb_iface}.disabled" || return 1
			changed=1
		fi
		if [ "$(uci -q get "network.${wan_mb_iface}.metric")" != "20" ]; then
			uci set "network.${wan_mb_iface}.metric=20" || return 1
			changed=1
		fi
		if [ "$(uci -q get "network.${wan_mb_iface}.peerdns")" != "0" ]; then
			uci set "network.${wan_mb_iface}.peerdns=0" || return 1
			changed=1
		fi
		network_get_device target_dev "$wan_mb_iface"
	else
		if [ -z "$mb_mac" ]; then
			mb_mac="$(cg_gen_unicast_mac)"
			uci set "campusguard.dual.wan_mb_mac=${mb_mac}" || return 1
			uci commit campusguard || return 1
		fi

		if [ "$resolved_topo" = "macvlan" ]; then
			target_dev="cg_wan_mb"
			if [ "$(uci -q get network.cg_wan_mb_dev.type)" != "macvlan" ] || \
			   [ "$(uci -q get network.cg_wan_mb_dev.ifname)" != "$wan_dev" ] || \
			   [ "$(uci -q get network.cg_wan_mb_dev.mode)" != "private" ] || \
			   [ "$(uci -q get network.cg_wan_mb_dev.macaddr)" != "$mb_mac" ]; then
				uci set network.cg_wan_mb_dev=device || return 1
				uci set network.cg_wan_mb_dev.type='macvlan' || return 1
				uci set network.cg_wan_mb_dev.name='cg_wan_mb' || return 1
				uci set "network.cg_wan_mb_dev.ifname=${wan_dev}" || return 1
				uci set network.cg_wan_mb_dev.mode='private' || return 1
				uci set "network.cg_wan_mb_dev.macaddr=${mb_mac}" || return 1
				changed=1
			fi
		else
			[ -n "$target_dev" ] || target_dev="$(uci -q get "network.${wan_mb_iface}.device")"
			[ -n "$target_dev" ] || return 1
		fi

		# Preserve user-configured pppoe / netkeeper / static protocol on wan_mb
		local cur_proto eff_proto
		cur_proto="$(uci -q get "network.${wan_mb_iface}.proto")"
		eff_proto="${cur_proto:-dhcp}"
		if [ "$(uci -q get "network.${wan_mb_iface}.proto")" != "$eff_proto" ] || \
		   [ "$(uci -q get "network.${wan_mb_iface}.device")" != "$target_dev" ] || \
		   [ "$(uci -q get "network.${wan_mb_iface}.disabled")" = "1" ] || \
		   [ "$(uci -q get "network.${wan_mb_iface}.metric")" != "20" ]; then
			uci set "network.${wan_mb_iface}=interface" || return 1
			uci set "network.${wan_mb_iface}.proto=${eff_proto}" || return 1
			uci set "network.${wan_mb_iface}.device=${target_dev}" || return 1
			uci set "network.${wan_mb_iface}.metric=20" || return 1
			uci set "network.${wan_mb_iface}.peerdns=0" || return 1
			if [ "$(uci -q get "network.${wan_mb_iface}.disabled")" = 1 ]; then
				uci -q delete "network.${wan_mb_iface}.disabled" || return 1
			fi
			if [ "$was_new" -eq 1 ]; then
				uci set "network.${wan_mb_iface}.cg_managed=1" || return 1
			fi
			changed=1
		fi
	fi

	if [ "$changed" -eq 1 ]; then
		uci commit network || return 1
		/etc/init.d/network reload >/dev/null 2>&1 || return 1
		sleep 2
	fi

	cg_add_iface_to_wan_zone "$wan_mb_iface" || return 1
	mkdir -p /tmp/campusguard
	printf '%s\n' "$resolved_topo" > /tmp/campusguard/dual_topology
	printf '%s\n' "${target_dev:-none}" > /tmp/campusguard/wan_mb_dev
}

cg_teardown_managed_dual_wan() {
	local wan_mb_iface="${1:-wan_mb}"
	local changed=0
	local is_managed mb_dev
	mb_dev="$(uci -q get "network.${wan_mb_iface}.device")"
	is_managed="$(uci -q get "network.${wan_mb_iface}.cg_managed" || echo 0)"

	[ "$is_managed" = 1 ] || return 0
	if [ "$(uci -q get "network.${wan_mb_iface}.disabled")" != "1" ]; then
		ifdown "$wan_mb_iface" >/dev/null 2>&1 || true
		uci set "network.${wan_mb_iface}.disabled=1" || return 1
		changed=1
	fi
	if [ -n "$(uci -q get network.cg_wan_mb_dev)" ]; then
		uci -q delete network.cg_wan_mb_dev || return 1
		changed=1
	fi
	if [ "$changed" -eq 1 ]; then
		uci commit network || return 1
		/etc/init.d/network reload >/dev/null 2>&1 || return 1
	fi
	if [ "$is_managed" = 1 ] && [ "$mb_dev" = cg_wan_mb ] && ip link show cg_wan_mb >/dev/null 2>&1; then
		ip link del cg_wan_mb || return 1
	fi
	rm -f /tmp/campusguard/dual_topology /tmp/campusguard/wan_mb_dev
}

# Never flush the kernel's default, main or local routing table.
cg_valid_route_tables() {
	local table
	[ "$1" != "$2" ] || return 1
	for table in "$1" "$2"; do
		case "$table" in ''|*[!0-9]*|0*|253|254|255|???????????*) return 1 ;; esac
		[ "$table" -ge 256 ] && { [ "$table" -lt 1000 ] || [ "$table" -gt 1023 ]; } && [ "$table" -le 4294967295 ] 2>/dev/null || return 1
	done
}

cg_policy_tx() (
	umask 077
	cg_init_runtime || exit 1
	ucode /lib/campusguard/owner_lease.uc "$@"
)

cg_clear_policy_routes() {
	cg_policy_tx clear
}

cg_refresh_policy_routes() {
	local pc_ip pc_dev pc_gw mb_ip mb_dev mb_gw lan_dev
	cg_valid_route_tables "$3" "$4" || return 1
	network_flush_cache
	network_get_ipaddr pc_ip "$1"
	network_get_device pc_dev "$1"
	network_get_gateway pc_gw "$1"
	network_get_ipaddr mb_ip "$2"
	network_get_device mb_dev "$2"
	network_get_gateway mb_gw "$2"
	network_get_device lan_dev lan || return 1
	cg_policy_tx refresh "$3" "$4" "$5" "$pc_dev" "$pc_ip" "$pc_gw" "$mb_dev" "$mb_ip" "$mb_gw" "$lan_dev" || return 1
	cg_apply_dual_sysctls "$pc_dev" "$mb_dev"
	return 0
}
