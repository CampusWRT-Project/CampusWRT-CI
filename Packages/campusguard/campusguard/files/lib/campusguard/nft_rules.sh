#!/bin/sh
# SPDX-License-Identifier: MIT
# Pure nftables (fw4-native) ruleset generator for CampusGuard
# All rules live atomically inside 'table inet campusguard'.

. /lib/functions.sh
. /lib/functions/network.sh

CG_NFT_FILE="/tmp/campusguard/rules.nft"
CG_NFT_SPEC="/tmp/campusguard/rules.spec"
CG_DHCP_DB="/tmp/campusguard/dhcp_clients.tsv"

. /lib/campusguard/budget.sh

_cg_ecm_allowed() (
	[ "$1" = selective_hw ] && [ "$2" != 1 ] && [ "$3" != 1 ] && [ "${dscp_zero:-1}" != 1 ] || exit 1
	local qos_global_active=0 rate_limited_elems="" dl ul
	_check_limit() {
		local en down up priority
		config_get_bool en "$1" enabled 1
		[ "$en" = 1 ] || return 0
		config_get down "$1" dl_kbps 0
		config_get up "$1" ul_kbps 0
		config_get priority "$1" priority normal
		[ "$down:$up:$priority" = "0:0:normal" ] || rate_limited_elems=1
	}
	config_load campusguard || exit 1
	config_foreach _check_limit client
	if [ "$(uci -q get campusqos.main.enabled)" = 1 ]; then
		config_load campusqos || exit 1
		config_get_bool qos_global_active main autorate 0
		config_get dl main dl_mbps 0
		config_get ul main ul_mbps 0
		case "$dl" in 0|0.0) ;; *) qos_global_active=1 ;; esac
		case "$ul" in 0|0.0) ;; *) qos_global_active=1 ;; esac
		config_foreach _check_limit client
	fi
	[ "$qos_global_active" != 1 ] && [ -z "$rate_limited_elems" ]
)

cg_has_qca_ppe() {
	local p dir
	for p in /sys/kernel/debug/*/l3_interface; do
		[ -e "$p" ] || continue
		dir="${p%/l3_interface}"
		[ -e "$dir/queues" ] && [ -e "$dir/drop_code" ] && return 0
	done
	return 1
}

cg_has_mtk_ppe() {
	local p
	for p in /sys/kernel/debug/ppe*/entries; do
		[ -e "$p" ] && return 0
	done
	return 1
}

cg_has_mtk_wed() {
	local p v
	for p in /sys/kernel/debug/wed[0-9]*; do
		[ -e "$p" ] && return 0
	done
	for p in /sys/module/mt7915e/parameters/wed_enable /sys/module/mt7996e/parameters/wed_enable; do
		[ -r "$p" ] || continue
		read -r v < "$p" 2>/dev/null || continue
		case "$v" in Y|y|1) return 0 ;; esac
	done
	return 1
}

# Resolves flow_offload_mode='auto' fail-closed per SoC and active feature flags.
# Outputs "<effective_mode>|<auto_reason>".
cg_resolve_offload_mode() {
	local req="${1:-strict}"
	local ttl_en="${2:-1}"
	local ipid_en="${3:-1}"
	local dscp_zero="${4:-1}"
	if [ "$req" != "auto" ]; then
		printf '%s|\n' "$req"
		return 0
	fi
	if cg_has_qca_ppe; then
		printf 'selective_hw|auto_qca_ppe\n'
	elif cg_has_mtk_ppe; then
		if cg_has_mtk_wed; then
			printf 'strict|auto_strict_mtk_wed\n'
		else
			printf 'selective_hw|auto_mtk_ppe\n'
		fi
	elif [ -d /sys/module/ecm ]; then
		if dscp_zero="$dscp_zero" _cg_ecm_allowed selective_hw "$ttl_en" "$ipid_en"; then
			printf 'selective_hw|ecm_selective_hw\n'
		else
			printf 'strict|auto_strict_ecm\n'
		fi
	else
		printf 'selective_sw|auto_sw\n'
	fi
}

cg_enforce_flow_offload_safety() {
	# Guard alone manages admission. Suppress every competing fw4 add.
	local cur_sw cur_hw changed=0
	local saved=/tmp/campusguard/firewall.owned
	umask 077
	cur_sw="$(uci -q get firewall.@defaults[0].flow_offloading)"
	cur_hw="$(uci -q get firewall.@defaults[0].flow_offloading_hw)"

	if [ "$cur_sw" = "1" ]; then
		grep -qx flow_offloading "$saved" 2>/dev/null || echo flow_offloading >> "$saved" || return 1
		uci set firewall.@defaults[0].flow_offloading='0' || return 1
		changed=1
	fi
	if [ "$cur_hw" = "1" ]; then
		grep -qx flow_offloading_hw "$saved" 2>/dev/null || echo flow_offloading_hw >> "$saved" || return 1
		uci set firewall.@defaults[0].flow_offloading_hw='0' || return 1
		changed=1
	fi
	if [ "$changed" -eq 1 ]; then
		uci commit firewall || return 1
		/etc/init.d/firewall reload >/dev/null 2>&1 || return 1
	fi

	# Do not edit another owner's bridge rules. Refuse unverifiable bypass.
	ucode -e 'import { gates_safe } from "/lib/campusguard/flow_gate.uc"; exit(gates_safe(false) ? 0 : 1);' || return 1
	if [ -x /etc/init.d/qca-nss-ecm ]; then
		/etc/init.d/qca-nss-ecm stop >/dev/null 2>&1 || return 1
	fi
}

cg_restore_firewall() {
	local key saved=/tmp/campusguard/firewall.owned
	[ -f "$saved" ] || return 0
	while read -r key; do
		case "$key" in flow_offloading|flow_offloading_hw) ;; *) return 1 ;; esac
		[ "$(uci -q get "firewall.@defaults[0].$key")" = 0 ] || continue
		uci set "firewall.@defaults[0].$key=1" || return 1
	done < "$saved"
	uci commit firewall && /etc/init.d/firewall reload >/dev/null && rm -f "$saved"
}

cg_clear_nft_rules() (
	exec 8>"${CAMPUSWRT_LOCK_DIR:-/var/lock}/campusguard-nft.lock"
	flock -w 2 8 || exit 1
	ucode /lib/campusguard/ready.uc withdraw-locked || exit 1
	ucode /lib/campusguard/media_mirror.uc revoke - locked || exit 1
	if nft list table inet campusguard >/dev/null 2>&1; then
		nft delete table inet campusguard || exit 1
	fi
	rm -f "$CG_NFT_FILE" "$CG_NFT_SPEC" /tmp/campusguard/effective_offload /tmp/campusguard/offload_reason
)

cg_valid_device() {
	case "$1" in ''|.|..|*[!A-Za-z0-9_:.@-]*) return 1 ;; esac
	[ "${#1}" -le 15 ]
}

cg_apply_nft_rules() (
	umask 077
	exec 8>"${CAMPUSWRT_LOCK_DIR:-/var/lock}/campusguard-nft.lock"
	flock -w 2 8 || exit 1
	ucode /lib/campusguard/ready.uc withdraw-locked || exit 1
	local mode="$1"
	local ttl_enabled="$2"
	local ttl_value="$3"
	local tracert="$4"
	local dscp_zero="$5"
	local icmp_filter="$6"
	local dns_hijack="$7"
	local dns_block_tcp53="$8"
	local ntp_hijack="$9"
	local block_quic="${10}"
	local ipv6_guard="${11}"
	local wan_pc_iface="${12}"
	local wan_mb_iface="${13}"
	local pc_ttl_thresh="${14}"
	local ua_enabled="${15:-1}"
	local pc_q_spec="${16:-10010-10013}"
	local mb_q_spec="${17:-10020-10021}"
	local dhcp_classify="${18:-1}"
	local per_packet_l3="${19:-1}"
	local desync_inject="${20:-0}"
	local uarf_active="${21:-1}"
	local dpi_split="${22:-1}"
	local icmp_drop_low_ttl="${23:-0}"
	local desync_reorder="${24:-0}"
	local flow_offload_mode="${25:-strict}"
	local flow_offload_min_bytes="${26:-524288}"
	local block_httpdns="${27:-smart}"
	case "$block_httpdns" in
		strict|2) block_httpdns="strict" ;;
		0|off|false|no) block_httpdns="0" ;;
		*) block_httpdns="smart" ;;
	esac
	local ipv6_nat66="${28:-0}"
	local block_stun="${29:-0}"
	local nfq_fail_open="${30:-1}"
	local ipid_enabled="${31:-$per_packet_l3}"
	local syn_nfq="${32:-0}"
	case "$flow_offload_min_bytes" in ''|*[!0-9]*) flow_offload_min_bytes=524288 ;; esac
	local req_offload_mode="$flow_offload_mode" auto_reason="" resolved_offload
	resolved_offload="$(cg_resolve_offload_mode "$req_offload_mode" "$ttl_enabled" "$ipid_enabled" "$dscp_zero")"
	flow_offload_mode="${resolved_offload%|*}"
	auto_reason="${resolved_offload#*|}"

	local ttl
	for ttl in "$ttl_value" "$pc_ttl_thresh"; do
		case "$ttl" in ''|*[!0-9]*|0?*|????*) return 1 ;; esac
		[ "$ttl" -le 255 ] || return 1
	done

	local q_bypass=" bypass"
	[ "$nfq_fail_open" = "0" ] && q_bypass=""

	# Helper to format multi-queue nftables expression with 4-tuple symhash (prevents single-core pin on single proxy/CDN IP
	# while preserving strict per-TCP-connection FIFO ordering for uarf-core's streaming DFA).
	_cg_nfq_expr() {
		local spec="$1"
		local bypass_flag="$2"
		local flags_kw=""
		[ -n "$bypass_flag" ] && flags_kw=" flags bypass"
		case "$spec" in
			*-*)
				local q_lo="${spec%-*}" q_hi="${spec#*-}" q_cnt
				q_cnt=$(( q_hi - q_lo + 1 ))
				if [ "$q_cnt" -gt 1 ]; then
					printf 'queue%s to symhash mod %s offset %s' "$flags_kw" "$q_cnt" "$q_lo"
				else
					printf 'queue num %s%s' "$q_lo" "$bypass_flag"
				fi
				;;
			*)
				printf 'queue num %s%s' "$spec" "$bypass_flag"
				;;
		esac
	}

	local pc_q_expr mb_q_expr
	pc_q_expr="$(_cg_nfq_expr "$pc_q_spec" "$q_bypass")"
	mb_q_expr="$(_cg_nfq_expr "$mb_q_spec" "$q_bypass")"

	# Enforce the configured absent-listener behavior while negotiated
	# workers are preparing. Do not queue to a foreign or partial role.
	# These identifiers come from the launcher's budget grant.
	local operation_id="${operation_id:-}" generation="${generation:-}"
	local dispatch_ready=1
	if [ "$uarf_active" = 1 ] && ! cg_dispatch_ready; then
		[ "${CG_REQUIRE_DISPATCH:-0}" != 1 ] || return 1
		dispatch_ready=0
		pc_q_expr=drop
		[ "$nfq_fail_open" = 0 ] || pc_q_expr='return'
		mb_q_expr="$pc_q_expr"
	fi

	network_flush_cache
	local lan_dev lan_ip lan_net wan_pc_dev wan_mb_dev
	network_get_device lan_dev lan
	[ -n "$lan_dev" ] || lan_dev="br-lan"
	network_get_ipaddr lan_ip lan
	[ -n "$lan_ip" ] || lan_ip="$(uci -q get network.lan.ipaddr)"
	lan_net="$(ip -4 route show dev "$lan_dev" proto kernel scope link 2>/dev/null | awk '{print $1; exit}')"

	local lan_in_expr="\"$lan_dev\""
	local non_wan_out="{ \"lo\", \"$lan_dev\", \"singtun*\", \"tun*\", \"utun*\", \"wg*\", \"Meta\" }"
	local pppoe_srv_en="0"
	if [ "$(uci -q get campusauth.pppoe_srv.enabled)" = "1" ]; then
		pppoe_srv_en="1"
		lan_in_expr="@cg_lan"
		non_wan_out="@cg_nonwan"
	fi
	local homeproxy_en="0"
	if [ -x /etc/init.d/homeproxy ] && [ "$(uci -q get homeproxy.config.enabled 2>/dev/null || echo 0)" = "1" ]; then
		homeproxy_en="1"
	fi
	local mwan_active="0"
	if [ "$(uci -q get campusmwan.main.enabled 2>/dev/null || echo 0)" = "1" ]; then
		mwan_active="1"
	fi
	local eff_dual="0"
	if [ "$mode" = "dual_split" ] && [ "$mwan_active" != "1" ]; then
		local writer
		writer="$(ucode -e '
			import { readfile } from "fs";
			let l=json(readfile("/tmp/campuswrt/owner-lease.json",65537));
			let granted=l.phase==="active" || (l.phase==="activating" &&
			    getenv("CG_ROUTE_TOKEN")===l.operation_id);
			if (l.schema_version!==1 || !granted || l.owner!=="guard" ||
			    l.boot_id!==trim(readfile("/proc/sys/kernel/random/boot_id")) ||
			    !match(l.writer_instance_id || "",/^[a-f0-9]{32}$/)) exit(1);
			print(l.writer_instance_id);
		')" || return 1
		eff_dual="1"
	fi

	network_get_device wan_pc_dev "$wan_pc_iface"
	[ -n "$wan_pc_dev" ] || wan_pc_dev="$(uci -q get "network.${wan_pc_iface}.device")"
	network_get_device wan_mb_dev "$wan_mb_iface"
	[ -n "$wan_mb_dev" ] || wan_mb_dev="$(uci -q get "network.${wan_mb_iface}.device")"
	cg_valid_device "$lan_dev" || return 1
	[ -z "$wan_pc_dev" ] || cg_valid_device "$wan_pc_dev" || return 1
	[ -z "$wan_mb_dev" ] || cg_valid_device "$wan_mb_dev" || return 1
	local ppp_exclude="" ppp_wan="" w
	for w in "$wan_pc_dev" "$wan_mb_dev"; do
		case "$w" in
			ppp*)
				[ "$ppp_wan" != "$w" ] || continue
				ppp_exclude="$ppp_exclude iifname != \"$w\""
				ppp_wan="${ppp_wan:+$ppp_wan }$w"
				;;
		esac
	done
	lan_ip="${lan_ip%%/*}"
	[ -z "$lan_ip" ] || cg_valid_ipv4 "$lan_ip" || return 1

	# Collect per-client UCI policies (manual route override, ban, HttpDNS bypass, KB/s rate cap)
	local manual_pc_elems="" manual_mb_elems="" banned_ip_elems="" banned_mac_elems="" rate_limited_elems="" httpdns_bypass_elems=""
	local dhcp_pc_elems="" dhcp_mb_elems=""
	local rate_rules_file="/tmp/campusguard/rate_rules.nft.frag"
	: > "$rate_rules_file" || return 1

	_cg_append_elem() {
		local cur="$1" val="$2"
		if [ -z "$cur" ]; then
			printf '%s' "$val"
		else
			printf '%s, %s' "$cur" "$val"
		fi
	}

	_cg_collect_client() {
		local cfg="$1"
		local c_en c_ip c_mac c_route c_ban c_hb c_dl c_ul
		config_get_bool c_en "$cfg" enabled 1
		[ "$c_en" = "1" ] || return 0
		config_get c_ip "$cfg" ip ""
		config_get c_mac "$cfg" mac ""
		config_get c_route "$cfg" route "auto"
		config_get_bool c_ban "$cfg" ban 0
		config_get_bool c_hb "$cfg" httpdns_bypass 0
		config_get c_dl "$cfg" dl_kbps 0
		config_get c_ul "$cfg" ul_kbps 0

		cg_valid_ipv4 "$c_ip" || c_ip=""
		cg_valid_mac "$c_mac" || c_mac=""

		if [ "$c_ban" = "1" ]; then
			[ -n "$c_ip" ] && banned_ip_elems="$(_cg_append_elem "$banned_ip_elems" "$c_ip")"
			[ -n "$c_mac" ] && banned_mac_elems="$(_cg_append_elem "$banned_mac_elems" "$c_mac")"
		fi

		if [ -n "$c_ip" ]; then
			[ "$c_hb" = "1" ] && httpdns_bypass_elems="$(_cg_append_elem "$httpdns_bypass_elems" "$c_ip")"
			case "$c_route" in
				pc)     manual_pc_elems="$(_cg_append_elem "$manual_pc_elems" "$c_ip")" ;;
				mobile) manual_mb_elems="$(_cg_append_elem "$manual_mb_elems" "$c_ip")" ;;
			esac

			case "$c_dl" in
				''|*[!0-9]*|0?*|??????????*) c_dl=0 ;;
			esac
			case "$c_ul" in
				''|*[!0-9]*|0?*|??????????*) c_ul=0 ;;
			esac

			if [ "$c_dl" -gt 0 ]; then
				local dl_burst=$(( c_dl / 4 ))
				[ "$dl_burst" -lt 32 ] && dl_burst=32
				echo "        oifname ${lan_in_expr} ip daddr $c_ip limit rate over ${c_dl} kbytes/second burst ${dl_burst} kbytes drop" >> "$rate_rules_file"
			fi
			if [ "$c_ul" -gt 0 ]; then
				local ul_burst=$(( c_ul / 4 ))
				[ "$ul_burst" -lt 32 ] && ul_burst=32
				echo "        iifname ${lan_in_expr} ip saddr $c_ip limit rate over ${c_ul} kbytes/second burst ${ul_burst} kbytes drop" >> "$rate_rules_file"
			fi
			if [ "$c_dl" -gt 0 ] || [ "$c_ul" -gt 0 ]; then
				rate_limited_elems="$(_cg_append_elem "$rate_limited_elems" "$c_ip")"
			fi
		fi
	}

	config_load campusguard
	config_foreach _cg_collect_client client

	# Also exempt clients rate-limited in CampusQoS from flowtable cg_ft offload so PPE never bypasses br-lan TCX shaping.
	_cg_collect_qos_client() {
		local cfg="$1" q_en q_ip q_dl q_ul q_priority
		config_get_bool q_en "$cfg" enabled 1
		[ "$q_en" = "1" ] || return 0
		config_get q_ip "$cfg" ip ""
		config_get q_dl "$cfg" dl_kbps 0
		config_get q_ul "$cfg" ul_kbps 0
		config_get q_priority "$cfg" priority normal
		cg_valid_ipv4 "$q_ip" || return 0
		case "$q_dl" in ''|*[!0-9]*|0?*|??????????*) q_dl=0 ;; esac
		case "$q_ul" in ''|*[!0-9]*|0?*|??????????*) q_ul=0 ;; esac
		if [ "$q_priority" != "normal" ] || [ "$q_dl" -gt 0 ] || [ "$q_ul" -gt 0 ]; then
			case ", $rate_limited_elems," in
				*", $q_ip,"*) ;;
				*) rate_limited_elems="$(_cg_append_elem "$rate_limited_elems" "$q_ip")" ;;
			esac
		fi
	}
	local media_required=0 qos_enabled="0" qos_global_active="0" qos_hw_ul_coexist="0"
	if [ -f /etc/config/campusqos ] && [ "$(uci -q get campusqos.main.enabled 2>/dev/null || echo 0)" = "1" ]; then
		qos_enabled=1
		local q_gdl q_gul q_hw_en obligations item
		# Keep CPU handling even when the companion is preparing. Consume
		# only checked addresses, never raw nft fragments from the record.
		if obligations="$(ucode /lib/campusguard/ready.uc "$operation_id" "$generation" requirements)"; then
			for item in $obligations; do
				case "$item" in
					global|media) media_required=1 ;;
					*.*) cg_valid_ipv4 "$item" || return 1
						case ", $rate_limited_elems," in
							*", $item,"*) ;;
							*) rate_limited_elems="$(_cg_append_elem "$rate_limited_elems" "$item")" ;;
						esac ;;
				esac
			done
		else
			media_required=1
		fi
		q_gdl="$(uci -q get campusqos.main.dl_mbps 2>/dev/null || echo 0)"
		q_gul="$(uci -q get campusqos.main.ul_mbps 2>/dev/null || echo 0)"
		q_hw_en="$(uci -q get campusqos.main.nss_qdisc 2>/dev/null || echo 1)"
		if [ "$(uci -q get campusqos.main.autorate)" = "1" ]; then
			qos_global_active="1"
		elif ! cg_zero "$q_gdl"; then
			qos_global_active="1"
		elif ! cg_zero "$q_gul"; then
			if [ "$flow_offload_mode" = "selective_hw" ] && [ "$q_hw_en" = "1" ] && \
			   { [ -s /tmp/campus-qos/hw_shaper_active ] || cg_has_qca_ppe; }; then
				qos_hw_ul_coexist="1"
			else
				qos_global_active="1"
			fi
		fi
		config_load campusqos
		config_foreach _cg_collect_qos_client client
		config_load campusguard
	fi

	# Reload DHCP-learned client classifications if enabled
	if [ "$dhcp_classify" = "1" ] && [ -f "$CG_DHCP_DB" ]; then
		local sets
		sets="$(cg_dhcp_sets "$CG_DHCP_DB")" || return 1
		dhcp_pc_elems="${sets%|*}"
		dhcp_mb_elems="${sets#*|}"
	fi

	# nft JSON reports remaining whole seconds. Never turn an expired or
	# unparseable lease into a new 24-hour entry on a ruleset replacement.
	_cg_dump_nft_set_elems() {
		local raw
		raw="$(nft -j list set inet campusguard "$1" 2>/dev/null)" || return 1
		[ -n "$raw" ] || return 1
		printf '%s\n' "$raw" | ucode -e '
			import { stdin } from "fs";
			const raw = stdin.read("all");
			if (!raw) exit(1);
			let sep = "";
			for (let obj in json(raw).nftables) {
				for (let item in (obj.set?.elem ?? [])) {
					const ip = item.elem?.val;
					const ttl = item.elem?.expires;
					if (type(ttl) != "int" || ttl < 1 || type(ip) != "string" ||
					    !match(ip, /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/)) continue;
					printf("%s%s timeout %ds", sep, ip, ttl > 86400 ? 86400 : ttl);
					sep = ", ";
				}
			}'
	}
	local cur_game_ips="" cur_live_ips="" cur_pc_only_ips="" cur_mb_only_ips="" cur_drop_udp_ips=""

	# Collect existing LAN bridge ports & active WAN lower/netdevs for selective nftables flowtable
	# (MTK PPE & Qualcomm qca_ppe require physical/DSA ports rather than br-lan for flags offload).
	# Skip nftables flowtable when Qualcomm NSS ECM is handling selective_hw UA-only offload via
	# net.ecm.tcp_denied_ports, because kernel flowtables bypass ECM's netfilter classification hooks.
	local ft_devices="" ft_count=0 ft_active=0
	local ecm_selective_hw=0
	if [ "$flow_offload_mode" = "selective_hw" ] && [ "$ttl_enabled" != "1" ] && [ "$ipid_enabled" != "1" ] &&
	   [ "$dscp_zero" != 1 ] && [ "$qos_global_active" != 1 ] && [ -z "$rate_limited_elems" ]; then
		if [ -d /sys/module/ecm ]; then
			ecm_selective_hw=1
		fi
	fi
	if [ ! -d /sys/module/ecm ] && [ "$ecm_selective_hw" != "1" ] && { [ "$flow_offload_mode" = "selective_hw" ] || [ "$flow_offload_mode" = "selective_sw" ]; }; then
		_cg_add_ft_dev() {
			local d="$1"
			cg_valid_device "$d" || return 0
			[ -d "/sys/class/net/$d" ] || return 0
			case "$d" in
				lo|tun*|singtun*|utun*|Meta|wg*) return 0 ;;
			esac
			case ", $ft_devices," in
				*", \"$d\","*) return 0 ;;
			esac
			if [ -z "$ft_devices" ]; then
				ft_devices="\"$d\""
			else
				ft_devices="${ft_devices}, \"$d\""
			fi
			ft_count=$((ft_count + 1))
		}

		local br_member added_br=0
		if [ -d "/sys/class/net/${lan_dev}/brif" ]; then
			for br_member in "/sys/class/net/${lan_dev}/brif/"*; do
				[ -e "$br_member" ] || continue
				_cg_add_ft_dev "$(basename "$br_member")"
				added_br=1
			done
		fi
		[ "$added_br" -eq 0 ] && _cg_add_ft_dev "$lan_dev"

		_cg_add_wan_ft_dev() {
			local w_iface="$1" w_dev="$2" w_lower=""
			[ -n "$w_dev" ] || return 0
			case "$w_dev" in
				pppoe-*)
					w_lower="$(uci -q get "network.${w_iface}.device")"
					[ -n "$w_lower" ] && _cg_add_ft_dev "$w_lower"
					[ "$flow_offload_mode" = "selective_sw" ] && _cg_add_ft_dev "$w_dev"
					;;
				*)
					_cg_add_ft_dev "$w_dev"
					;;
			esac
		}
		_cg_add_wan_ft_dev "$wan_pc_iface" "$wan_pc_dev"
		[ "$mode" = "dual_split" ] && _cg_add_wan_ft_dev "$wan_mb_iface" "$wan_mb_dev"
		# Include all active CampusMWAN WAN & Multi-Dial macvlan devices (and their lower physical device)
		# so selective_sw / selective_hw flowtable seamlessly offloads multi-WAN established flows.
		if [ "$mwan_active" = "1" ] && [ -f /etc/config/campusmwan ]; then
			_cg_collect_mwan_ft() {
				local sec="$1" w_en w_dev w_iface
				config_get_bool w_en "$sec" enabled 1
				[ "$w_en" = "1" ] || return 0
				config_get w_dev "$sec" device ""
				if [ -z "$w_dev" ]; then
					config_get w_iface "$sec" interface "$sec"
					network_get_device w_dev "$w_iface"
					[ -n "$w_dev" ] || w_dev="$(uci -q get "network.${w_iface}.device")"
				fi
				cg_valid_device "$w_dev" || return 0
				_cg_add_ft_dev "$w_dev"
				local llink
				for llink in "/sys/class/net/${w_dev}/lower_"*; do
					[ -L "$llink" ] || continue
					_cg_add_ft_dev "$(basename "$(readlink -f "$llink")")"
				done
			}
			config_load campusmwan
			config_foreach _cg_collect_mwan_ft interface
			config_load campusguard
		fi
		[ "$ft_count" -ge 2 ] && [ "$per_packet_l3" = 0 ] && [ "$qos_global_active" != 1 ] && ft_active=1
	fi

	_cg_render_nft_ruleset() {
		local with_dyn="${1:-0}" use_ft="${2:-0}" use_hw_ft="${3:-0}"
		# A failed replacement rolls back the whole batch, retaining the live table.
		echo "add table inet campusguard"
		echo "delete table inet campusguard"
		echo "table inet campusguard {"

		# Provisioning a backend does not grant a path. Only admission.uc
		# may renew this one-element lease after a signed, live readback.
		if [ "$use_ft" = 1 ]; then
			echo "    set cg_admitted { type iface_index . iface_index . mark; flags timeout; size 1; }"
			echo "    flowtable cg_ft {"
			echo "        hook ingress priority filter;"
			echo "        devices = { $ft_devices };"
			[ "$use_hw_ft" = 1 ] && echo "        flags offload;"
			echo "    }"
		fi
		echo "    set portal_lease { type iface_index . ether_addr . ipv4_addr . ipv4_addr . inet_service; flags timeout; size 1; }"
		echo "    set dhcp_pc_ips {"
		echo "        type ipv4_addr; flags timeout;"
		[ -n "$dhcp_pc_elems" ] && echo "        elements = { $dhcp_pc_elems }"
		echo "    }"
		echo "    set dhcp_mb_ips {"
		echo "        type ipv4_addr; flags timeout;"
		[ -n "$dhcp_mb_elems" ] && echo "        elements = { $dhcp_mb_elems }"
		echo "    }"
		echo "    set manual_pc_ips {"
		echo "        type ipv4_addr"
		[ -n "$manual_pc_elems" ] && echo "        elements = { $manual_pc_elems }"
		echo "    }"
		echo "    set manual_mb_ips {"
		echo "        type ipv4_addr"
		[ -n "$manual_mb_elems" ] && echo "        elements = { $manual_mb_elems }"
		echo "    }"
		echo "    set banned_ips {"
		echo "        type ipv4_addr"
		[ -n "$banned_ip_elems" ] && echo "        elements = { $banned_ip_elems }"
		echo "    }"
		echo "    set banned_macs {"
		echo "        type ether_addr"
		[ -n "$banned_mac_elems" ] && echo "        elements = { $banned_mac_elems }"
		echo "    }"
		echo "    set rate_limited_ips {"
		echo "        type ipv4_addr"
		[ -n "$rate_limited_elems" ] && echo "        elements = { $rate_limited_elems }"
		echo "    }"
		echo "    set httpdns_bypass_ips {"
		echo "        type ipv4_addr"
		[ -n "$httpdns_bypass_elems" ] && echo "        elements = { $httpdns_bypass_elems }"
		echo "    }"
		# Dynamic dnsmasq nftset sets for DPI-style traffic classification (mirrors dpimark.ko)
		echo "    set game_cdn_ips {"
		echo "        type ipv4_addr"
		echo "        flags timeout"
		echo "        timeout 24h"
		[ "$with_dyn" = "1" ] && [ -n "$cur_game_ips" ] && echo "        elements = { $cur_game_ips }"
		echo "    }"
		echo "    set live_cdn_ips {"
		echo "        type ipv4_addr"
		echo "        flags timeout"
		echo "        timeout 24h"
		[ "$with_dyn" = "1" ] && [ -n "$cur_live_ips" ] && echo "        elements = { $cur_live_ips }"
		echo "    }"
		echo "    set pc_only_ips {"
		echo "        type ipv4_addr"
		echo "        flags timeout"
		echo "        timeout 24h"
		[ "$with_dyn" = "1" ] && [ -n "$cur_pc_only_ips" ] && echo "        elements = { $cur_pc_only_ips }"
		echo "    }"
		echo "    set mobile_only_ips {"
		echo "        type ipv4_addr"
		echo "        flags timeout"
		echo "        timeout 24h"
		[ "$with_dyn" = "1" ] && [ -n "$cur_mb_only_ips" ] && echo "        elements = { $cur_mb_only_ips }"
		echo "    }"
		echo "    set dpi_drop_udp_ips {"
		echo "        type ipv4_addr"
		echo "        flags timeout"
		echo "        timeout 24h"
		[ "$with_dyn" = "1" ] && [ -n "$cur_drop_udp_ips" ] && echo "        elements = { $cur_drop_udp_ips }"
		echo "    }"

		# 1. Early PREROUTING ban + classification (BEFORE routing & dstnat)
		# Prune empty ban rules on hot path; sets remain declared and reload populates rules when banned.
		if [ -n "$banned_ip_elems" ] || [ -n "$banned_mac_elems" ] || [ "$eff_dual" = "1" ]; then
			echo "    chain prerouting_classify {"
			echo "        type filter hook prerouting priority mangle - 10; policy accept;"
			[ -n "$banned_ip_elems" ] && echo "        iifname ${lan_in_expr} ip daddr != { ${lan_ip:-192.168.100.1}, 255.255.255.255 } ip saddr @banned_ips counter drop comment \"cg_ban\""
			if [ -n "$banned_mac_elems" ]; then
				echo "        iifname ${lan_in_expr} meta iiftype ether ip daddr != { ${lan_ip:-192.168.100.1}, 255.255.255.255 } ether saddr @banned_macs counter drop comment \"cg_ban\""
				echo "        iifname ${lan_in_expr} meta iiftype ether ip6 daddr != { fe80::/10, ff02::/16 } ether saddr @banned_macs counter drop comment \"cg_ban\""
			fi
			if [ "$eff_dual" = "1" ]; then
				echo "        jump route_owner"
				echo "    }"
				echo "    chain route_owner {"
				echo "        counter comment \"writer_$writer\""
				echo "        iifname != ${lan_in_expr} return"
				echo "        ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return"
				[ -n "$lan_net" ] && echo "        ip daddr $lan_net return"
				[ -n "$lan_ip" ] && echo "        ip daddr $lan_ip return"
				[ -n "$manual_pc_elems" ] && echo "        ct mark & 0xfc000000 == 0 ip saddr @manual_pc_ips ct mark set ct mark & 0x03ffffff | 0x10000000"
				[ -n "$manual_mb_elems" ] && echo "        ct mark & 0xfc000000 == 0 ip saddr @manual_mb_ips ct mark set ct mark & 0x03ffffff | 0x20000000"
				if [ "$dpi_split" = "1" ]; then
					echo "        ct mark & 0xfc000000 == 0 ip daddr @pc_only_ips ct mark set ct mark & 0x03ffffff | 0x10000000"
					echo "        ct mark & 0xfc000000 == 0 ip daddr @mobile_only_ips ct mark set ct mark & 0x03ffffff | 0x20000000"
				fi
				if [ "$dhcp_classify" = "1" ]; then
					echo "        ct mark & 0xfc000000 == 0 ip saddr @dhcp_pc_ips ct mark set ct mark & 0x03ffffff | 0x10000000"
					echo "        ct mark & 0xfc000000 == 0 ip saddr @dhcp_mb_ips ct mark set ct mark & 0x03ffffff | 0x20000000"
				fi
				echo "        ct mark & 0xfc000000 == 0 ip ttl <= $pc_ttl_thresh ct mark set ct mark & 0x03ffffff | 0x20000000"
				echo "        ct mark & 0xfc000000 == 0 ip ttl > $pc_ttl_thresh ct mark set ct mark & 0x03ffffff | 0x10000000"
				if [ "$ipv6_guard" = "0" ]; then
					echo "        ct mark & 0xfc000000 == 0 ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } ip6 hoplimit <= $pc_ttl_thresh ct mark set ct mark & 0x03ffffff | 0x20000000"
					echo "        ct mark & 0xfc000000 == 0 ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } ip6 hoplimit > $pc_ttl_thresh ct mark set ct mark & 0x03ffffff | 0x10000000"
				fi
				# nft 1.0.9 requires a constant right-hand operand.
				echo "        ct mark & 0xfc000000 == 0x10000000 meta mark set meta mark & 0x03ffffff | 0x10000000"
				echo "        ct mark & 0xfc000000 == 0x20000000 meta mark set meta mark & 0x03ffffff | 0x20000000"
			fi
			echo "    }"
		fi

		# 2. NAT PREROUTING: DNS & NTP hijack (no TCP proxy REDIRECT needed — UARF operates via NFQUEUE!)
		echo "    chain prerouting_nat {"
		echo "        type nat hook prerouting priority dstnat - 30; policy accept;"
		# Honor PortalRelay per-client bypass mark (set in campusauth_relay at filter dstnat - 40)
		if [ "$dns_hijack" = "1" ]; then
			echo "        iifname ${lan_in_expr} udp dport 53 redirect to :53"
		fi
		if [ "$ntp_hijack" = "1" ]; then
			echo "        iifname ${lan_in_expr} udp dport 123 counter redirect to :123"
		fi
		echo "    }"

		if [ "$ipv6_guard" = "0" ] && [ "$ipv6_nat66" = "1" ]; then
			echo "    chain postrouting_nat66 {"
			echo "        type nat hook postrouting priority srcnat; policy accept;"
			echo "        iifname ${lan_in_expr} oifname != ${non_wan_out} ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } counter masquerade comment \"cg_nat66\""
			echo "        ip6 saddr fc00::/7 oifname != ${non_wan_out} ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } counter masquerade comment \"cg_nat66_ula\""
			echo "    }"
		fi

		# Leave local TCP/53 available for RFC 7766 retries. Block only forwarding.

		# 4. FORWARD guard: Hot-path structured so 99% established packets short-circuit early
		echo "    chain forward_guard {"
		echo "        type filter hook forward priority filter - 5; policy accept;"
		if [ "$dispatch_ready" = 1 ] && [ "$uarf_active" = 1 ]; then
			echo "        counter comment \"cg_${operation_id}_${generation}\""
		fi
		if [ -n "$banned_ip_elems" ]; then
			echo "        iifname ${lan_in_expr} ip saddr @banned_ips counter drop comment \"cg_ban\""
			echo "        oifname ${lan_in_expr} ip daddr @banned_ips counter drop comment \"cg_ban\""
		fi
		if [ -n "$banned_mac_elems" ]; then
			echo "        iifname ${lan_in_expr} meta iiftype ether ether saddr @banned_macs counter drop comment \"cg_ban\""
		fi
		if [ -s "$rate_rules_file" ]; then
			cat "$rate_rules_file"
		fi
		# Live-streaming CDN mark is needed when CampusQoS global shaping is active or when
		# selective hardware flowtable feeds PPE/HQoS priority lanes (campusqos_hw 0:5).
		if [ "$dpi_split" = "1" ] && { [ "$media_required" = 1 ] || [ "$qos_global_active" = "1" ] || { [ "$use_ft" = "1" ] && [ "$use_hw_ft" = "1" ] && [ "$qos_enabled" = "1" ]; }; }; then
			echo "        oifname ${lan_in_expr} ip saddr @live_cdn_ips counter meta mark set meta mark | 0x01000000 comment \"cg_live_cdn\""
			echo "        iifname ${lan_in_expr} ip daddr @live_cdn_ips counter meta mark set meta mark | 0x01000000 comment \"cg_live_cdn\""
		fi
		_cg_emit_offload() {
			echo "    chain forward_offload {"
			echo "        type filter hook forward priority filter + 5; policy accept;"
			echo "        meta mark & 0x000fffff == 0x200cf return"
			# flow add can fall through even after counting. Partition
			# game, HTTPS, ordinary TCP and UDP before each counter.
			local ft_other="" ft_tcp="meta l4proto tcp "
			[ "$dpi_split" != 1 ] || ft_other="ip daddr != @game_cdn_ips "
			if [ "$per_packet_l3" = 0 ] && [ "$desync_reorder" = 0 ]; then
				ft_tcp="tcp dport != 443 "
			fi
			local ft_rl="" ft_bytes="" ft_tcp_cond=""
			[ -n "$rate_limited_elems" ] && ft_rl="ip saddr != @rate_limited_ips ip daddr != @rate_limited_ips "
			[ "$flow_offload_min_bytes" -gt 0 ] && ft_bytes="ct bytes > ${flow_offload_min_bytes} "
			if [ "$uarf_active" = "1" ] && { [ "$ua_enabled" = "1" ] || [ "$desync_reorder" = "1" ] || [ "$desync_inject" = "1" ]; }; then
				ft_tcp_cond="ct mark & 0x000fffff == 43 "
			fi
			local ft_base="meta iif . meta oif . ct mark & 0xfc000000 @cg_admitted ct direction original ct mark & 0x000fffff == 43 iifname \"$lan_dev\" oifname != ${non_wan_out} ip daddr != { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 255.255.255.255 } ${ft_rl}ct state established"
			[ "$dscp_zero" != 1 ] || ft_base="$ft_base ip dscp cs0"
			if [ "$eff_dual" = "1" ] && [ "$ttl_enabled" = "1" ]; then
				if [ "$dpi_split" = "1" ]; then
					echo "        ${ft_base} meta l4proto { tcp, udp } ip daddr @game_cdn_ips ct mark & 0xf0000000 == 0x10000000 ip ttl > ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
					echo "        ${ft_base} meta l4proto { tcp, udp } ip daddr @game_cdn_ips ct mark & 0xf0000000 == 0x20000000 ip ttl <= ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
				fi
				echo "        ${ft_base} ${ft_other}${ft_tcp}${ft_tcp_cond}${ft_bytes}ct mark & 0xf0000000 == 0x10000000 ip ttl > ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
				echo "        ${ft_base} ${ft_other}${ft_tcp}${ft_tcp_cond}${ft_bytes}ct mark & 0xf0000000 == 0x20000000 ip ttl <= ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
				if [ "$per_packet_l3" = "0" ] && [ "$desync_reorder" = "0" ]; then
					echo "        ${ft_base} ${ft_other}tcp dport 443 ${ft_bytes}ct mark & 0xf0000000 == 0x10000000 ip ttl > ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
					echo "        ${ft_base} ${ft_other}tcp dport 443 ${ft_bytes}ct mark & 0xf0000000 == 0x20000000 ip ttl <= ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
				fi
				if [ "$per_packet_l3" = "0" ]; then
					echo "        ${ft_base} ${ft_other}meta l4proto udp ${ft_bytes}ct mark & 0xf0000000 == 0x10000000 ip ttl > ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
					echo "        ${ft_base} ${ft_other}meta l4proto udp ${ft_bytes}ct mark & 0xf0000000 == 0x20000000 ip ttl <= ${pc_ttl_thresh} counter flow add @cg_ft comment \"cg_terminal\""
				fi
			else
				local ft_ttl=""
				if [ "$ttl_enabled" = "1" ]; then
					if [ "$mode" = "single_mb" ]; then
						ft_ttl="ip ttl <= ${pc_ttl_thresh} "
					else
						ft_ttl="ip ttl > ${pc_ttl_thresh} "
					fi
				fi
				if [ "$dpi_split" = "1" ]; then
					echo "        ${ft_base} meta l4proto { tcp, udp } ip daddr @game_cdn_ips ${ft_ttl}counter flow add @cg_ft comment \"cg_terminal\""
				fi
				echo "        ${ft_base} ${ft_other}${ft_tcp}${ft_tcp_cond}${ft_bytes}${ft_ttl}counter flow add @cg_ft comment \"cg_terminal\""
				if [ "$per_packet_l3" = "0" ] && [ "$desync_reorder" = "0" ]; then
					echo "        ${ft_base} ${ft_other}tcp dport 443 ${ft_bytes}${ft_ttl}counter flow add @cg_ft comment \"cg_terminal\""
				fi
				if [ "$per_packet_l3" = "0" ]; then
					echo "        ${ft_base} ${ft_other}meta l4proto udp ${ft_bytes}${ft_ttl}counter flow add @cg_ft comment \"cg_terminal\""
				fi
			fi
			echo "    }"
		}
		if [ "$dns_block_tcp53" = "1" ]; then
			echo "        iifname ${lan_in_expr} tcp dport 53 counter reject with tcp reset comment \"cg_dns_tcp\""
		fi
		# Hot-path short-circuit: 99%+ established TCP/UDP flows skip all new-connection guard rules below!
		echo "        meta l4proto { tcp, udp } ct state established accept"
		if [ "$block_quic" = "1" ]; then
			echo "        iifname ${lan_in_expr} udp dport 443 counter reject comment \"cg_quic\""
		fi
		if [ "$block_stun" = "1" ]; then
			echo "        iifname ${lan_in_expr} udp dport { 3478, 3479, 5349, 19302 } counter reject comment \"cg_stun\""
		fi
		if [ "$dpi_split" = "1" ]; then
			echo "        iifname ${lan_in_expr} meta l4proto udp ip daddr @dpi_drop_udp_ips counter drop comment \"cg_dpi_udp\""
		fi
		if [ "$block_httpdns" = "smart" ]; then
			# Smart layered mode (default):
			# 1) Block proprietary App HTTP-DNS SDK endpoints (Aliyun EMAS & Tencent HTTPDNS) on 80/443
			local app_httpdns_ips="{ 182.254.116.116, 182.254.116.117, 203.107.1.1, 203.107.1.33, 203.107.1.34 }"
			echo "        iifname ${lan_in_expr} ip saddr != @httpdns_bypass_ips tcp dport { 80, 443 } ip daddr ${app_httpdns_ips} counter reject with tcp reset comment \"cg_httpdns\""
			echo "        iifname ${lan_in_expr} ip saddr != @httpdns_bypass_ips udp dport 443 ip daddr ${app_httpdns_ips} counter reject comment \"cg_httpdns\""
			# 2) Block plaintext port-80 HTTP-DNS on public DNS IPs while ALLOWING standard encrypted DoH (443) & DoT/DoQ (853)
			#    so desktop/mobile proxy clients (Bettbox/Clash/Mihomo/Sing-Box) resolve domestic sites cleanly out-of-the-box.
			local plain_httpdns_ips="{ 1.12.12.12, 119.28.28.28, 119.29.29.29, 120.53.53.53, 180.76.76.200, 223.5.5.5, 223.6.6.6 }"
			echo "        iifname ${lan_in_expr} ip saddr != @httpdns_bypass_ips tcp dport 80 ip daddr ${plain_httpdns_ips} counter reject with tcp reset comment \"cg_httpdns\""
		elif [ "$block_httpdns" = "strict" ]; then
			# Strict mode: also reject all client DoT/DoQ (853) and direct-IP public DoH (443) unless client is in @httpdns_bypass_ips
			echo "        iifname ${lan_in_expr} ip saddr != @httpdns_bypass_ips tcp dport 853 counter reject with tcp reset comment \"cg_dns_tcp\""
			echo "        iifname ${lan_in_expr} ip saddr != @httpdns_bypass_ips udp dport 853 counter reject comment \"cg_dns_tcp\""
			local httpdns_ips="{ 1.0.0.1, 1.1.1.1, 1.12.12.12, 8.8.4.4, 8.8.8.8, 9.9.9.9, 119.28.28.28, 119.29.29.29, 120.53.53.53, 180.76.76.200, 182.254.116.116, 182.254.116.117, 203.107.1.1, 203.107.1.33, 203.107.1.34, 223.5.5.5, 223.6.6.6 }"
			echo "        iifname ${lan_in_expr} ip saddr != @httpdns_bypass_ips tcp dport { 80, 443 } ip daddr ${httpdns_ips} counter reject with tcp reset comment \"cg_httpdns\""
			echo "        iifname ${lan_in_expr} ip saddr != @httpdns_bypass_ips udp dport 443 ip daddr ${httpdns_ips} counter reject comment \"cg_httpdns\""
			if [ "$ipv6_guard" = "0" ]; then
				local httpdns_ip6s="{ 2001:4860:4860::8888, 2001:4860:4860::8844, 2606:4700:4700::1111, 2606:4700:4700::1001, 2620:fe::fe, 2400:3200::1, 2400:3200:baba::1, 2402:4e00::, 240c::6666 }"
				echo "        iifname ${lan_in_expr} tcp dport { 80, 443 } ip6 daddr ${httpdns_ip6s} counter reject with tcp reset comment \"cg_httpdns\""
				echo "        iifname ${lan_in_expr} udp dport 443 ip6 daddr ${httpdns_ip6s} counter reject with icmpv6 type admin-prohibited comment \"cg_httpdns\""
			fi
		fi
		if [ "$ipv6_guard" = "1" ]; then
			echo "        iifname ${lan_in_expr} meta nfproto ipv6 counter reject with icmpv6 type admin-prohibited comment \"cg_ipv6\""
		fi
		if [ "$icmp_filter" = "1" ]; then
			echo "        oifname != ${non_wan_out} icmp type destination-unreachable icmp code frag-needed accept"
			echo "        oifname != ${non_wan_out} icmp type { destination-unreachable, redirect } counter drop comment \"cg_icmp\""
			[ "$ipv6_guard" = "0" ] && echo "        oifname != ${non_wan_out} icmpv6 type { nd-redirect, destination-unreachable } counter drop comment \"cg_icmp6\""
		fi
		if [ "$icmp_drop_low_ttl" = "1" ]; then
			echo "        iifname ${lan_in_expr} icmp type echo-request ip ttl < 70 counter drop comment \"cg_icmp\""
		fi
		echo "    }"

		# Admission runs after fw4's forward chain at priority zero.
		if [ "$use_ft" = 1 ] && [ "$per_packet_l3" = "0" ] && [ "$qos_global_active" != 1 ]; then
			_cg_emit_offload
		fi

		# 5. OUTPUT guard: suppress router ICMP redirect/unreachable leaks & router-originated STUN probes
		echo "    chain output_guard {"
		echo "        type filter hook output priority filter - 5; policy accept;"
		if [ "$ipv6_guard" = 1 ]; then
			echo "        oifname != ${non_wan_out} ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff02::/16 } counter reject with icmpv6 type admin-prohibited comment \"cg_ipv6_out\""
		fi
		if [ "$block_stun" = "1" ]; then
			echo "        oifname != ${non_wan_out} udp dport { 3478, 3479, 5349, 19302 } counter reject comment \"cg_stun\""
		fi
		if [ "$icmp_filter" = "1" ]; then
			echo "        oifname != ${non_wan_out} icmp type destination-unreachable icmp code frag-needed accept"
			echo "        oifname != ${non_wan_out} icmp type { destination-unreachable, redirect } drop"
			[ "$ipv6_guard" = "0" ] && echo "        oifname != ${non_wan_out} icmpv6 type nd-redirect drop"
		fi
		echo "    }"

		# 5.5 POSTROUTING UARF NFQUEUE dispatch (priority mangle - 5, BEFORE postrouting_mangle TTL/DSCP)
		local need_nfq=0
		if [ "$syn_nfq" = "1" ] || [ "$ua_enabled" = "1" ] || [ "$per_packet_l3" = "1" ] || [ "$desync_reorder" = "1" ] || [ "$desync_inject" = "1" ]; then
			need_nfq=1
		fi
		if [ "$uarf_active" = "1" ] && [ "$need_nfq" = "1" ]; then
			echo "    chain postrouting_uarf {"
			echo "        type filter hook postrouting priority mangle - 5; policy accept;"
			# ABI v3 nominates only an original, option-free IPv4 ACK.
			if [ "$dispatch_ready:${cg_abi_v3:-0}" = 1:1 ] && cg_uarf_ebpf_attached "$lan_dev" "$mode"; then
				echo "        iifname \"$lan_dev\" oifname != $non_wan_out meta l4proto tcp ct direction original meta mark & 0x000fffff == 0x2002e ip hdrlength 5 ip length 40 ip frag-off & 0xbfff == 0 @th,96,8 0x50 tcp flags == ack meta mark set meta mark & 0xfff00000 counter return comment \"cg_ebpf_fast\""
			fi
			echo "        meta mark & 0x000fffff { 0x2002c, 0x2002d, 0x2002e } meta mark set meta mark & 0xfff00000"
			echo "        meta iif . ether saddr . ip saddr . ip daddr . tcp dport @portal_lease counter return"
			# Hot-path Rule #1: exit WAN->LAN download traffic (80%+ of packets) immediately when desync_inject/homeproxy off
			if [ "$desync_inject" = "0" ] && [ "$homeproxy_en" = "0" ]; then
				echo "        iifname != ${lan_in_expr} return"
			fi
			# 0x200cf (desync_inject fake low-TTL packets): bypass NFQUEUE AND keep 0x200cf intact
			echo "        meta mark & 0x000fffff == 0x200cf counter return comment \"cg_desync_bypass\""
			# 0x200ce (desync_reorder real split TCP halves): skip NFQUEUE re-entry, clear 0x200ce, continue to postrouting_mangle.
			[ "$desync_reorder" = "1" ] && echo "        meta mark & 0x000fffff == 0x200ce meta mark set meta mark & 0xfff00000 counter return comment \"cg_desync_bypass\""
			if [ "$desync_inject" = "1" ]; then
				echo "        ct direction reply iifname ${non_wan_out} return"
				echo "        ct direction reply ip saddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15 } return"
				echo "        ct direction reply ip6 saddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return"
				if [ "$mode" = "dual_split" ] && [ -n "$wan_mb_dev" ]; then
					echo "        oifname ${lan_in_expr} iifname \"$wan_mb_dev\" fib saddr type != local fib daddr type != local meta l4proto tcp ct direction reply tcp flags & (syn | ack) == (syn | ack) tcp sport != 22 counter ${mb_q_expr}"
				fi
				echo "        oifname ${lan_in_expr} fib saddr type != local fib daddr type != local meta l4proto tcp ct direction reply tcp flags & (syn | ack) == (syn | ack) tcp sport != 22 counter ${pc_q_expr}"
			fi
			if [ "$homeproxy_en" = "1" ]; then
				echo "        iifname != ${lan_in_expr} meta mark & 0x000000ff != 0x64 return"
			elif [ "$desync_inject" = "1" ]; then
				echo "        iifname != ${lan_in_expr} return"
			fi
			# Heat-sorted hot exits BEFORE large private CIDR sets (saves 9-CIDR + 4-CIDR interval lookups on 95%+ TCP):
			[ "$per_packet_l3" = "0" ] && echo "        iifname \"$lan_dev\" meta l4proto tcp ct direction original ct mark & 0x000fffff == 43 counter return comment \"cg_non_http\""
			if [ "$per_packet_l3" = "0" ] && [ "$desync_reorder" = "0" ]; then
				echo "        iifname \"$lan_dev\" meta l4proto tcp tcp dport { 443, 2099, 5222, 5223, 8393-8400 } tcp flags & (syn | ack) != syn counter return comment \"cg_enc_bypass\""
			fi
			echo "        oifname ${non_wan_out} return"
			echo "        tcp dport 22 return"
			echo "        ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 255.255.255.255 } return"
			echo "        ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return"
			if [ "$dpi_split" = "1" ]; then
				echo "        ip daddr @game_cdn_ips counter return comment \"cg_game_cdn\""
			fi
			if [ "$per_packet_l3" = "0" ] && [ "$pppoe_srv_en" = "1" ]; then
				echo "        iifname \"ppp*\"${ppp_exclude} meta l4proto udp ct direction original counter ${pc_q_expr} comment \"cg_nfq_pc\""
			fi
			if [ "$mode" = "dual_split" ]; then
				# Match actual egress WAN device (oifname) so failover_policy='fallback' traffic exiting WAN1 gets rewritten to PC UA (never leaking Android UA onto Windows WAN1)
				if [ -n "$wan_mb_dev" ]; then
					[ "$per_packet_l3" = "1" ] && echo "        meta l4proto udp ct direction original oifname \"$wan_mb_dev\" counter ${mb_q_expr} comment \"cg_nfq_mb\""
					[ "$per_packet_l3" = "1" ] && echo "        meta l4proto udp ct direction original counter ${pc_q_expr} comment \"cg_nfq_pc\""
					echo "        meta l4proto tcp ct direction original oifname \"$wan_mb_dev\" counter ${mb_q_expr} comment \"cg_nfq_mb\""
					echo "        meta l4proto tcp ct direction original counter ${pc_q_expr} comment \"cg_nfq_pc\""
				else
					[ "$per_packet_l3" = "1" ] && echo "        meta l4proto udp ct direction original counter ${pc_q_expr} comment \"cg_nfq_pc\""
					echo "        meta l4proto tcp ct direction original counter ${pc_q_expr} comment \"cg_nfq_pc\""
				fi
			else
				[ "$per_packet_l3" = "1" ] && echo "        meta l4proto udp ct direction original counter ${pc_q_expr} comment \"cg_nfq_pc\""
				echo "        meta l4proto tcp ct direction original counter ${pc_q_expr} comment \"cg_nfq_pc\""
			fi
			echo "    }"
		fi

		# 6. POSTROUTING mangle: DSCP zeroing & per-WAN IPv4 TTL / IPv6 Hop Limit normalization
		# Match routed hardware TTL only for a signed, terminal IPv4 path.
		# An idle PPE table never changes CPU-only traffic.
		local pc_wire_ttl=128 mb_wire_ttl=64
		echo "    chain postrouting_mangle {"
		echo "        type filter hook postrouting priority mangle; policy accept;"
		echo "        oifname ${non_wan_out} return"
		echo "        meta mark & 0x000fffff == 0x200cf meta mark set meta mark & 0xfff00000 return"
		if [ "$dscp_zero" = "1" ]; then
			# Guard with `!= cs0` so 99% of packets already at DSCP=0 skip payload write & L3 checksum recompute!
			echo "        ip dscp != cs0 counter ip dscp set cs0 comment \"cg_dscp\""
			[ "$ipv6_guard" = "0" ] && echo "        ip6 dscp != cs0 counter ip6 dscp set cs0 comment \"cg_dscp\""
		fi
		if [ "$ttl_enabled" = "1" ]; then
			local ttl_cond="" hop_cond=""
			if [ "$tracert" = "1" ]; then
				ttl_cond="ip ttl > 32 ip ttl < 250 "
				hop_cond="ip6 hoplimit > 4 ip6 hoplimit < 250 "
			fi
			if [ "$use_ft:$use_hw_ft" = 1:1 ] && [ "$mode" != dual_split ]; then
				local routed_ttl="$ttl_value"
				[ "$mode:$routed_ttl" != single_mb:128 ] || routed_ttl=64
				case "$routed_ttl" in
					128|64)
						echo "        meta iif . meta oif . ct mark & 0xfc000000 @cg_admitted ct direction original ct mark & 0x000fffff == 43 ${ttl_cond}counter ip ttl set $((routed_ttl - 1)) return"
						;;
				esac
			fi
			if [ "$mode" = "dual_split" ]; then
				if [ -n "$wan_pc_dev" ]; then
					echo "        oifname \"$wan_pc_dev\" ip ttl != ${pc_wire_ttl} ${ttl_cond}counter ip ttl set ${pc_wire_ttl} comment \"cg_ttl\""
					[ "$ipv6_guard" = "0" ] && echo "        oifname \"$wan_pc_dev\" ip6 hoplimit != ${pc_wire_ttl} ${hop_cond}counter ip6 hoplimit set ${pc_wire_ttl} comment \"cg_ttl\""
				fi
				if [ -n "$wan_mb_dev" ]; then
					echo "        oifname \"$wan_mb_dev\" ip ttl != ${mb_wire_ttl} ${ttl_cond}counter ip ttl set ${mb_wire_ttl} comment \"cg_ttl\""
					[ "$ipv6_guard" = "0" ] && echo "        oifname \"$wan_mb_dev\" ip6 hoplimit != ${mb_wire_ttl} ${hop_cond}counter ip6 hoplimit set ${mb_wire_ttl} comment \"cg_ttl\""
				fi
			else
				local eff_ttl="$ttl_value"
				[ "$mode" = "single_mb" ] && [ "$eff_ttl" = "128" ] && eff_ttl="64"
				echo "        ip ttl != $eff_ttl ${ttl_cond}counter ip ttl set $eff_ttl comment \"cg_ttl\""
				[ "$ipv6_guard" = "0" ] && echo "        ip6 hoplimit != $eff_ttl ${hop_cond}counter ip6 hoplimit set $eff_ttl comment \"cg_ttl\""
			fi
		fi
		echo "    }"

		echo "}"
	}

	_cg_emit_nft_ruleset() {
		if [ "$pppoe_srv_en" != 1 ]; then
			_cg_render_nft_ruleset "$@"
			return $?
		fi
		# Expand LAN matches into separate bridge and PPP rules. For negated
		# matches, WAN PPP devices must match even though they start with ppp.
		_cg_render_nft_ruleset "$@" > "$spec_tmp.ppp" || return 1
		awk -v lan="$lan_dev" -v wan="$ppp_wan" '
			BEGIN { n=split(wan,w," ") }
			function expand(rule, dir,neg,token,base,i,line,ppp) {
				if (!match(rule, /[io]ifname (!= )?@cg_(lan|nonwan)/)) { print rule; return }
				dir=substr(rule,RSTART,7)
				neg=substr(rule,RSTART+8,2)=="!="
				token=substr(rule,RSTART,RLENGTH)
				base="\"" lan "\""
				if (token ~ /nonwan/) base="{ \"lo\", " base ", \"singtun*\", \"tun*\", \"utun*\", \"wg*\", \"Meta\" }"
				if (neg) {
					for (i=1;i<=n;i++) {
						line=rule
						sub(token,dir " \"" w[i] "\"",line)
						expand(line)
					}
					sub(token,dir " != " base " " dir " != \"ppp*\"",rule)
				} else {
					line=rule
					sub(token,dir " " base,line)
					expand(line)
					ppp=dir " \"ppp*\""
					for (i=1;i<=n;i++) ppp=ppp " " dir " != \"" w[i] "\""
					sub(token,ppp,rule)
				}
				expand(rule)
			}
			{expand($0)}' < "$spec_tmp.ppp"
	}

	local spec_tmp="/tmp/campusguard/rules.spec.tmp"
	trap 'rm -f "$spec_tmp" "$spec_tmp.ppp"' EXIT
	local want_hw=0
	[ "$ft_active" = 1 ] && [ "$flow_offload_mode" = "selective_hw" ] && want_hw=1
	local eff_ft="$ft_active" eff_hw="$want_hw"
	_cg_save_offload() {
		local effective=none reason=strict
		case "$flow_offload_mode" in
			0|passthrough)
				effective=none
				reason=strict
				;;
			strict)
				effective=none
				case "$auto_reason" in
					auto_strict_mtk_wed|auto_strict_ecm) reason="$auto_reason" ;;
					*) reason=strict ;;
				esac
				;;
			selective_hw|selective_sw)
				if [ "$ecm_selective_hw" = 1 ]; then
					effective=none
					reason=auto_strict_ecm
				elif [ "$eff_ft" = 1 ] && [ "$eff_hw" = 1 ]; then
					effective=selective_hw
					if [ "$qos_hw_ul_coexist" = 1 ]; then
						reason=hw_flowtable_qos
					else
						reason=hw_flowtable
					fi
				elif [ "$eff_ft" = 1 ]; then
					effective=selective_sw
					if [ "$flow_offload_mode" = "selective_hw" ]; then
						reason=hw_unsupported_fallback_sw
					else
						reason=sw_flowtable
					fi
				elif [ "$ft_active" = 1 ]; then
					reason=flowtable_load_failed
				elif [ "$qos_global_active" = 1 ]; then
					reason=blocked_qos_global
				elif [ "$per_packet_l3" != 0 ]; then
					reason=blocked_per_packet_l3
				elif [ "$ft_count" -lt 2 ]; then
					reason=blocked_insufficient_devices
				else
					reason=disabled
				fi
				;;
		esac
		# This file selects the companion QoS backend, not board qualification.
		printf '%s\n' "$effective" > /tmp/campusguard/effective_offload || return 1
		printf '%s\n' "$reason" > /tmp/campusguard/offload_reason
	}
	_cg_emit_nft_ruleset 0 "$ft_active" "$want_hw" > "$spec_tmp" || return 1

	if nft list table inet campusguard >/dev/null 2>&1; then
		cur_game_ips="$(_cg_dump_nft_set_elems game_cdn_ips)" || return 1
		cur_live_ips="$(_cg_dump_nft_set_elems live_cdn_ips)" || return 1
		cur_pc_only_ips="$(_cg_dump_nft_set_elems pc_only_ips)" || return 1
		cur_mb_only_ips="$(_cg_dump_nft_set_elems mobile_only_ips)" || return 1
		cur_drop_udp_ips="$(_cg_dump_nft_set_elems dpi_drop_udp_ips)" || return 1
	fi
	_cg_emit_nft_ruleset 1 "$ft_active" "$want_hw" > "$CG_NFT_FILE" || return 1

	local load_ok=0
	if nft -c -f "$CG_NFT_FILE" && nft -f "$CG_NFT_FILE" 2>/dev/null; then
		load_ok=1
	elif [ "$ft_active" = "1" ] && [ "$flow_offload_mode" = "selective_hw" ]; then
		# Driver/NIC does not support HW flags offload (e.g., virtual NIC): fall back to SW flowtable
		logger -t campusguard "HW flowtable unsupported on $ft_devices, reverting to software"
		eff_hw=0
		# Without PPE the upload cap requires CPU shaping.
		if [ "$qos_hw_ul_coexist" = 1 ]; then
			eff_ft=0
			qos_global_active=1
			ft_active=0
		fi
		_cg_emit_nft_ruleset 1 "$eff_ft" 0 > "$CG_NFT_FILE" || return 1
		if nft -c -f "$CG_NFT_FILE" && nft -f "$CG_NFT_FILE" 2>/dev/null; then
			load_ok=1
		else
			logger -t campusguard "SW flowtable load failed; loading core anti-detection ruleset without flowtable (restoring strict TTL)"
			eff_ft=0
			_cg_emit_nft_ruleset 1 0 0 > "$CG_NFT_FILE" || return 1
			nft -c -f "$CG_NFT_FILE" && nft -f "$CG_NFT_FILE" && load_ok=1
		fi
	elif [ "$ft_active" = "1" ]; then
		logger -t campusguard "Flowtable load failed; loading core anti-detection ruleset without flowtable (restoring strict TTL)"
		eff_ft=0
		_cg_emit_nft_ruleset 1 0 0 > "$CG_NFT_FILE" || return 1
		nft -c -f "$CG_NFT_FILE" && nft -f "$CG_NFT_FILE" && load_ok=1
	else
		nft -c -f "$CG_NFT_FILE" && nft -f "$CG_NFT_FILE" && load_ok=1
	fi

	if [ "$load_ok" = "1" ]; then
		_cg_emit_nft_ruleset 0 "$eff_ft" "$eff_hw" > "$spec_tmp" || return 1
		nft list chain inet campusguard forward_guard >/dev/null &&
			mv -f "$spec_tmp" "$CG_NFT_SPEC" && _cg_save_offload || return 1
	else
		rm -f "$spec_tmp"
		return 1
	fi
	local media_action=revoke
	if [ "$dpi_split:$pppoe_srv_en" = 1:0 ] && { [ "$media_required" = 1 ] ||
	   [ "$qos_global_active" = 1 ] || [ "$eff_hw:$qos_enabled" = 1:1 ]; }; then
		media_action=refresh
	fi
	ucode /lib/campusguard/media_mirror.uc "$media_action" "$lan_dev" locked ||
		logger -t campusguard "Media evidence unavailable, lease will expire"
	if [ "$dispatch_ready" = 1 ] && [ "$uarf_active" = 1 ]; then
		ucode /lib/campusguard/ready.uc "$operation_id" "$generation" locked || return 1
	fi
)
