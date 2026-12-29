#!/bin/sh
# SPDX-License-Identifier: MIT
# Managed rp-pppoe-server & rp-pppoe-relay Helper for CampusAuth

. /lib/functions.sh
. /lib/functions/network.sh
. /lib/campusauth/common.sh

MODE="${1:-server}"
ca_init_runtime
mkdir -p /etc/ppp

ensure_ppp_in_lan_zone() {
	local i=0 name devs
	while name="$(uci -q get "firewall.@zone[$i].name")"; do
		if [ "$name" = "lan" ]; then
			devs="$(uci -q get "firewall.@zone[$i].device" || true)"
			case " $devs " in
				*" ppp+ "*) return 0 ;;
			esac
			uci add_list "firewall.@zone[$i].device=ppp+"
			uci commit firewall
			/etc/init.d/firewall reload >/dev/null 2>&1 || true
			return 0
		fi
		i=$((i + 1))
	done
}

escape_ppp_secret() {
	printf '%s\n' "$1" | tr -d '\r\n' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

sync_pppoe_server_conf() (
	umask 077
	tmp="$(mktemp -d /tmp/campusauth/ppp.XXXXXX)" || exit 1
	trap 'rm -rf "$tmp"' EXIT
	local dns1="$1" dns2="$2" user="$3" pass="$4"
	ca_valid_ipv4 "$dns1" || dns1="223.5.5.5"
	ca_valid_ipv4 "$dns2" || dns2="119.29.29.29"
	local auth_opt="noauth"
	[ -n "$user" ] && auth_opt="require-pap"
	local opts="/etc/ppp/pppoe-server-options"
	cat > "$tmp/options" <<EOF || exit 1
${auth_opt}
lcp-echo-interval 10
lcp-echo-failure 2
ms-dns ${dns1}
ms-dns ${dns2}
noipdefault
noipx
nodefaultroute
noproxyarp
noktune
netmask 255.255.255.255
logfile /tmp/campusauth/pppoe-server.log
EOF
	cmp -s "$tmp/options" "$opts" || mv -f "$tmp/options" "$opts" || exit 1

	for sec in /etc/ppp/pap-secrets /etc/ppp/chap-secrets; do
		: > "$tmp/secrets" || exit 1
		if [ -f "$sec" ]; then
			sed '/# campusauth-pppoesrv/d' "$sec" > "$tmp/secrets" || exit 1
		fi
		if [ -n "$user" ]; then
			local u_esc p_esc
			u_esc="$(escape_ppp_secret "$user")"
			p_esc="$(escape_ppp_secret "$pass")"
			printf '"%s" * "%s" * # campusauth-pppoesrv\n' "$u_esc" "$p_esc" >> "$tmp/secrets" || exit 1
		fi
		cmp -s "$tmp/secrets" "$sec" || mv -f "$tmp/secrets" "$sec" || exit 1
	done
)

resolve_ifname() {
	local val="$1" dev=""
	network_flush_cache
	network_get_device dev "$val"
	[ -n "$dev" ] && echo "$dev" || echo "$val"
}

config_load campusauth

case "$MODE" in
	server)
		config_get iface pppoe_srv interface "lan"
		config_get ac_name pppoe_srv ac_name "CampusWRT"
		config_get svc_name pppoe_srv service_name ""
		config_get local_ip pppoe_srv local_ip "10.99.0.1"
		config_get remote_ip pppoe_srv remote_ip "10.99.0.10"
		config_get max_sess pppoe_srv max_sessions "32"
		config_get dns1 pppoe_srv dns1 "223.5.5.5"
		config_get dns2 pppoe_srv dns2 "119.29.29.29"
		config_get pap_user pppoe_srv pap_user ""
		config_get pap_pass pppoe_srv pap_pass ""

		ca_valid_ipv4 "$local_ip" || local_ip="10.99.0.1"
		ca_valid_ipv4 "$remote_ip" || remote_ip="10.99.0.10"
		ca_valid_ipv4 "$dns1" || dns1="223.5.5.5"
		ca_valid_ipv4 "$dns2" || dns2="119.29.29.29"
		case "$max_sess" in ''|*[!0-9]*) max_sess=32 ;; esac
		sync_pppoe_server_conf "$dns1" "$dns2" "$pap_user" "$pap_pass" || exit 1
		ensure_ppp_in_lan_zone
		[ -x /etc/init.d/campusguard ] && /etc/init.d/campusguard reload >/dev/null 2>&1 &
		ca_start_log_trimmer "/tmp/campusauth/pppoe-server.log"
		dev="$(resolve_ifname "$iface")"
		set -- -F -I "$dev" -C "$ac_name" -L "$local_ip" -R "$remote_ip" -N "$max_sess" -O /etc/ppp/pppoe-server-options
		[ -n "$svc_name" ] && set -- "$@" -S "$svc_name"
		exec pppoe-server "$@"
		;;
	relay)
		config_get srv_iface pppoe_relay server_iface "wan"
		config_get cli_iface pppoe_relay client_iface "lan"
		config_get max_sess pppoe_relay max_sessions "64"
		config_get timeout pppoe_relay timeout "60"
		case "$max_sess" in ''|*[!0-9]*) max_sess=64 ;; esac
		case "$timeout" in ''|*[!0-9]*) timeout=60 ;; esac

		srv_dev="$(resolve_ifname "$srv_iface")"
		cli_dev="$(resolve_ifname "$cli_iface")"
		exec pppoe-relay -F -S "$srv_dev" -C "$cli_dev" -n "$max_sess" -i "$timeout"
		;;
	*)
		echo "Usage: pppoe_tools.sh {server|relay}"
		exit 1
		;;
esac
