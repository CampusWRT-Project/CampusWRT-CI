#!/bin/sh
# SPDX-License-Identifier: MIT
# OpenWrt netifd protocol handler for Campus NetKeeper / ShanXun PPPoE

[ -x /usr/sbin/pppd ] || exit 0

[ -n "$INCLUDE_ONLY" ] || {
	. /lib/functions.sh
	. /lib/functions/network.sh
	. ../netifd-proto.sh
	init_proto "$@"
}

# Use one ABI for both modules, including in the install and VM checks.
netkeeper_plugins() {
	local dir version
	version="$(/usr/sbin/pppd --version 2>&1 | awk '$1 == "pppd" && $2 == "version" { print $3; exit }')"
	for dir in /usr/lib/pppd/*; do
		[ -z "$version" ] || [ "${dir##*/}" = "$version" ] || continue
		[ -f "$dir/campus_netkeeper.so" ] || continue
		nk_pppoe="$dir/pppoe.so"
		[ -f "$nk_pppoe" ] || nk_pppoe="$dir/rp-pppoe.so"
		[ -f "$nk_pppoe" ] || continue
		nk_plugin="$dir/campus_netkeeper.so"
		return 0
	done
	return 1
}

proto_netkeeper_init_config() {
	proto_config_add_string username
	proto_config_add_string password
	proto_config_add_string nk_province
	proto_config_add_string nk_radius
	proto_config_add_string nk_prefix
	proto_config_add_string auth_proto
	proto_config_add_boolean wait_8021x
	proto_config_add_string keepalive
	proto_config_add_int mtu
	proto_config_add_string ac
	proto_config_add_string service
	proto_config_add_string host_uniq
	proto_config_add_string pppd_options
	proto_config_add_boolean ipv6
	lasterror=1
}

proto_netkeeper_setup() {
	local config="$1"
	local iface="$2"
	case "$config" in ''|*[!A-Za-z0-9_-]*) return 1 ;; esac

	local nk_pppoe nk_plugin
	netkeeper_plugins || {
		proto_notify_error "$config" MISSING_PLUGIN
		return 1
	}

	local username password nk_province nk_radius nk_prefix auth_proto wait_8021x keepalive mtu ac service host_uniq pppd_options ipv6
	json_get_vars username password nk_province nk_radius nk_prefix auth_proto wait_8021x keepalive mtu ac service host_uniq pppd_options ipv6

	[ -n "$nk_province" ] || nk_province="chongqing"
	[ -n "$mtu" ] || mtu="1492"
	[ -n "$keepalive" ] || keepalive="5 30"

	local lcp_failure="${keepalive%%[, ]*}"
	local lcp_interval="${keepalive##*[, ]}"
	case "$lcp_failure" in ''|*[!0-9]*) lcp_failure="5" ;; esac
	[ "$lcp_failure" -lt 1 ] && lcp_failure="5"
	[ "$lcp_interval" != "$keepalive" ] || lcp_interval="30"
	case "$lcp_interval" in ''|*[!0-9]*) lcp_interval="30" ;; esac
	case "$mtu" in ''|*[!0-9]*) mtu="1492" ;; esac

	local extra_auth=""
	case "$auth_proto" in
		pap)  extra_auth="refuse-eap refuse-chap refuse-mschap refuse-mschap-v2" ;;
		chap) extra_auth="refuse-pap refuse-eap" ;;
		*)    extra_auth="" ;;
	esac

	# Optional cascade wait for 802.1X (MentoHUST/MiniEAP) authentication completion
	if [ "${wait_8021x:-0}" = "1" ]; then
		local waited=0
		while [ ! -f /tmp/campusauth/8021x_ok ] && [ "$waited" -lt 60 ]; do
			sleep 1
			waited=$((waited + 1))
		done
	fi

	# Store password in a 0600 tmpfs file rather than passing cleartext on pppd CLI argv
	local passfile="/var/run/campus-nk-${config}.pass" tmp
	tmp="$(mktemp "${passfile}.XXXXXX")" || return 1
	if ! printf '%s\n' "$password" > "$tmp" || ! mv -f "$tmp" "$passfile"; then
		rm -f "$tmp"
		return 1
	fi

	# Strip dangerous pppd command/plugin directives from user-supplied pppd_options
	local safe_pppd_opts="" opt="" skip_next=0
	# Split the list on whitespace only. Never expand it against the working tree.
	local restore_glob=0
	case "$-" in *f*) ;; *) set -f; restore_glob=1 ;; esac
	for opt in $pppd_options; do
		if [ "$skip_next" = "1" ]; then
			skip_next=0
			continue
		fi
		case "$opt" in
			pty|connect|disconnect|init|welcome|plugin|call|file|logfile|record|nk_passfile|ip-pre-up-script|ip-up-script|ip-down-script|ipv6-pre-up-script|ipv6-up-script|ipv6-down-script|auth-up-script|auth-down-script|auth-fail-script)
				skip_next=1
				continue
				;;
			*=*|*[!A-Za-z0-9._:+-]*)
				continue
				;;
		esac
		safe_pppd_opts="${safe_pppd_opts}${safe_pppd_opts:+ }${opt}"
	done

	[ "$restore_glob" = 0 ] || set +f
	local ipv6_opt=""
	[ "$ipv6" = 1 ] && ipv6_opt="+ipv6"
	# Split only the filtered option tokens. The filter rejects globs and whitespace.
	# shellcheck disable=SC2086
	proto_run_command "$config" /usr/sbin/pppd \
		nodetach ipparam "$config" \
		ifname "pppoe-$config" \
		lcp-echo-interval "$lcp_interval" lcp-echo-failure "$lcp_failure" lcp-echo-adaptive \
		nodefaultroute usepeerdns persist maxfail 0 \
		$ipv6_opt \
		user "$username" \
		ip-up-script /lib/netifd/ppp-up \
		ip-down-script /lib/netifd/ppp-down \
		mtu "$mtu" mru "$mtu" \
		noauth noaccomp nopcomp nocrtscts \
		plugin "$nk_pppoe" \
		${ac:+rp_pppoe_ac "$ac"} \
		${service:+rp_pppoe_service "$service"} \
		${host_uniq:+host-uniq "$host_uniq"} \
		"nic-$iface" \
		plugin "$nk_plugin" \
		nk_province "$nk_province" \
		nk_rawuser "$username" \
		nk_passfile "$passfile" \
		${nk_radius:+nk_radius "$nk_radius"} \
		${nk_prefix:+nk_prefix "$nk_prefix"} \
		$extra_auth $safe_pppd_opts
}

proto_netkeeper_teardown() {
	case "$1" in ''|*[!A-Za-z0-9_-]*) return 1 ;; esac
	rm -f "/var/run/campus-nk-${1}.pass"
	proto_kill_command "$1"
}

[ -n "$INCLUDE_ONLY" ] || {
	netkeeper_plugins && add_protocol netkeeper
}
