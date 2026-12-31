#!/bin/sh
# SPDX-License-Identifier: MIT
# MentoHUST 802.1X Runner (Primary + Secondary Cascade + Auto-Reauth)

. /lib/functions.sh
. /lib/functions/network.sh
. /lib/campusauth/common.sh

ROLE="${1:-primary}"
ca_init_runtime
LOG="/tmp/campusauth/mentohust-${ROLE}.log"
CONF="/tmp/campusauth/mentohust-${ROLE}.conf"

log_msg() {
	printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$ROLE" "$1" >> "$LOG"
	ca_trim_log "$LOG"
}

MH_PID=""
cleanup() {
	[ -n "${MH_PID:-}" ] && kill "$MH_PID" 2>/dev/null || true
	[ -n "${CA_TRIM_PID:-}" ] && kill "$CA_TRIM_PID" 2>/dev/null || true
	rm -f "$CONF"
	[ "$ROLE" = "primary" ] && rm -f /tmp/campusauth/8021x_ok
}
ca_start_log_trimmer "$LOG"
trap 'cleanup; exit 0' INT TERM
trap 'cleanup' EXIT

config_load campusauth
if [ "$ROLE" = "secondary" ]; then
	config_get username mentohust username2 ""
	config_get password mentohust password2 ""
	config_get iface mentohust iface2 "wan_mb"
	config_get start_mode mentohust start_mode2 "0"
	config_get dhcp_mode mentohust dhcp_mode2 "0"
else
	username="$(ca_credential mentohust username)" || exit 1
	password="$(ca_credential mentohust password)" || exit 1
	config_get iface mentohust iface "wan"
	config_get start_mode mentohust start_mode "0"
	config_get dhcp_mode mentohust dhcp_mode "0"
fi

config_get ip mentohust ip "0.0.0.0"
config_get mask mentohust mask "0.0.0.0"
config_get gateway mentohust gateway "0.0.0.0"
config_get dns mentohust dns "0.0.0.0"
config_get ping_host mentohust ping_host "0.0.0.0"
config_get timeout mentohust timeout "8"
config_get echo_interval mentohust echo_interval "30"
config_get restart_wait mentohust restart_wait "15"
config_get max_fail mentohust max_fail "0"
config_get version mentohust version "0.00"
config_get data_dir mentohust data_dir "/etc/mentohust/"

username="$(ca_sanitize_line "$username")"
password="$(ca_sanitize_line "$password")"
data_dir="$(ca_sanitize_line "$data_dir")"
version="$(ca_sanitize_line "$version")"
ca_valid_ipv4 "$ip" || ip="0.0.0.0"
ca_valid_ipv4 "$mask" || mask="0.0.0.0"
ca_valid_ipv4 "$gateway" || gateway="0.0.0.0"
ca_valid_ipv4 "$dns" || dns="0.0.0.0"
ca_valid_ipv4 "$ping_host" || ping_host="0.0.0.0"
case "$timeout" in ''|*[!0-9]*) timeout="8" ;; esac
case "$echo_interval" in ''|*[!0-9]*) echo_interval="30" ;; esac
case "$restart_wait" in ''|*[!0-9]*) restart_wait="15" ;; esac
case "$max_fail" in ''|*[!0-9]*) max_fail="0" ;; esac
case "$start_mode" in ''|*[!0-9]*) start_mode="0" ;; esac
case "$dhcp_mode" in ''|*[!0-9]*) dhcp_mode="0" ;; esac
case "$iface" in
	''|*[!A-Za-z0-9_.-]*) iface="wan" ;;
esac
[ -n "$username" ] || { log_msg "ERROR: username is empty"; exit 1; }

if [ "$ROLE" = "secondary" ]; then
	log_msg "Waiting for primary 802.1X authentication..."
	waited=0
	while [ ! -f /tmp/campusauth/8021x_ok ] && [ "$waited" -lt 60 ]; do
		sleep 1
		waited=$((waited + 1))
	done
fi

while true; do
	network_flush_cache
	nic=""
	network_get_physdev nic "$iface"
	[ -n "$nic" ] || network_get_device nic "$iface"
	[ -n "$nic" ] || nic="$(uci -q get "network.${iface}.device")"
	if [ -z "$nic" ] || [ ! -e "/sys/class/net/$nic" ]; then
		log_msg "Waiting for interface ${iface}..."
		sleep 2
		continue
	fi

	(
		umask 077
		cat > "$CONF" <<EOF
[MentoHUST]
Username=${username}
Password=${password}
Nic=${nic}
IP=${ip}
Mask=${mask}
Gateway=${gateway}
DNS=${dns}
PingHost=${ping_host}
Timeout=${timeout}
EchoInterval=${echo_interval}
RestartWait=${restart_wait}
MaxFail=${max_fail}
StartMode=${start_mode}
DhcpMode=${dhcp_mode}
DaemonMode=0
ShowNotify=0
Version=${version}
DataFile=${data_dir}
dhcpscript=/usr/bin/renewip ${iface}
EOF
	)

	log_lines=0
	[ -f "$LOG" ] && log_lines="$(wc -l < "$LOG" 2>/dev/null || echo 0)"
	log_msg "Starting mentohust on ${nic} (iface=${iface}, dhcp_mode=${dhcp_mode}, start_mode=${start_mode})"
	mentohust -C"$CONF" >> "$LOG" 2>&1 &
	MH_PID=$!
	if [ "$ROLE" = "primary" ]; then
		(
			waited_ok=0
			while [ "$waited_ok" -lt 20 ]; do
				kill -0 "$MH_PID" 2>/dev/null || exit 0
				if tail -n "+$((log_lines + 1))" "$LOG" 2>/dev/null | grep -qiE '认证成功|发送心跳包|keep.*alive|authenticated|online'; then
					# Local startup hint only. This cannot attest a managed attempt.
					touch /tmp/campusauth/8021x_ok
					exit 0
				fi
				sleep 1
				waited_ok=$((waited_ok + 1))
			done
		) &
	fi
	wait "$MH_PID" || true
	MH_PID=""
	[ "$ROLE" = "primary" ] && rm -f /tmp/campusauth/8021x_ok
	log_msg "mentohust exited; retrying in 10s..."
	sleep 10
done
