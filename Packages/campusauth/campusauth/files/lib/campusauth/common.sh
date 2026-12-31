#!/bin/sh
# SPDX-License-Identifier: MIT
# Shared runtime helpers for CampusAuth (0700 tmpfs directory & in-place O_APPEND log rotation)

ca_init_runtime() {
	# A directory created by another user remains theirs even after chmod.
	mkdir -m 0700 /tmp/campusauth 2>/dev/null && return 0
	if [ -L /tmp/campusauth ] || [ ! -d /tmp/campusauth ] ||
	   ! LC_ALL=C ls -nd /tmp/campusauth | awk '$3 == 0 && $1 !~ /^.....w|^........w/ { ok=1 } END { exit !ok }'; then
		echo "Unsafe CampusAuth runtime directory" >&2
		exit 1
	fi
	chmod 700 /tmp/campusauth || exit 1
}

ca_sanitize_line() {
	printf '%s' "$1" | tr -d '\r\n'
}

ca_uci_sq() {
	printf "'%s'" "$(printf '%s' "$1" | tr -d '\r\n' | sed "s/'/'\\\\''/g")"
}

ca_valid_ipv4() {
	local ip="$1" o o1 o2 o3 o4
	case "$ip" in
		*[!0-9.]*|""|.*|*.|*..*) return 1 ;;
	esac
	IFS='.' read -r o1 o2 o3 o4 <<EOF
$ip
EOF
	[ -n "$o1" ] && [ -n "$o2" ] && [ -n "$o3" ] && [ -n "$o4" ] || return 1
	case "${ip#*.}" in
		*.*.*.*) return 1 ;;
	esac
	for o in "$o1" "$o2" "$o3" "$o4"; do
		case "$o" in
			""|0[0-9]*|????*) return 1 ;;
		esac
		[ "$o" -ge 0 ] 2>/dev/null && [ "$o" -le 255 ] 2>/dev/null || return 1
	done
	return 0
}

# Take protocol, link state and lease from the same netifd snapshot.
ca_iface_ipv4() {
	local status ip
	status="$(ubus call "network.interface.$1" status 2>/dev/null)" || return 1
	[ "$(printf '%s' "$status" | jsonfilter -e '@.up')" = true ] || return 1
	[ "$(printf '%s' "$status" | jsonfilter -e '@.proto')" = "$2" ] || return 1
	ip="$(printf '%s' "$status" | jsonfilter -e '@["ipv4-address"][0].address')"
	ca_valid_ipv4 "$ip" && [ "$ip" != 0.0.0.0 ] || return 1
	printf '%s\n' "$ip"
}

ca_switch_iface() {
	local iface="$1" proto="$2" timeout="$3" i=0 up ip
	[ "$(uci -q get "network.$iface.proto")" = "$proto" ] || return 1
	# Require an observed down edge. A new lease may reuse the previous IP.
	ifdown "$iface" >/dev/null 2>&1 || return 1
	while [ "$i" -lt "$timeout" ]; do
		up="$(ubus call "network.interface.$iface" status 2>/dev/null | jsonfilter -e '@.up')"
		[ "$up" = false ] && break
		sleep 1
		i=$((i + 1))
	done
	[ "$up" = false ] || return 1
	ubus call network reload >/dev/null 2>&1 || return 1
	ifup "$iface" >/dev/null 2>&1 || return 1
	while [ "$i" -lt "$timeout" ]; do
		if ip="$(ca_iface_ipv4 "$iface" "$proto")"; then
			printf '%s\n' "$ip" > /tmp/campusauth/wanip || return 1
			log_msg "Interface $iface switched to $proto and obtained IP $ip"
			return 0
		fi
		sleep 1
		i=$((i + 1))
	done
	return 1
}

ca_valid_http_url() {
	local u="$1"
	case "$u" in
		http://*|https://*) ;;
		*) return 1 ;;
	esac
	case "$u" in
		*[[:space:][:cntrl:]]*|*'"'*|*"'"*|*'\'*|*'<'*|*'>'*) return 1 ;;
	esac
	return 0
}

ca_json_esc() {
	printf '%s' "$1" | tr -d '\000-\010\013-\037' |
		sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' |
		awk 'NR > 1 {printf "\\n"} {printf "%s", $0}'
}

# Truncate log in-place without unlinking the inode so long-running C daemons
# holding fd 1/2 with O_APPEND (>>) immediately release tmpfs RAM on 128/256MB routers.
ca_trim_log() {
	local logf="$1"
	local max_bytes="${2:-65536}"
	[ -f "$logf" ] || return 0
	local sz
	sz="$(wc -c < "$logf" 2>/dev/null || echo 0)"
	if [ "${sz:-0}" -gt "$max_bytes" ]; then
		local tmp
		tmp="$(mktemp "${logf}.trim.XXXXXX")" || return 1
		tail -c "$((max_bytes / 2))" "$logf" > "$tmp" && cat "$tmp" > "$logf"
		rm -f "$tmp"
	fi
}

ca_start_log_trimmer() {
	local logf="$1"
	local owner_pid="$$"
	(
		trap 'exit 0' INT TERM
		while sleep 15; do
			kill -0 "$owner_pid" 2>/dev/null || exit 0
			[ -f "$logf" ] || continue
			ca_trim_log "$logf" 65536
		done
	) &
	CA_TRIM_PID=$!
}

# Portal URLs and notification destinations have different trust boundaries.
ca_webhook_destination() {
	local url="$1" provider="$2" authority host kind=public
	ca_valid_http_url "$url" || return 1
	case "$url" in https://*/*) ;; *) return 1 ;; esac
	authority="${url#https://}"
	authority="${authority%%/*}"
	host="${authority%:443}"
	case "$host" in ''|-*|*..*|*[!A-Za-z0-9.-]*) return 1 ;; esac
	case "$provider:$host" in
		serverchan:sctapi.ftqq.com|pushplus:www.pushplus.plus|telegram:api.telegram.org|feishu:open.feishu.cn|dingtalk:oapi.dingtalk.com) ;;
		custom:*)
			[ "$host" = "$(uci -q get campusauth.notify.allowed_host)" ] || return 1
			if [ "$(uci -q get campusauth.notify.local_relay)" = 1 ]; then kind=local; fi ;;
		*) return 1 ;;
	esac
	CA_PIN="$(ucode /lib/campusauth/destination.uc "$kind" "$host")" || return 1
	ca_valid_ipv4 "$CA_PIN" || return 1
	CA_RESOLVE="$host:443:$CA_PIN"
}

ca_credential() {
	local store="/etc/campusauth/local/$1.json"
	if [ -f "$store" ]; then
		[ ! -L "$store" ] && [ "$(stat -c %u:%a "$store")" = 0:600 ] || return 1
		jsonfilter -i "$store" -e "@.$2"
	else
		# Legacy values stay readable until explicitly replaced.
		uci -q get "campusauth.$1.$2" || :
	fi
}

ca_sentinel() {
	case "$1" in
		204) [ ! -s "$2" ] ;;
		200) [ -n "$3" ] && [ "${#3}" -le 64 ] && printf %s "$3" | cmp -s - "$2" ;;
		*) return 1 ;;
	esac
}

ca_probe() (
	umask 077
	local body code expected="$3"
	case "$2" in
		*msftconnecttest*) expected='Microsoft Connect Test' ;;
		*msftncsi*) expected='Microsoft NCSI' ;;
	esac
	ca_valid_http_url "$2" && [ -n "$1" ] || exit 1
	body="$(mktemp /tmp/campusauth/probe.XXXXXX)" || exit 1
	trap 'rm -f "$body"' EXIT
	code="$(curl -q --noproxy '*' --interface "$1" --max-redirs 0 --max-filesize 64 -4 -s \
		--max-time 5 -o "$body" -w '%{http_code}' -- "$2")" || exit 1
	case "$2" in
		*generate_204*) [ "$code" = 204 ] || exit 1 ;;
		*msftconnecttest*|*msftncsi*) [ "$code" = 200 ] || exit 1 ;;
	esac
	ca_sentinel "$code" "$body" "$expected"
)

ca_now_ms() {
	awk -F '[. ]' 'NR==1 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9][0-9]$/ {
		printf "%.0f\n", $1*1000+$2*10; ok=1
	} END {exit !ok}' /proc/uptime
}

ca_attempt_begin() {
	umask 077
	CA_ADAPTER="$1"
	case "$CA_ADAPTER" in portal|srun|esurfing|drcom|netkeeper|atclient) ;; *) return 1 ;; esac
	case "$2" in ''|*[!a-zA-Z0-9_-]*) return 1 ;; esac
	network_flush_cache
	CA_DEV=""
	network_get_device CA_DEV "$2" || return 1
	read -r CA_EPOCH < "/sys/class/net/$CA_DEV/ifindex" || return 1
	CA_SLOT="/tmp/campusauth/recovery-$CA_EPOCH"
	exec 6>"/var/lock/campuswrt-recovery-$CA_EPOCH.lock"
	flock -n 6 || return 1
	CA_STARTED="$(ca_now_ms)" || return 1
	CA_NOW=$((CA_STARTED/1000))
	CA_OPERATION="$(ucode /lib/campusauth/receipt.uc begin)" || return 1
	if [ -s "$CA_SLOT" ] && read -r retry < "$CA_SLOT" && [ "$CA_NOW" -lt "$retry" ]; then
		flock -u 6
		return 1
	fi
	CA_ID="$(tr -d '-' </proc/sys/kernel/random/uuid)" || return 1
	CA_SUBMITTED=false
	CA_RESULT=unavailable
	# Reserve before submission. A crash must not trigger an immediate retry.
	printf '%s\n' "$((CA_NOW+30))" > "$CA_SLOT.new" && mv "$CA_SLOT.new" "$CA_SLOT"
}

ca_attempt_finish() {
	local result="$1" now retry=30 record dir=/tmp/campusauth
	case "$result" in
		confirmed) retry=0 ;;
		expired|invalid_config|rejected) retry=300 ;;
		unknown_after_submit) retry=120 ;;
		unavailable|timeout|superseded) ;;
		*) return 1 ;;
	esac
	[ -n "$CA_ID" ] || return 1
	[ "$(cat "/sys/class/net/$CA_DEV/ifindex" 2>/dev/null)" = "$CA_EPOCH" ] || result=superseded
	now="$(ca_now_ms)" || return 1
	record="$(printf '{"v":1,"attempt_id":"%s","link_epoch":%s,"adapter":"%s","stage":"terminal","submitted":%s,"outcome":"%s","reason":"%s","retry_after_s":%s,"completed_mono_ms":%s,"started_mono_ms":%s,%s}' \
		"$CA_ID" "$CA_EPOCH" "$CA_ADAPTER" "$CA_SUBMITTED" "$result" "$result" "$retry" "$now" "$CA_STARTED" "$CA_OPERATION")"
	printf '%s\n' "$((now/1000+retry))" > "$CA_SLOT.new" && mv "$CA_SLOT.new" "$CA_SLOT" || return 1
	(
		exec 5>/var/lock/campusauth-ledger.lock
		flock -w 2 5 || exit 1
		{ [ ! -s "$dir/attempts.jsonl" ] || tail -n 31 "$dir/attempts.jsonl"; printf '%s\n' "$record"; } > "$dir/attempts.new" &&
			mv "$dir/attempts.new" "$dir/attempts.jsonl" || exit 1
		printf '%s\n' "$record" > "$dir/attempt.json.new" && mv "$dir/attempt.json.new" "$dir/attempt.json" || exit 1
		ucode /lib/campusauth/receipt.uc
	) || return 1
	CA_ID=""
	flock -u 6
	[ "$result" = confirmed ]
}

ca_attempt() (
	local kind="$1" link="$2" probe="$3" fn="$4" status
	ca_attempt_begin "$kind" "$link" || exit 1
	"$fn"
	status=$?
	if [ "$CA_SUBMITTED" = true ]; then
		if [ "$CA_RESULT" != rejected ] && [ "$CA_RESULT" != expired ] && ca_probe "$CA_DEV" "$probe" "$(uci -q get campusauth.watchdog.sentinel)"; then
			CA_RESULT=confirmed
		elif [ "$CA_RESULT" != rejected ] && [ "$CA_RESULT" != expired ]; then
			CA_RESULT=unknown_after_submit
		fi
	elif [ "$status" = 0 ]; then
		CA_RESULT=confirmed
	fi
	ca_attempt_finish "$CA_RESULT"
)

ca_private_curl() (
	umask 077
	local cfg url="$1"
	shift
	ca_valid_http_url "$url" || exit 1
	cfg="$(mktemp /tmp/campusauth/login.XXXXXX)" || exit 1
	trap 'rm -f "$cfg"' EXIT
	printf 'url = "%s"\n' "$url" > "$cfg" || exit 1
	curl -q -K "$cfg" --noproxy '*' --max-redirs 0 "$@"
)
