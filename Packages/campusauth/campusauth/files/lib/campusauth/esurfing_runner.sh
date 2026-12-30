#!/bin/sh
# SPDX-License-Identifier: MIT
# Clean-Room China Telecom ESurfing (Yunnan adial_yn & Hubei FeiYoung) WISPr Portal & PPPoE Runner
# Zero heavy dependencies (POSIX sh + curl); runs identically on x86_64 & ARM routers.

. /lib/functions.sh
. /lib/functions/network.sh
. /lib/campusauth/common.sh

ONCE=0
OVERRIDE_IFACE=""
while [ $# -gt 0 ]; do
	case "$1" in
		--once) ONCE=1 ;;
		--iface) shift; OVERRIDE_IFACE="${1:-}" ;;
	esac
	shift
done

umask 077
ca_init_runtime || exit 1
LOG="/tmp/campusauth/esurfing.log"
GUID_FILE="/etc/campusauth/esurfing.guid"

log_msg() {
	printf '%s [esurfing] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG"
	ca_trim_log "$LOG"
}

ensure_guid() {
	if [ ! -f "$GUID_FILE" ]; then
		mkdir -p "$(dirname "$GUID_FILE")"
		if [ -r /proc/sys/kernel/random/uuid ]; then
			cat /proc/sys/kernel/random/uuid > "$GUID_FILE"
		else
			printf 'cg-%s\n' "$(date +%s)" > "$GUID_FILE"
		fi
	fi
	cat "$GUID_FILE"
}

extract_xml_tag() {
	local tag="$1"
	local file="$2"
	tr -d '\r\n' < "$file" |
		sed -n "s|.*<${tag}[[:space:]]*>[[:space:]]*\([^<]*\)</${tag}[[:space:]]*>.*|\1|p" |
		sed "s/[[:space:]]*$//; s/&lt;/</g; s/&gt;/>/g; s/&quot;/\"/g; s/&apos;/'/g; s/&amp;/\\&/g"
}

config_load campusauth
config_get profile esurfing profile "hubei_mac"
config_get iface esurfing iface "wan"
[ -n "$OVERRIDE_IFACE" ] && iface="$OVERRIDE_IFACE"
case "$iface" in ''|*[!A-Za-z0-9_-]*) exit 1 ;; esac
username="$(ca_credential esurfing username)" || exit 1
password="$(ca_credential esurfing password)" || exit 1
config_get probe_url esurfing probe_url "http://connect.rom.miui.com/generate_204"
[ -n "${ESURFING_OVERRIDE_PROFILE:-}" ] && profile="$ESURFING_OVERRIDE_PROFILE"
[ -n "${ESURFING_OVERRIDE_USER:-}" ] && username="$ESURFING_OVERRIDE_USER"
[ -n "${ESURFING_OVERRIDE_PASS:-}" ] && password="$ESURFING_OVERRIDE_PASS"
[ -n "${ESURFING_OVERRIDE_PROBE_URL:-}" ] && probe_url="$ESURFING_OVERRIDE_PROBE_URL"
config_get interval esurfing check_interval "60"
config_get_bool auto_reconnect esurfing auto_reconnect 1

[ "$interval" -ge 10 ] 2>/dev/null || interval=60
[ -n "$username" ] || { log_msg "ERROR: username is empty"; exit 1; }

do_wispr_login() {
	local guid ua post_user
	guid="$(ensure_guid)"
	case "$profile" in
		yunnan_web)
			ua="ChinaNetClient/1.1.3815 (B6EA; Windows 10)"
			post_user="!^B6EA${username}"
			;;
		hubei_android)
			ua="ChinaNetClient/Android (Adcm0)"
			post_user="!^Adcm0${username}"
			;;
		generic_wispr)
			ua="${ESURFING_OVERRIDE_UA:-Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36}"
			post_user="${username}"
			;;
		hubei_mac|*)
			ua="ChinaNetClient/1.0.2667 (Mswx; OSX10.16.0)"
			post_user="!^Mswx0${username}"
			;;
	esac

	local hdr="/tmp/campusauth/esurfing_hdr.$$"
	local body="/tmp/campusauth/esurfing_body.$$"
	local resp="/tmp/campusauth/esurfing_resp.$$"
	local wan_dev=""
	network_flush_cache
	network_get_device wan_dev "$iface"
	if [ -z "$wan_dev" ]; then
		log_msg "Interface ${iface} has no active L3 device yet; skipping cycle"
		return 1
	fi
	ca_valid_http_url "$probe_url" || { log_msg "ERROR: invalid probe_url"; return 1; }
	local code
	: > "$hdr"
	: > "$body"
	: > "$resp"
	code="$(curl -q --noproxy "*" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$wan_dev" -D "$hdr" -o "$body" -w '%{http_code}' -A "$ua" --max-time 8 -- "$probe_url" 2>/dev/null)" || {
		log_msg "Probe transfer failed"
		rm -f "$hdr" "$body" "$resp"
		return 1
	}
	[ -n "$code" ] || code="000"

	if [ "$code" = "204" ]; then
		log_msg "Online (HTTP 204)"
		rm -f "$hdr" "$body" "$resp"
		return 0
	fi

	local loc="" approved
	case "$code" in
		301|302|303|307|308)
			loc="$(grep -i '^Location:' "$hdr" | head -n 1 | sed 's/^[^:]*:[[:space:]]*//; s/\r$//')"
			;;
	esac

	# Fetch portal XML if redirected
	if [ -n "$loc" ] && ca_valid_http_url "$loc"; then
		log_msg "Portal redirect detected (${code})"
		: > "$body"
		approved="$(uci -q get campusauth.esurfing.approved_origin)"
		[ -n "$approved" ] || { CA_RESULT=invalid_config; return 1; }
		case "$loc" in "$approved"/*) ;; *) CA_RESULT=invalid_config; return 1 ;; esac
		ca_private_curl "$loc" -4 -fs --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$wan_dev" -o "$body" -A "$ua" --max-time 8 2>/dev/null || {
			rm -f "$hdr" "$body" "$resp"
			return 1
		}
	fi

	local login_url
	login_url="$(extract_xml_tag "LoginURL" "$body")"
	if [ -z "$login_url" ]; then
		if ca_sentinel "$code" "$body" "$(uci -q get campusauth.watchdog.sentinel)"; then return 0; fi
		log_msg "No WISPr LoginURL found in response (HTTP ${code})"
		rm -f "$hdr" "$body" "$resp"
		return 1
	fi
	if ! ca_valid_http_url "$login_url"; then
		log_msg "ERROR: rejected non-HTTP(S) LoginURL from portal XML"
		rm -f "$hdr" "$body" "$resp"
		return 1
	fi

	approved="$(uci -q get campusauth.esurfing.approved_origin)"
	[ -n "$approved" ] || { CA_RESULT=invalid_config; return 1; }
	case "$login_url" in "$approved"/*) ;; *) CA_RESULT=invalid_config; return 1 ;; esac
	CA_SUBMITTED=true
	log_msg "Posting WISPr login (${profile}, dev=${wan_dev:-auto})"
	# URL-encode and pass form fields via stdin (--data-binary @-) so password never appears in /proc/<pid>/cmdline.
	local post_body
	post_body="$(_u="$post_user" _p="$password" _s="$probe_url" _g="$guid" LC_ALL=C awk '
	function enc(s,   i,n,c,o) {
		o = ""; n = length(s)
		for (i = 1; i <= n; i++) {
			c = substr(s, i, 1)
			if (c ~ /^[A-Za-z0-9._~-]$/) o = o c
			else o = o sprintf("%%%02X", ord[c])
		}
		return o
	}
	BEGIN {
		for (i = 1; i <= 255; i++) ord[sprintf("%c", i)] = i
		printf "UserName=%s&Password=%s&button=Login&FNAME=0&OriginatingServer=%s&nkcguid=%s",
			enc(ENVIRON["_u"]), enc(ENVIRON["_p"]), enc(ENVIRON["_s"]), enc(ENVIRON["_g"])
	}')" || return 1
	: > "$resp" || return 1
	printf '%s' "$post_body" | ca_private_curl "$login_url" -4 -fs --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$wan_dev" -o "$resp" -A "$ua" --max-time 10 \
		--data-binary @- 2>/dev/null || {
		rm -f "$hdr" "$body" "$resp"
		return 1
	}
	post_body=""

	local rcode rmsg logoff_url ok=1
	rcode="$(extract_xml_tag "ResponseCode" "$resp")"
	rmsg="$(extract_xml_tag "ReplyMessage" "$resp")"
	logoff_url="$(extract_xml_tag "LogoffURL" "$resp")"
	[ -n "$logoff_url" ] && ca_valid_http_url "$logoff_url" && printf '%s\n' "$logoff_url" > /tmp/campusauth/esurfing_logoff_url
	case "$rcode" in 100) CA_RESULT=rejected ;; 102) CA_RESULT=expired ;; esac

	if [ "$rcode" = "50" ] || { [ -z "$rcode" ] && printf '%s' "$rmsg" | grep -qiE 'success|login.*ok|已登录'; }; then
		ok=0
	fi
	rm -f "$hdr" "$body" "$resp"
	return "$ok"
}

park_procd_daemon() {
	[ "$ONCE" = "1" ] && exit 0
	trap 'exit 0' INT TERM
	while true; do
		sleep 3600 &
		wait $! || true
	done
}

# Handle Yunnan PPPoE prefix mode (adial_yn_pppoe equivalent)
if [ "$profile" = "yunnan_pppoe" ]; then
	prefixed_user="!^B6EA${username}"
	if [ "$(uci -q get "network.${iface}.proto")" != "pppoe" ] || \
	   [ "$(uci -q get "network.${iface}.username")" != "$prefixed_user" ] || \
	   [ "$(uci -q get "network.${iface}.password")" != "$password" ] || \
	   ! ca_iface_ipv4 "$iface" pppoe >/dev/null; then
		ESURFING_PASS="$password" /usr/bin/campus-switch-pppoe "$iface" "$prefixed_user" "" "pppoe" 20 || exit 1
		log_msg "Applied Yunnan ESurfing PPPoE prefix (!^B6EA) to ${iface}"
	fi
	park_procd_daemon
fi

# Handle Yunnan DHCP -> WISPr Auth -> PPPoE switch flow (switch_dhcp + switch_pppoe equivalent)
if [ "$profile" = "yunnan_dhcp_pppoe" ]; then
	log_msg "Starting Yunnan DHCP->Auth->PPPoE flow on ${iface}"
	uci -q get "network.${iface}" >/dev/null || exit 1
	restore_batch="$(
		for key in proto username password; do
			if value="$(uci -q get "network.${iface}.${key}")"; then
				printf 'set network.%s.%s=%s\n' "$iface" "$key" "$(ca_uci_sq "$value")"
			else
				printf 'delete network.%s.%s\n' "$iface" "$key"
			fi
		done
	)" || exit 1
	profile="yunnan_web"
	prefixed_user="!^B6EA${username}"
	if /usr/bin/campus-switch-dhcp "$iface" 20 &&
	   ca_attempt esurfing "$iface" "$probe_url" do_wispr_login &&
	   ESURFING_PASS="$password" /usr/bin/campus-switch-pppoe "$iface" "$prefixed_user" "" "pppoe" 25; then
		unset restore_batch
	else
		log_msg "Yunnan flow failed; restoring ${iface}"
		if printf '%s\n' "$restore_batch" | uci -q batch && uci commit network; then
			/etc/init.d/network reload || log_msg "WARN: network reload failed during rollback"
			ifup "$iface" || log_msg "ERROR: rollback ifup failed for ${iface}"
		else
			log_msg "ERROR: rollback failed for ${iface}"
		fi
		exit 1
	fi
	park_procd_daemon
fi

if [ "$ONCE" = "1" ]; then
	ca_attempt esurfing "$iface" "$probe_url" do_wispr_login
	exit $?
fi

while true; do
	ca_attempt esurfing "$iface" "$probe_url" do_wispr_login || true
	[ "$auto_reconnect" = "1" ] || break
	sleep "$interval"
done
