#!/bin/sh
# SPDX-License-Identifier: MIT
# Open-Source Pluggable Campus WebLogin Engine (Single & Dual-WAN Interface-Bound)
# Supports 7 presets + custom shell scripts + {{USER}}/{{PASS}}/{{WAN_IP}}/{{WAN_MAC}}/{{REDIRECT_URL}}/{{QUERY}}
# Usage: weblogin_runner.sh [primary|secondary] [--once]

. /lib/functions.sh
. /lib/functions/network.sh
. /lib/campusauth/common.sh

ROLE="primary"
ONCE=0
MD_ENV=""
while [ $# -gt 0 ]; do
	case "$1" in
		secondary) ROLE="secondary" ;;
		primary)   ROLE="primary" ;;
		--once)    ONCE=1 ;;
		--md-env)
			[ "$#" -ge 2 ] || exit 1
			shift
			MD_ENV="${1:-}"
			ROLE="multidial"
			;;
	esac
	shift
done

ca_init_runtime
if [ "$ROLE" = "secondary" ]; then
	LOG="/tmp/campusauth/weblogin-secondary.log"
	TAG="weblogin2"
else
	LOG="/tmp/campusauth/weblogin.log"
	TAG="weblogin"
fi

log_msg() {
	printf '%s [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$TAG" "$1" >> "$LOG"
	ca_trim_log "$LOG"
}

config_load campusauth
config_get preset weblogin preset "generic_get"
config_get iface weblogin iface "wan"
username="$(ca_credential weblogin username)" || exit 1
password="$(ca_credential weblogin password)" || exit 1
config_get login_url weblogin login_url ""
config_get srun_ac_id weblogin srun_ac_id "1"
config_get post_data weblogin post_data ""
config_get ua weblogin user_agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
config_get extra_headers weblogin extra_headers ""
case "$extra_headers" in
	*"$(printf '\r')"*|*'
'*) log_msg "ERROR: extra_headers contains a line break"; exit 1 ;;
esac
WL_TMP="$(mktemp -d /tmp/campusauth/wl.XXXXXX)" || exit 1
trap 'rm -rf "$WL_TMP"' EXIT
sleep_pid=""
trap '[ -z "$sleep_pid" ] || kill "$sleep_pid" 2>/dev/null; exit 0' INT TERM
config_get check_url weblogin check_url "http://connect.rom.miui.com/generate_204"
config_get interval weblogin check_interval "60"
config_get custom_script weblogin custom_script "/etc/campusauth/weblogin-custom.sh"

if [ "$ROLE" = "multidial" ]; then
	# Treat account data as JSON even when it contains shell metacharacters.
	case "$MD_ENV" in
		/tmp/campusauth/md_wl/md_[wm][0-9].json|/tmp/campusauth/md_wl/md_[wm][0-9][0-9].json) ;;
		*) exit 1 ;;
	esac
	. /usr/share/libubox/jshn.sh
	json_load_file "$MD_ENV" || exit 1
	json_get_vars preset iface username password login_url post_data check_url srun_ac_id ua
	[ "$MD_ENV" = "/tmp/campusauth/md_wl/${iface}.json" ] || exit 1
	interval=60
	TAG="md_${iface}"
	echo "$$" > "${MD_ENV%.json}.pid" || exit 1
elif [ "$ROLE" = "secondary" ]; then
	config_get iface2 weblogin iface2 "wan_mb"
	config_get preset2 weblogin preset2 ""
	config_get username2 weblogin username2 ""
	config_get password2 weblogin password2 ""
	config_get login_url2 weblogin login_url2 ""
	config_get post_data2 weblogin post_data2 ""
	config_get ua2 weblogin user_agent2 "Mozilla/5.0 (Linux; Android 15; 24129PN74C) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Mobile Safari/537.36"
	config_get check_url2 weblogin check_url2 ""
	config_get custom_script2 weblogin custom_script2 ""

	iface="${iface2:-wan_mb}"
	[ -n "$preset2" ] && preset="$preset2"
	[ -n "$username2" ] && username="$username2"
	[ -n "$password2" ] && password="$password2"
	[ -n "$login_url2" ] && login_url="$login_url2"
	[ -n "$post_data2" ] && post_data="$post_data2"
	ua="$ua2"
	[ -n "$check_url2" ] && check_url="$check_url2"
	[ -n "$custom_script2" ] && custom_script="$custom_script2"
fi

[ "$interval" -ge 10 ] 2>/dev/null || interval=60

url_encode() {
	LC_ALL=C awk '
	BEGIN {
		for (i = 1; i <= 255; i++) ord[sprintf("%c", i)] = i
	}
	{
		if (NR > 1) printf "%%0A"
		n = length($0)
		for (i = 1; i <= n; i++) {
			c = substr($0, i, 1)
			if (c ~ /^[A-Za-z0-9._~-]$/) printf "%s", c
			else printf "%%%02X", ord[c]
		}
	}' <<EOF
$1
EOF
}

# Placeholder substitution with automatic RFC 3986 URL-encoding for {{USER}}/{{PASS}}
# (plus {{QUERY_ENC}} for Ruijie ePortal and {{RAW_USER}}/{{RAW_PASS}} for custom JSON bodies)
render_tpl() {
	local u_enc p_enc q_enc r_enc
	u_enc="$(url_encode "$username")"
	p_enc="$(url_encode "$password")"
	q_enc="$(url_encode "$QUERY")"
	r_enc="$(url_encode "$REDIRECT_URL")"
	_u="$u_enc" _p="$p_enc" _ru="$username" _rp="$password" \
	_ip="$WAN_IP" _mac="$WAN_MAC" _rurl="$REDIRECT_URL" _rurl_enc="$r_enc" \
	_qry="$QUERY" _qry_enc="$q_enc" awk '
	function repl(str, key, val,   out, idx, klen) {
		klen = length(key)
		out = ""
		while ((idx = index(str, key)) > 0) {
			out = out substr(str, 1, idx - 1) val
			str = substr(str, idx + klen)
		}
		return out str
	}
	{
		s = $0
		s = repl(s, "{{USER_ENC}}", ENVIRON["_u"])
		s = repl(s, "{{PASS_ENC}}", ENVIRON["_p"])
		s = repl(s, "{{RAW_USER}}", ENVIRON["_ru"])
		s = repl(s, "{{RAW_PASS}}", ENVIRON["_rp"])
		s = repl(s, "{{USER}}", ENVIRON["_u"])
		s = repl(s, "{{PASS}}", ENVIRON["_p"])
		s = repl(s, "{{WAN_IP}}", ENVIRON["_ip"])
		s = repl(s, "{{WAN_MAC}}", ENVIRON["_mac"])
		s = repl(s, "{{REDIRECT_URL_ENC}}", ENVIRON["_rurl_enc"])
		s = repl(s, "{{REDIRECT_URL}}", ENVIRON["_rurl"])
		s = repl(s, "{{QUERY_ENC}}", ENVIRON["_qry_enc"])
		s = repl(s, "{{QUERY}}", ENVIRON["_qry"])
		printf "%s", s
	}' <<EOF
$1
EOF
}

# Normalize user-supplied bare host/IP (e.g. "10.251.251.250" -> "http://10.251.251.250")
# while leaving scheme-bearing URLs intact so ca_valid_http_url still rejects non-HTTP schemes.
normalize_http_url() {
	local u="$1"
	[ -n "$u" ] || return 0
	case "$u" in
		*://*) printf '%s' "$u" ;;
		[A-Za-z0-9]*) printf 'http://%s' "$u" ;;
		*) printf '%s' "$u" ;;
	esac
}

extract_origin() {
	printf '%s' "$1" | sed -n 's#^\(https\{0,1\}://[^/?#]*\).*#\1#p'
}

is_bare_origin_url() {
	local u="$1" rest
	case "$u" in
		http://*|https://*) rest="${u#*://}" ;;
		*) return 1 ;;
	esac
	case "$rest" in
		""|/*|*\?*|*\#*) return 1 ;;
		*/*) [ -z "${rest#*/}" ] && return 0 || return 1 ;;
		*) return 0 ;;
	esac
}

build_drcom_url() {
	local raw_url="$1" ua_str="$2" redir="$3"
	local r6="0" ttype="1" tpl origin
	case "$ua_str" in
		*Android*|*Mobile*|*iPhone*|*iPad*) r6="1"; ttype="2" ;;
	esac
	tpl="$(normalize_http_url "$raw_url")"
	if [ -z "$tpl" ]; then
		origin="$(extract_origin "$redir")"
		[ -n "$origin" ] || origin="http://10.0.0.1"
		tpl="${origin}/drcom/login?callback=dr1003&DDDDD={{USER}}&upass={{PASS}}&0MKKey=123456&R1=0&R3=0&R6=${r6}&para=00&v6ip=&terminal_type=${ttype}&lang=zh-cn"
	elif is_bare_origin_url "$tpl"; then
		origin="${tpl%/}"
		tpl="${origin}/drcom/login?callback=dr1003&DDDDD={{USER}}&upass={{PASS}}&0MKKey=123456&R1=0&R3=0&R6=${r6}&para=00&v6ip=&terminal_type=${ttype}&lang=zh-cn"
	else
		# When sharing a single detected /drcom/login URL across PC + Mobile lines (e.g. multidial both mode),
		# adapt default R6=0 and missing terminal_type to match the line's terminal role.
		case "$tpl" in
			*/drcom/login\?*)
				tpl="$(printf '%s' "$tpl" | sed -E "s/([?&])R6=[01](&|\$)/\1R6=${r6}\2/")"
				case "$tpl" in
					*terminal_type=*) tpl="$(printf '%s' "$tpl" | sed -E "s/([?&])terminal_type=[0-9]+(&|\$)/\1terminal_type=${ttype}\2/")" ;;
					*) tpl="${tpl}&terminal_type=${ttype}" ;;
				esac
				;;
		esac
	fi
	printf '%s' "$tpl"
}

do_srun4k_login() {
	local base_url="$1"
	local resp_file="$2"
	local origin ac_id="$srun_ac_id"

	[ -n "$base_url" ] || base_url="$REDIRECT_URL"
	base_url="$(normalize_http_url "$base_url")"
	origin="$(extract_origin "$base_url")"
	if [ -z "$origin" ]; then
		log_msg "ERROR: Srun 4K requires portal URL (e.g. http://10.0.0.55) in login_url or 302 redirect"
		return 1
	fi

	# Auto-extract ac_id from portal redirect query or base_url query using POSIX BRE
	local redir_ac url_q=""
	case "$base_url" in
		*\?*) url_q="${base_url#*\?}" ;;
	esac
	redir_ac="$(printf '%s&%s\n' "$QUERY" "$url_q" | tr '&?' '\n\n' | sed -n 's/^ac_id=\([0-9][0-9]*\)$/\1/p' | head -n 1)"
	[ -n "$redir_ac" ] && ac_id="$redir_ac"
	[ -n "$ac_id" ] || ac_id="1"

	if ! command -v campus-srun-sign >/dev/null 2>&1; then
		log_msg "ERROR: campus-srun-sign binary missing"
		return 1
	fi

	local ts u_enc chal_file="$WL_TMP/chal"
	ts="$(date +%s)"
	u_enc="$(url_encode "$username")"

	local chal_url="${origin}/cgi-bin/get_challenge?callback=jQuery1124001&username=${u_enc}&ip=${WAN_IP}&_=${ts}000"
	ca_valid_http_url "$origin" || { log_msg "ERROR: invalid Srun origin"; return 1; }
	: > "$chal_file"
	ca_private_curl "$chal_url" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -m 8 -A "$ua" -o "$chal_file" 2>/dev/null || return 1

	local token srv_ip
	token="$(sed -n 's/.*"challenge"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$chal_file" | head -n 1)"
	srv_ip="$(sed -n 's/.*"client_ip"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$chal_file" | head -n 1)"
	ca_valid_ipv4 "$srv_ip" || srv_ip="$WAN_IP"
	if [ -z "$token" ]; then
		log_msg "ERROR: Srun 4K get_challenge did not return token"
		return 1
	fi

	local signed hmd5 info chksum info_enc os_name="Windows+10" dev_name="Windows"
	case "$ua" in
		*Android*|*Mobile*) os_name="Android"; dev_name="Linux" ;;
	esac
	signed="$(SRUN_PASS="$password" campus-srun-sign "$token" "$username" "-" "$srv_ip" "$ac_id" 2>/dev/null)" || return 1
	hmd5="$(printf '%s' "$signed" | awk -F '\t' '{print $1}')"
	info="$(printf '%s' "$signed" | awk -F '\t' '{print $2}')"
	chksum="$(printf '%s' "$signed" | awk -F '\t' '{print $3}')"
	info_enc="$(url_encode "$info")"

	local portal_url="${origin}/cgi-bin/srun_portal?callback=jQuery1124001&action=login&username=${u_enc}&password=%7BMD5%7D${hmd5}&os=${os_name}&name=${dev_name}&double_stack=0&chksum=${chksum}&info=${info_enc}&ac_id=${ac_id}&ip=${srv_ip}&n=200&type=1&_=${ts}001"
	: > "$resp_file"
	CA_SUBMITTED=true
	ca_private_curl "$portal_url" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -m 10 -A "$ua" -o "$resp_file" 2>/dev/null || return 1
	log_msg "Srun 4K ({SRBX1}) response (ac_id=${ac_id}, ip=${srv_ip})"
	grep -qiE '"error"[[:space:]]*:[[:space:]]*"ok"|"res"[[:space:]]*:[[:space:]]*"ok"|login_ok|suc_msg' "$resp_file"
}

do_login() {
	network_flush_cache
	WAN_IP=""
	WAN_DEV=""
	WAN_MAC=""
	REDIRECT_URL=""
	QUERY=""

	network_get_ipaddr WAN_IP "$iface"
	network_get_device WAN_DEV "$iface"
	[ -n "$WAN_DEV" ] || WAN_DEV="$(uci -q get "network.${iface}.device")"
	[ -n "$WAN_DEV" ] && [ -r "/sys/class/net/${WAN_DEV}/address" ] && WAN_MAC="$(cat "/sys/class/net/${WAN_DEV}/address")"

	if [ -z "$WAN_DEV" ] || [ -z "$WAN_IP" ]; then
		log_msg "Interface ${iface} has no active IPv4 yet (dev=${WAN_DEV:-none}); skipping cycle"
		return 1
	fi

	local hdr="$WL_TMP/hdr"
	local pbody="$WL_TMP/pbody"
	local resp="$WL_TMP/resp"

	trap 'rm -f "/tmp/campusauth/${TAG}_hdr.txt" "/tmp/campusauth/${TAG}_probe.txt" "/tmp/campusauth/${TAG}_resp.txt"' EXIT
	# Bind probe strictly to this WAN interface so dual-WAN (Wired + Campus Wi-Fi) checks each link independently
	local code
	ca_valid_http_url "$check_url" || { log_msg "ERROR: invalid check_url"; return 1; }
	: > "$hdr"
	: > "$pbody"
	: > "$resp"
	code="$(curl -q --noproxy '*' -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -D "$hdr" -o "$pbody" -w '%{http_code}' -A "$ua" --max-time 5 -- "$check_url" 2>/dev/null || true)"
	[ -n "$code" ] || code="000"
	if ca_sentinel "$code" "$pbody" "$(uci -q get campusauth.watchdog.sentinel)"; then return 0; fi
	case "$code" in
		000) CA_RESULT=timeout; return 1 ;;
		30[12378]|200) ;;
		*) return 1 ;;
	esac
	ca_valid_http_url "$login_url" || { CA_RESULT=invalid_config; return 1; }

	# Capture portal Location or JS redirect for {{REDIRECT_URL}} / {{QUERY}}
	case "$code" in
		301|302|303|307|308)
			REDIRECT_URL="$(grep -i '^Location:' "$hdr" | head -n 1 | sed 's/^[^:]*:[[:space:]]*//; s/\r$//')"
			;;
	esac
	if [ -z "$REDIRECT_URL" ] && [ -s "$pbody" ]; then
		REDIRECT_URL="$(sed -n "s/.*location\.href[[:space:]]*=[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" "$pbody" | head -n 1)"
	fi
	case "$REDIRECT_URL" in
		*\?*) QUERY="${REDIRECT_URL#*\?}" ;;
		*)    QUERY="" ;;
	esac

	# Never derive the credential destination from discovery alone.
	[ -n "$REDIRECT_URL" ] || return 1
	origin="$(printf %s "$login_url" | cut -d/ -f1-3)"
	case "$REDIRECT_URL" in "$origin"/*) ;; *) return 1 ;; esac
	log_msg "Triggering login (preset=${preset}, iface=${iface}, dev=${WAN_DEV}, ip=${WAN_IP}, probe=${code}, query_len=${#QUERY})"

	local lcode=""
	case "$preset" in
		custom_script)
			if [ -x "$custom_script" ]; then
				CA_SUBMITTED=true
				CG_USER="$username" CG_PASS="$password" CG_WAN_IP="$WAN_IP" \
				CG_WAN_MAC="$WAN_MAC" CG_WAN_DEV="$WAN_DEV" CG_IFACE="$iface" \
				CG_REDIRECT_URL="$REDIRECT_URL" CG_QUERY="$QUERY" CG_UA="$ua" \
				"$custom_script" >/dev/null 2>&1
				return $?
			else
				log_msg "ERROR: custom script not executable: ${custom_script}"
				return 1
			fi
			;;
		drcom_web)
			local tpl target
			tpl="$(build_drcom_url "$login_url" "$ua" "$REDIRECT_URL")"
			target="$(render_tpl "$tpl")"
			ca_valid_http_url "$target" || { log_msg "ERROR: invalid drcom_web URL"; return 1; }
			CA_SUBMITTED=true
			lcode="$(ca_private_curl "$target" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -m 10 -A "$ua" -o "$resp" -w '%{http_code}' 2>/dev/null || true)"
			[ -n "$lcode" ] || lcode="000"
			log_msg "Dr.COM Web response (HTTP ${lcode})"
			case "$lcode" in 2??|3??) ;; 401|403) CA_RESULT=rejected; return 1 ;; *) return 1 ;; esac
			if grep -qiE '"result"[[:space:]]*:[[:space:]]*0|"ret_code"[[:space:]]*:[[:space:]]*"?[1-9-]|Dr\.COMWebLoginID_[02]\.htm|password error|认证失败|密码错误|账号不存在|余额不足|在线数.*上限|超过.*终端' "$resp" 2>/dev/null; then
				return 1
			fi
			if grep -qiE '<form[^>]*' "$resp" 2>/dev/null && grep -qiE 'name=["'\'']?(DDDDD|upass)["'\'']?' "$resp" 2>/dev/null; then
				return 1
			fi
			;;
		ruijie_eportal)
			local tpl target origin dtpl data
			tpl="$(normalize_http_url "$login_url")"
			if [ -z "$tpl" ]; then
				origin="$(extract_origin "$REDIRECT_URL")"
				[ -n "$origin" ] && tpl="${origin}/eportal/InterFace.do?method=login"
			elif is_bare_origin_url "$tpl"; then
				tpl="${tpl%/}/eportal/InterFace.do?method=login"
			fi
			target="$(render_tpl "$tpl")"
			ca_valid_http_url "$target" || { log_msg "ERROR: invalid ruijie_eportal URL"; return 1; }
			dtpl="$post_data"
			[ -n "$dtpl" ] || dtpl='userId={{USER}}&password={{PASS}}&service=&queryString={{QUERY_ENC}}&operatorPwd=&operatorUserId=&validcode=&passwordEncrypt=false'
			data="$(render_tpl "$dtpl")"
			CA_SUBMITTED=true
			lcode="$(printf '%s' "$data" | ca_private_curl "$target" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -m 10 -A "$ua" -X POST --data-binary @- -o "$resp" -w '%{http_code}' 2>/dev/null || true)"
			[ -n "$lcode" ] || lcode="000"
			log_msg "Ruijie ePortal response (HTTP ${lcode})"
			case "$lcode" in 2??|3??) ;; 401|403) CA_RESULT=rejected; return 1 ;; *) return 1 ;; esac
			if grep -qiE '"result"[[:space:]]*:[[:space:]]*"fail"|password error|认证失败|密码错误' "$resp" 2>/dev/null; then
				return 1
			fi
			;;
		srun4k)
			do_srun4k_login "$login_url" "$resp"
			return $?
			;;
		srun)
			local target dtpl data
			target="$(render_tpl "$login_url")"
			ca_valid_http_url "$target" || { log_msg "ERROR: invalid srun URL"; return 1; }
			dtpl="$post_data"
			[ -n "$dtpl" ] || dtpl='action=login&username={{USER}}&password={{PASS}}&ac_id=1&ip={{WAN_IP}}'
			data="$(render_tpl "$dtpl")"
			CA_SUBMITTED=true
			lcode="$(printf '%s' "$data" | ca_private_curl "$target" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -m 10 -A "$ua" -X POST --data-binary @- -o "$resp" -w '%{http_code}' 2>/dev/null || true)"
			[ -n "$lcode" ] || lcode="000"
			log_msg "Srun Portal response (HTTP ${lcode})"
			case "$lcode" in 2??|3??) ;; 401|403) CA_RESULT=rejected; return 1 ;; *) return 1 ;; esac
			if grep -qiE '"error"[[:space:]]*:[[:space:]]*"([^o"]|o[^k]|ok[^"])|password error|认证失败|密码错误' "$resp" 2>/dev/null; then
				return 1
			fi
			;;
		generic_post)
			local target data
			target="$(render_tpl "$login_url")"
			data="$(render_tpl "$post_data")"
			ca_valid_http_url "$target" || { log_msg "ERROR: login_url is empty or invalid"; return 1; }
			CA_SUBMITTED=true
			lcode="$(printf '%s' "$data" | ca_private_curl "$target" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -m 10 -A "$ua" ${extra_headers:+-H "$extra_headers"} -X POST --data-binary @- -o "$resp" -w '%{http_code}' 2>/dev/null || true)"
			[ -n "$lcode" ] || lcode="000"
			log_msg "POST login response (HTTP ${lcode})"
			case "$lcode" in 2??|3??) ;; 401|403) CA_RESULT=rejected; return 1 ;; *) return 1 ;; esac
			;;
		generic_get|*)
			local target
			target="$(render_tpl "$login_url")"
			ca_valid_http_url "$target" || { log_msg "ERROR: login_url is empty or invalid"; return 1; }
			CA_SUBMITTED=true
			lcode="$(ca_private_curl "$target" -4 -s --proto '=http,https' --proto-redir '=http,https' --max-filesize 262144 --interface "$WAN_DEV" -m 10 -A "$ua" ${extra_headers:+-H "$extra_headers"} -o "$resp" -w '%{http_code}' 2>/dev/null || true)"
			[ -n "$lcode" ] || lcode="000"
			log_msg "GET login response (HTTP ${lcode})"
			case "$lcode" in 2??|3??) ;; 401|403) CA_RESULT=rejected; return 1 ;; *) return 1 ;; esac
			;;
	esac
	return 0
}

# Delegate before taking the recovery lease. WISPr owns its own attempt.
if [ "$preset" = wispr ]; then
	export ESURFING_OVERRIDE_PROFILE=generic_wispr ESURFING_OVERRIDE_USER="$username"
	export ESURFING_OVERRIDE_PASS="$password" ESURFING_OVERRIDE_PROBE_URL="$check_url" ESURFING_OVERRIDE_UA="$ua"
	if [ "$ONCE" = 1 ]; then exec /lib/campusauth/esurfing_runner.sh --once --iface "$iface"; fi
	exec /lib/campusauth/esurfing_runner.sh --iface "$iface"
fi
case "$preset" in srun*) adapter=srun ;; drcom*) adapter=drcom ;; *) adapter=portal ;; esac
if [ "$ONCE" = "1" ]; then
	ca_attempt "$adapter" "$iface" "$check_url" do_login
	exit $?
fi

while true; do
	if ! ca_attempt "$adapter" "$iface" "$check_url" do_login; then
		[ -x /lib/campusauth/notify.sh ] && /lib/campusauth/notify.sh auth_fail "网页认证失败 (${iface})" "WebLogin (${preset}) 在接口 ${iface} 登录失败，请检查账号密码、校园网余额或日志。" >/dev/null 2>&1 &
	fi
	sleep "$interval" &
	sleep_pid=$!
	wait "$sleep_pid"
	sleep_pid=""
done
