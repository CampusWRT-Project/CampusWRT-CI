#!/bin/sh
# SPDX-License-Identifier: MIT
# Lightweight Zero-Bloat Webhook Notification Helper for CampusAuth (curl-only)
# Channels: serverchan | pushplus | feishu | dingtalk | telegram | custom
# Usage: notify.sh <event_key> <title> <message> [--force]

. /lib/functions.sh
. /lib/functions/network.sh
. /lib/campusauth/common.sh

EVENT="${1:-test}"
TITLE="${2:-CampusWRT 通知}"
MSG="${3:-这是一条来自 CampusWRT 路由器的测试通知。}"
FORCE=0
[ "${4:-}" = "--force" ] && FORCE=1

case "$EVENT" in ''|*[!A-Za-z0-9_-]*) exit 1 ;; esac
ca_init_runtime
umask 077
exec 8>/var/lock/campusauth-notify.lock
flock -n 8 || exit 1
CA_LINE="${CA_LINE:-}"
case "$CA_LINE" in *[!a-zA-Z0-9_-]*) exit 1 ;; esac
TS_FILE="/tmp/campusauth/notify_${CA_LINE:+${CA_LINE}_}${EVENT}.ts"
NOW="$(cut -d. -f1 /proc/uptime)" || exit 1
if [ -s "$TS_FILE.fail" ] && [ "$((NOW - $(cat "$TS_FILE.fail")))" -lt 30 ]; then exit 1; fi
LOG="/tmp/campusauth/notify.log"

log_msg() {
	printf '%s [notify] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG"
	ca_trim_log "$LOG"
}

config_load campusauth
config_get_bool enabled notify enabled 0
config_get channel notify channel "serverchan"
config_get token notify token ""
config_get webhook_url notify webhook_url ""
config_get tg_chat_id notify tg_chat_id ""
config_get cooldown notify cooldown "300"
config_get_bool on_outage notify on_outage 1
config_get_bool on_recover notify on_recover 1
config_get_bool on_auth_fail notify on_auth_fail 1

if [ "$FORCE" != "1" ]; then
	[ "$enabled" = "1" ] || exit 0
	case "$EVENT" in
		outage)    [ "$on_outage" = "1" ] || exit 0 ;;
		recover)   [ "$on_recover" = "1" ] || exit 0 ;;
		auth_fail) [ "$on_auth_fail" = "1" ] || exit 0 ;;
	esac
	case "$cooldown" in ''|*[!0-9]*) cooldown=300 ;; esac
	if [ -f "$TS_FILE" ]; then
		PREV="$(cat "$TS_FILE" 2>/dev/null || echo 0)"
		case "$PREV" in ''|*[!0-9]*) PREV=0 ;; esac
		if [ "$NOW" -ge "$PREV" ] && [ $((NOW - PREV)) -lt "$cooldown" ]; then
			exit 0
		fi
	fi
fi

HOST="$(uci -q get system.@system[0].hostname || echo CampusWRT)"
network_flush_cache
WAN_IP=""
network_get_ipaddr WAN_IP wan
NOW_STR="$(date '+%Y-%m-%d %H:%M:%S')"
FULL_TITLE="[${HOST}] ${TITLE}"
FULL_BODY="${MSG}
时间：${NOW_STR}
WAN IP：${WAN_IP:-未获取}"

T_ESC="$(ca_json_esc "$FULL_TITLE")"
B_ESC="$(ca_json_esc "$FULL_BODY")"
ERR_MSG=""
URL=""
PAYLOAD=""

case "$channel" in
	serverchan)
		if [ -z "$token" ]; then
			ERR_MSG="未填写 Server酱 SendKey"
		else
			URL="https://sctapi.ftqq.com/${token}.send"
		fi
		;;
	pushplus)
		if [ -z "$token" ]; then
			ERR_MSG="未填写 PushPlus Token"
		else
			PAYLOAD="{\"token\":\"$(ca_json_esc "$token")\",\"title\":\"${T_ESC}\",\"content\":\"${B_ESC}\",\"template\":\"txt\"}"
			URL="https://www.pushplus.plus/send"
		fi
		;;
	feishu)
		if [ -z "$webhook_url" ] || ! ca_valid_http_url "$webhook_url"; then
			ERR_MSG="未填写或无效的飞书机器人 Webhook URL"
		else
			PAYLOAD="{\"msg_type\":\"text\",\"content\":{\"text\":\"${T_ESC}\\n${B_ESC}\"}}"
			URL="$webhook_url"
		fi
		;;
	dingtalk)
		if [ -z "$webhook_url" ] || ! ca_valid_http_url "$webhook_url"; then
			ERR_MSG="未填写或无效的钉钉机器人 Webhook URL"
		else
			PAYLOAD="{\"msgtype\":\"text\",\"text\":{\"content\":\"${T_ESC}\\n${B_ESC}\"}}"
			URL="$webhook_url"
		fi
		;;
	telegram)
		if [ -z "$token" ] || [ -z "$tg_chat_id" ]; then
			ERR_MSG="未填写 Telegram Bot Token 或 Chat ID"
		else
			PAYLOAD="{\"chat_id\":\"$(ca_json_esc "$tg_chat_id")\",\"text\":\"${T_ESC}\\n${B_ESC}\"}"
			URL="https://api.telegram.org/bot${token}/sendMessage"
		fi
		;;
	custom|*)
		if [ -z "$webhook_url" ] || ! ca_valid_http_url "$webhook_url"; then
			ERR_MSG="未填写或无效的自定义 Webhook URL"
		else
			PAYLOAD="{\"event\":\"$(ca_json_esc "$EVENT")\",\"title\":\"${T_ESC}\",\"message\":\"${B_ESC}\"}"
			URL="$webhook_url"
		fi
		;;
esac

# Keep credentials out of argv, including form fields and provider URLs.
# curl double-quoted config values recognize backslash escapes.
curl_option() {
	printf '%s\n' "$2" | LC_ALL=C awk -v option="$1" '
		BEGIN { printf "%s = \"", option }
		NR > 1 { printf "\\n" }
		{
			for (i = 1; i <= length($0); i++) {
				c = substr($0, i, 1)
				if (c == "\\" || c == "\"") printf "\\"
				if (c == "\r") printf "\\r"
				else printf "%s", c
			}
		}
		END { print "\"" }'
}

send_notification() {
	ca_webhook_destination "$URL" "$channel" || return 1
	cfg_file="$(mktemp /tmp/campusauth/notify.XXXXXX)" || return 1
	trap 'rm -f "$cfg_file"' EXIT
	trap 'exit 1' HUP INT TERM
	chmod 600 "$cfg_file" || return 1
	{
		curl_option url "$URL" || return 1
		curl_option resolve "$CA_RESOLVE" || return 1
		if [ "$channel" = serverchan ]; then
			curl_option data-urlencode "title=$FULL_TITLE" || return 1
			curl_option data-urlencode "desp=$FULL_BODY" || return 1
		else
			printf '%s\n' 'header = "Content-Type: application/json"' 'data-binary = "@-"' || return 1
		fi
	} > "$cfg_file" || return 1
	HTTP_CODE="$(printf '%s' "$PAYLOAD" | env -i PATH="$PATH" curl -q --noproxy "*" --proxy "" --max-redirs 0 -4 -K "$cfg_file" -s --proto '=https' \
		--proto-redir '=https' -o /dev/null -w '%{http_code}' -m 8 2>/dev/null)" || return 1
	[ -n "$HTTP_CODE" ]
}

if [ -n "$ERR_MSG" ]; then
	log_msg "SKIP event=${EVENT} channel=${channel}: ${ERR_MSG}"
	printf '{"ok":false,"channel":"%s","http_code":"000","error":"%s"}\n' "$(ca_json_esc "$channel")" "$(ca_json_esc "$ERR_MSG")"
	exit 1
fi

send_notification || HTTP_CODE="000"
case "$HTTP_CODE" in
	2??)
		[ "$FORCE" = 1 ] || printf "%s\n" "$NOW" > "$TS_FILE" || exit 1
		rm -f "$TS_FILE.fail"
		log_msg "SENT event=${EVENT} channel=${channel} HTTP=${HTTP_CODE}"
		printf '{"ok":true,"channel":"%s","http_code":"%s"}\n' "$(ca_json_esc "$channel")" "$HTTP_CODE"
		exit 0
		;;
	*)
		printf "%s\n" "$NOW" > "$TS_FILE.fail" || exit 1
		log_msg "FAIL event=${EVENT} channel=${channel} HTTP=${HTTP_CODE}"
		printf '{"ok":false,"channel":"%s","http_code":"%s","error":"HTTP %s"}\n' "$(ca_json_esc "$channel")" "$HTTP_CODE" "$HTTP_CODE"
		exit 1
		;;
esac
