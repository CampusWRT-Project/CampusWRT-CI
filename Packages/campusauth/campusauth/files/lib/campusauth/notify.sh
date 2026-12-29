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
	TS_FILE="/tmp/campusauth/notify_${EVENT}.ts"
	NOW="$(date +%s)"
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
HTTP_CODE="000"
ERR_MSG=""

case "$channel" in
	serverchan)
		if [ -z "$token" ]; then
			ERR_MSG="未填写 Server酱 SendKey"
		else
			HTTP_CODE="$(curl -s --proto '=https' --proto-redir '=https' -o /dev/null -w '%{http_code}' -m 8 \
				--data-urlencode "title=${FULL_TITLE}" \
				--data-urlencode "desp=${FULL_BODY}" \
				-- "https://sctapi.ftqq.com/${token}.send" 2>/dev/null)" || HTTP_CODE=000
		fi
		;;
	pushplus)
		if [ -z "$token" ]; then
			ERR_MSG="未填写 PushPlus Token"
		else
			PAYLOAD="{\"token\":\"$(ca_json_esc "$token")\",\"title\":\"${T_ESC}\",\"content\":\"${B_ESC}\",\"template\":\"txt\"}"
			HTTP_CODE="$(printf '%s' "$PAYLOAD" | curl -s --proto '=https' --proto-redir '=https' -o /dev/null -w '%{http_code}' -m 8 \
				-H "Content-Type: application/json" --data-binary @- \
				-- "https://www.pushplus.plus/send" 2>/dev/null)" || HTTP_CODE=000
		fi
		;;
	feishu)
		if [ -z "$webhook_url" ] || ! ca_valid_http_url "$webhook_url"; then
			ERR_MSG="未填写或无效的飞书机器人 Webhook URL"
		else
			PAYLOAD="{\"msg_type\":\"text\",\"content\":{\"text\":\"${T_ESC}\\n${B_ESC}\"}}"
			HTTP_CODE="$(printf '%s' "$PAYLOAD" | curl -s --proto '=https' --proto-redir '=https' -o /dev/null -w '%{http_code}' -m 8 \
				-H "Content-Type: application/json" --data-binary @- \
				-- "$webhook_url" 2>/dev/null)" || HTTP_CODE=000
		fi
		;;
	dingtalk)
		if [ -z "$webhook_url" ] || ! ca_valid_http_url "$webhook_url"; then
			ERR_MSG="未填写或无效的钉钉机器人 Webhook URL"
		else
			PAYLOAD="{\"msgtype\":\"text\",\"text\":{\"content\":\"${T_ESC}\\n${B_ESC}\"}}"
			HTTP_CODE="$(printf '%s' "$PAYLOAD" | curl -s --proto '=https' --proto-redir '=https' -o /dev/null -w '%{http_code}' -m 8 \
				-H "Content-Type: application/json" --data-binary @- \
				-- "$webhook_url" 2>/dev/null)" || HTTP_CODE=000
		fi
		;;
	telegram)
		if [ -z "$token" ] || [ -z "$tg_chat_id" ]; then
			ERR_MSG="未填写 Telegram Bot Token 或 Chat ID"
		else
			PAYLOAD="{\"chat_id\":\"$(ca_json_esc "$tg_chat_id")\",\"text\":\"${T_ESC}\\n${B_ESC}\"}"
			HTTP_CODE="$(printf '%s' "$PAYLOAD" | curl -s --proto '=https' --proto-redir '=https' -o /dev/null -w '%{http_code}' -m 8 \
				-H "Content-Type: application/json" --data-binary @- \
				-- "https://api.telegram.org/bot${token}/sendMessage" 2>/dev/null)" || HTTP_CODE=000
		fi
		;;
	custom|*)
		if [ -z "$webhook_url" ] || ! ca_valid_http_url "$webhook_url"; then
			ERR_MSG="未填写或无效的自定义 Webhook URL"
		else
			PAYLOAD="{\"event\":\"$(ca_json_esc "$EVENT")\",\"title\":\"${T_ESC}\",\"message\":\"${B_ESC}\"}"
			HTTP_CODE="$(printf '%s' "$PAYLOAD" | curl -s --proto '=http,https' --proto-redir '=http,https' -o /dev/null -w '%{http_code}' -m 8 \
				-H "Content-Type: application/json" --data-binary @- \
				-- "$webhook_url" 2>/dev/null)" || HTTP_CODE=000
		fi
		;;
esac
[ -n "$HTTP_CODE" ] || HTTP_CODE="000"

if [ -n "$ERR_MSG" ]; then
	log_msg "SKIP event=${EVENT} channel=${channel}: ${ERR_MSG}"
	printf '{"ok":false,"channel":"%s","http_code":"000","error":"%s"}\n' "$(ca_json_esc "$channel")" "$(ca_json_esc "$ERR_MSG")"
	exit 1
fi

case "$HTTP_CODE" in
	2??)
		[ "$FORCE" = 1 ] || date +%s > "$TS_FILE"
		log_msg "SENT event=${EVENT} channel=${channel} HTTP=${HTTP_CODE} title=${FULL_TITLE}"
		printf '{"ok":true,"channel":"%s","http_code":"%s"}\n' "$(ca_json_esc "$channel")" "$HTTP_CODE"
		exit 0
		;;
	*)
		log_msg "FAIL event=${EVENT} channel=${channel} HTTP=${HTTP_CODE} title=${FULL_TITLE}"
		printf '{"ok":false,"channel":"%s","http_code":"%s","error":"HTTP %s"}\n' "$(ca_json_esc "$channel")" "$HTTP_CODE" "$HTTP_CODE"
		exit 1
		;;
esac
