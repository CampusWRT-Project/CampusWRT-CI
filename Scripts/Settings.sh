#!/bin/bash
# SPDX-License-Identifier: MIT
# CampusWRT-CI Firmware Settings & Hardening (VIKINGYFY/OpenWRT-CI compatible)

set -euo pipefail

CI_ROOT="${GITHUB_WORKSPACE:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
WRT_IP="${WRT_IP:-192.168.100.1}"
WRT_NAME="${WRT_NAME:-CampusWRT}"
WRT_THEME="${WRT_THEME:-maofan}"
WRT_SSID="${WRT_SSID:-CampusWRT}"
WRT_WORD="${WRT_WORD:-12345678}"
WRT_MARK="${WRT_MARK:-CampusWRT}"
WRT_DATE="${WRT_DATE:-$(TZ=UTC-8 date +"%y.%m.%d-%H.%M")}"

# The following values are embedded in generated shell, JS and Kconfig files.
[[ "$WRT_THEME" =~ ^[A-Za-z0-9_-]+$ && "$WRT_NAME" =~ ^[A-Za-z0-9_.-]+$ ]] || exit 1
[[ "$WRT_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || exit 1
[[ "$WRT_MARK" =~ ^[A-Za-z0-9_.-]+$ && "$WRT_DATE" =~ ^[A-Za-z0-9_.-]+$ ]] || exit 1

sed_escape() {
	printf '%s' "$1" | sed -e 's/[\/&\\]/\\&/g'
}

sh_sq_escape() {
	printf '%s' "$1" | sed "s/'/'\\\\''/g"
}

# Remove attendedsysupgrade from collections
find ./feeds/luci/collections/ -type f -name "Makefile" -exec sed -i "/attendedsysupgrade/d" {} + 2>/dev/null || true

# Set default theme if not bootstrap
if [ "$WRT_THEME" != "bootstrap" ]; then
	THEME_ESC="$(sed_escape "$WRT_THEME")"
	find ./feeds/luci/collections/ -type f -name "Makefile" -exec sed -i -E "s/\+luci-theme-[a-z0-9_-]+/+luci-theme-${THEME_ESC}/g; s/luci-theme-bootstrap/luci-theme-${THEME_ESC}/g" {} + 2>/dev/null || true
	echo "CONFIG_PACKAGE_luci-theme-$WRT_THEME=y" >> ./.config
	echo "CONFIG_PACKAGE_luci-app-$WRT_THEME=y" >> ./.config
	if [ "$WRT_THEME" = "maofan" ]; then
		echo "CONFIG_PACKAGE_maofan-data=y" >> ./.config
		# Intentionally omit maofan-stun: background STUN probes (stun.miwifi.com / stun6.gou.fan)
		# and HTTPDNS lookups leak router identity onto campus WANs.
		echo "# CONFIG_PACKAGE_maofan-stun is not set" >> ./.config
	else
		echo "CONFIG_PACKAGE_luci-app-$WRT_THEME-config=y" >> ./.config
	fi
	mkdir -p ./package/base-files/files/etc/uci-defaults
	THEME_SQ="$(sh_sq_escape "$WRT_THEME")"
	cat > ./package/base-files/files/etc/uci-defaults/99-campuswrt-theme <<EOF
#!/bin/sh
if [ -d '/www/luci-static/${THEME_SQ}' ] && [ ! -f /etc/campuswrt_theme_initialized ]; then
	uci -q set luci.main.mediaurlbase='/luci-static/${THEME_SQ}'
	uci -q commit luci
	if [ -f /etc/config/maofan ]; then
		uci -q set maofan.main.auto_nat='0'
		uci -q set maofan.main.wallpaper_mode='none'
		uci -q set maofan.main.update_check='0'
		cpu_cnt="\$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 2)"
		case "\$cpu_cnt" in ''|*[!0-9]*) cpu_cnt=2 ;; esac
		if [ "\$cpu_cnt" -le 2 ]; then
			uci -q set maofan.main.interval='10'
		fi
		uci -q commit maofan
	fi
	touch /etc/campuswrt_theme_initialized
fi
# On dual-core routers, disable redundant nlbwmon when CampusQoS eBPF already tracks per-client stats
cpu_cnt="\$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 2)"
case "\$cpu_cnt" in ''|*[!0-9]*) cpu_cnt=2 ;; esac
if [ "\$cpu_cnt" -le 2 ] && [ -x /etc/init.d/campusqos ] && [ -x /etc/init.d/nlbwmon ]; then
	/etc/init.d/nlbwmon disable 2>/dev/null || true
	/etc/init.d/nlbwmon stop 2>/dev/null || true
fi
exit 0
EOF
	chmod 0755 ./package/base-files/files/etc/uci-defaults/99-campuswrt-theme
fi

IP_ESC="$(sed_escape "$WRT_IP")"
MARK_ESC="$(sed_escape "$WRT_MARK")"
DATE_ESC="$(sed_escape "$WRT_DATE")"
NAME_ESC="$(sed_escape "$WRT_NAME")"

# Update LuCI flash/reset default IP hint
find ./feeds/luci/modules/luci-mod-system/ -type f -name "flash.js" -exec sed -i "s/192\.168\.[0-9]*\.[0-9]*/${IP_ESC}/g" {} + 2>/dev/null || true

# Update LuCI status build tag
find ./feeds/luci/modules/luci-mod-status/ -type f -name "10_system.js" \
	-exec sed -i "s/(\(luciversion || ''\))/(\1) + (' \/ ${MARK_ESC}-${DATE_ESC}')/g" {} + 2>/dev/null || true

# Default Wi-Fi SSID / WPA2-PSK key via deterministic uci-defaults (modern ImmortalWrt mac80211.uc
# is a ucode script that does not use UCI `ssid '...'` / `key '...'` syntax and defaults to encryption='none').
mkdir -p ./package/base-files/files/etc/uci-defaults
SSID_SQ="$(sh_sq_escape "$WRT_SSID")"
WORD_SQ="$(sh_sq_escape "$WRT_WORD")"
cat > ./package/base-files/files/etc/uci-defaults/98-campuswrt-wifi <<EOF
#!/bin/sh
SSID='${SSID_SQ}'
KEY='${WORD_SQ}'

# Reject an unusable PSK before changing either the SSID or the radio.
[ "\${#KEY}" -ge 8 ] || exit 0
if [ -f /etc/config/router-tool ]; then
	uci -q set router-tool.defaults.ssid="\$SSID"
	uci -q set router-tool.defaults.key="\$KEY"
	uci -q commit router-tool
fi

if [ -f /etc/config/wireless ] && [ ! -f /etc/campuswrt_wifi_initialized ]; then
	changed=0
	idx=0
	while uci -q get "wireless.@wifi-iface[\$idx]" >/dev/null 2>&1; do
		if [ "\$(uci -q get "wireless.@wifi-iface[\$idx].mode" || echo ap)" = "ap" ]; then
			cur_ssid="\$(uci -q get "wireless.@wifi-iface[\$idx].ssid" || true)"
			cur_enc="\$(uci -q get "wireless.@wifi-iface[\$idx].encryption" || true)"
			cur_key="\$(uci -q get "wireless.@wifi-iface[\$idx].key" || true)"
			# Only write factory default SSID/key on fresh stock OpenWrt/ImmortalWrt installs
			# (never clobber customized Wi-Fi credentials during keep-settings sysupgrade).
			if [ -z "\$cur_key" ] && { [ -z "\$cur_enc" ] || [ "\$cur_enc" = "none" ]; }; then
				iface="wireless.@wifi-iface[\$idx]"
				case "\$cur_ssid" in
					""|OpenWrt|OpenWrt-*|ImmortalWrt|ImmortalWrt-*|LEDE|LEDE-*)
						uci -q set "\$iface.ssid=\$SSID" || exit 1
						;;
				esac
				uci -q set "\$iface.encryption=psk2+ccmp" || exit 1
				uci -q set "\$iface.key=\$KEY" || exit 1
				changed=1
				radio="\$(uci -q get "\$iface.device" || true)"
				if [ -n "\$radio" ] && [ "\$(uci -q get "wireless.\$radio.disabled")" = 1 ]; then
					uci -q set "wireless.\$radio.disabled=0" || exit 1
				fi
			fi
		fi
		idx=\$((idx + 1))
	done
	if [ "\$changed" -eq 1 ]; then
		uci -q commit wireless || exit 1
	fi
	touch /etc/campuswrt_wifi_initialized
fi
exit 0
EOF
chmod 0755 ./package/base-files/files/etc/uci-defaults/98-campuswrt-wifi

mkdir -p ./package/base-files/files/lib/upgrade/keep.d
cat > ./package/base-files/files/lib/upgrade/keep.d/campuswrt-defaults <<'EOF'
/etc/campuswrt_theme_initialized
/etc/campuswrt_wifi_initialized
EOF

# Default LAN IP, hostname & Asia/Shanghai timezone in config_generate
CFG_FILE="./package/base-files/files/bin/config_generate"
if [ -f "$CFG_FILE" ]; then
	sed -i "s/192\.168\.1\.1/${IP_ESC}/g" "$CFG_FILE"
	sed -i "s/hostname='.*'/hostname='${NAME_ESC}'/g" "$CFG_FILE"
	sed -i "s/timezone='UTC'/timezone='CST-8'/g" "$CFG_FILE"
	if ! grep -q "zonename='Asia/Shanghai'" "$CFG_FILE"; then
		sed -i "/timezone='CST-8'/a\\				set system.@system[-1].zonename='Asia/Shanghai'" "$CFG_FILE"
	fi
fi

# Optional private config & manual WRT_PACKAGE overrides
if [ -f "$CI_ROOT/Config/PRIVATE.txt" ]; then
	cat "$CI_ROOT/Config/PRIVATE.txt" >> ./.config
fi

if [ -n "${WRT_PACKAGE:-}" ]; then
	# Accept both real newlines and the literal separator in workflow_dispatch.
	while IFS= read -r line; do
		line=${line%$'\r'}
		[[ -z "$line" || "$line" == \#* && "$line" != *" is not set" ]] && continue
		if [[ ! "$line" =~ ^(CONFIG_[A-Za-z0-9_.+-]+=|\#\ CONFIG_[A-Za-z0-9_.+-]+\ is\ not\ set$) || "$line" == *'$'* || "$line" == *\\ ]]; then
			echo "Invalid extra Kconfig assignment" >&2
			exit 1
		fi
		printf '%s\n' "$line"
	done <<< "${WRT_PACKAGE//\\n/$'\n'}" >> ./.config
fi

# Qualcomm qualcommax WIFI-NO: switch Q6 DTS to nowifi.dtsi for extra free RAM (VIKINGYFY parity)
DTS_PATH="./target/linux/qualcommax/dts/"
WRT_TARGET_UP="${WRT_TARGET:-}"
WRT_TARGET_UP="${WRT_TARGET_UP^^}"
if [[ "$WRT_TARGET_UP" == *"QUALCOMMAX"* && "${WRT_WIFI:-}" == "WIFI-NO" ]]; then
	if [[ -z "$(find "$DTS_PATH" -type f -name '*-nowifi.dtsi' -print -quit)" ]]; then
		echo "ERROR: no *-nowifi.dtsi found under $DTS_PATH" >&2
		exit 1
	fi
	changed=0
	while IFS= read -r -d '' file; do
		if grep -q 'ipq\(6018\|8074\)\.dtsi' "$file"; then
			sed -i 's/ipq\(6018\|8074\)\.dtsi/ipq\1-nowifi.dtsi/g' "$file"
			((changed += 1))
		fi
	done < <(find "$DTS_PATH" -type f \( -name '*.dts' -o -name '*.dtsi' \) ! -iname '*nowifi*' -print0)
	if (( changed == 0 )); then
		echo "WARN: no qualcommax Q6 DTS files changed for WIFI-NO" >&2
	else
		echo "qualcommax: switched $changed Q6 DTS files to nowifi"
	fi
fi
