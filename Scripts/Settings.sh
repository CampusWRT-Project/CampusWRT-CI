#!/bin/bash
# SPDX-License-Identifier: MIT
# CampusWRT-CI Firmware Settings & Hardening (VIKINGYFY/OpenWRT-CI compatible)

set -euo pipefail

CI_ROOT="${GITHUB_WORKSPACE:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
WRT_IP="${WRT_IP:-192.168.100.1}"
WRT_NAME="${WRT_NAME:-CampusWRT}"
WRT_THEME="${WRT_THEME:-maofan}"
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

# Enroll over wired LAN or console. Do not seed a recoverable fleet PSK.
mkdir -p ./package/base-files/files/etc/uci-defaults
cat > ./package/base-files/files/etc/uci-defaults/98-campuswrt-wifi <<'EOF'
#!/bin/sh
[ -f /etc/config/wireless ] || exit 0
idx=0
while uci -q get "wireless.@wifi-iface[$idx]" >/dev/null; do
	iface="wireless.@wifi-iface[$idx]"
	if [ "$(uci -q get "$iface.mode")" = ap ] && [ -z "$(uci -q get "$iface.key")" ]; then
		case "$(uci -q get "$iface.encryption")" in
			none|'') uci -q set "$iface.disabled=1" || exit 1 ;;
		esac
	fi
	idx=$((idx+1))
done
uci -q commit wireless || exit 1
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
WRT_TARGET_UP="${WRT_TARGET:-}"
WRT_TARGET_UP="${WRT_TARGET_UP^^}"
if [[ "$WRT_TARGET_UP" == "QUALCOMMAX" && "${WRT_WIFI:-}" == "WIFI-NO" ]]; then
	case "${WRT_SUBTARGET:-}" in
		ipq60xx) chips=(ipq6018) ;;
		ipq807x) chips=(ipq8074) ;;
		'') chips=(ipq6018 ipq8074) ;;
		*) echo "Unsupported qualcommax WIFI-NO subtarget: $WRT_SUBTARGET" >&2; exit 1 ;;
	esac
	python3 - "${chips[@]}" <<'PYEOF'
import re
import sys
from pathlib import Path

target = Path('target/linux/qualcommax')
boards = target / 'dts'
overlays = target / 'files/arch/arm64/boot/dts/qcom'
chips = sys.argv[1:]
for chip in chips:
    name = f'{chip}-nowifi.dtsi'
    if not any((directory / name).is_file() for directory in (overlays, boards)):
        raise SystemExit(f'Missing {name} for WIFI-NO, checked {overlays} and {boards}')

# Mask comments at their original offsets, leaving comment delimiters in strings alone.
# A block comment, even across lines, counts as whitespace inside a directive.
tokens = re.compile(r'''("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|//[^\n]*|/\*.*?(?:\*/|\Z)''', re.DOTALL)
include = re.compile(r'^[ \t]*#[ \t]*include[ \t]*(?:(?P<quote>")|<)(?:[^"<>\n]*/)?'
                     r'(?P<chip>' + '|'.join(chips) + r')(?P<patched>-nowifi)?\.dtsi(?(quote)"|>)',
                     re.MULTILINE)


def directives(text):
    joined = re.sub(r'\\\r?\n', lambda m: ' ' * len(m[0]), text)
    code = tokens.sub(lambda m: m[1] or ' ' * len(m[0]), joined)
    return list(include.finditer(code))


# The overlays include their original base DTSI and must never include themselves.
changed = already = 0
for path in boards.rglob('*'):
    if path.suffix not in ('.dts', '.dtsi') or 'nowifi' in path.name.lower() or not path.is_file():
        continue
    text = path.read_bytes().decode()
    matches = directives(text)
    edits = [m.end('chip') for m in matches if not m['patched']]
    if edits:
        for pos in reversed(edits):
            text = text[:pos] + '-nowifi' + text[pos:]
        verified = directives(text)
        if len(verified) != len(matches) or not all(m['patched'] for m in verified):
            raise SystemExit(f'Failed to verify WIFI-NO includes in {path}')
        path.write_bytes(text.encode())
        changed += 1
    elif matches:
        already += 1
if changed:
    print(f'qualcommax: switched {changed} board files to WIFI-NO')
elif already:
    print(f'qualcommax: WIFI-NO already patched in {already} board files')
else:
    raise SystemExit(f'No matching WIFI-NO board includes for {chips} under {boards}')
PYEOF
fi
