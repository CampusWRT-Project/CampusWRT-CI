#!/bin/bash
# SPDX-License-Identifier: MIT
# Run before touching vendor sources, then again against final defconfig.
resolve_target() {
	local config=$1 board sub wifi=none
	local -a boards subs
	[[ -r "$config" && "${WRT_CONFIG:-}" =~ ^[A-Za-z0-9_-]+$ ]] || return 1
	mapfile -t boards < <(sed -nE 's/^CONFIG_TARGET_([a-z0-9]+)=y\r?$/\1/p' "$config")
	[[ ${#boards[@]} == 1 ]] || return 1
	board=${boards[0]}
	mapfile -t subs < <(sed -nE "s/^CONFIG_TARGET_${board}_([a-z0-9]+)=y\\r?$/\\1/p" "$config")
	[[ ${#subs[@]} == 1 ]] || return 1
	sub=${subs[0]}
	case "$board/$sub" in
		qualcommax/ipq60xx|qualcommax/ipq807x|mediatek/filogic)
			case "$WRT_CONFIG" in *-WIFI-YES|*-WIFI-NO) wifi="${WRT_CONFIG#*-}" ;; *) return 1 ;; esac ;;
		qualcommbe/ipq53xx|qualcommbe/ipq95xx|rockchip/armv8|x86/64) ;;
		*) return 1 ;;
	esac
	[[ "${WRT_TARGET:-}" == "$board" && "${WRT_WIFI:-none}" == "$wifi" ]] || return 1
	[[ -z "${WRT_SUBTARGET:-}" || "$WRT_SUBTARGET" == "$sub" ]] || return 1
	export WRT_SUBTARGET="$sub"
}

verify_kernel_target() {
	[[ "$WRT_TARGET" == qualcommax ]] || return 0
	local symbol cfg
	local -a configs
	mapfile -t configs < <(find build_dir/target-*/linux-qualcommax_"$WRT_SUBTARGET"/linux-6.* -maxdepth 1 -type f -name .config)
	[[ "${#configs[@]}" == 1 ]] || { echo "Ambiguous final kernel config" >&2; return 1; }
	cfg="${configs[0]}"
	for symbol in PSTORE PSTORE_COMPRESS PSTORE_CONSOLE PSTORE_RAM REED_SOLOMON REED_SOLOMON_ENC8 REED_SOLOMON_DEC8; do
		grep -qx "CONFIG_$symbol=y" "$cfg" || { echo "Missing CONFIG_$symbol" >&2; return 1; }
	done
	grep -qx 'CONFIG_PSTORE_DEFAULT_KMSG_BYTES=10240' "$cfg"
}
