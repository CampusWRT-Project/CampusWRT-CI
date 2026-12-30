#!/bin/sh
# SPDX-License-Identifier: MIT

cg_init_runtime() {
	mkdir -m 0700 /tmp/campusguard 2>/dev/null && return 0
	[ -d /tmp/campusguard ] && [ ! -L /tmp/campusguard ] &&
		LC_ALL=C ls -nd /tmp/campusguard | awk '$3 == 0 && $1 !~ /^.....w|^........w/ { ok=1 } END { exit !ok }' &&
		chmod 700 /tmp/campusguard
}

cg_valid_ipv4() {
	local octet
	case "$1" in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
	local IFS=.
	# The validation above limits the split to digits and address separators.
	# shellcheck disable=SC2086
	set -- $1
	[ "$#" -eq 4 ] || return 1
	for octet in "$@"; do
		case "$octet" in 0[0-9]*|????*) return 1 ;; esac
		[ "$octet" -le 255 ] || return 1
	done
}

cg_valid_mac() {
	case "$1" in *[!0-9A-Fa-f:]*) return 1 ;; esac
	printf '%s' "$1" | grep -qE '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
}

cg_json_esc() {
	# BusyBox tr does not support POSIX [:cntrl:] (would map literal c/n/t/r/l/[:]).
	printf '%s' "$1" | tr '\000-\037\177' ' ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# Match the current procd instance to its live stats before trusting a link.
# Only the PC instance owns the ingress program in dual mode.
cg_uarf_ebpf_attached() {
	local dev="$1" mode="${2:-}" idx pid start instance=uarf stats=/tmp/campusguard/uarf_stats
	[ -n "$mode" ] || read -r mode < /tmp/campusguard/active_mode || return 1
	if [ "$mode" = dual_split ]; then
		instance=uarf_pc
		stats="${stats}_pc"
	fi
	read -r idx < "/sys/class/net/$dev/ifindex" || return 1
	pid="$(ubus call service list '{"name":"campusguard"}' 2>/dev/null |
		jsonfilter -e "@.campusguard.instances.$instance.pid")"
	case "$pid" in ''|*[!0-9]*) return 1 ;; esac
	[ "$(cat "/proc/$pid/comm" 2>/dev/null)" = uarf-core ] || return 1
	start="$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)" || return 1
	[ -n "$start" ] || return 1
	ucode -e '
		import { readfile } from "fs";
		const s = json(readfile(ARGV[0]) || "{}");
		const age = time() - s.ts;
		if (s.pid != int(ARGV[1]) || type(s.ts) != "int" || age < -5 || age >= 15 ||
		    (s.state ?? "running") != "running" || s.ebpf?.attached !== true ||
		    s.ebpf.iface != ARGV[2] || (s.ebpf_direction ?? s.ebpf.dir) != "ingress")
			exit(1);
	' "$stats.json" "$pid" "$dev" 2>/dev/null || return 1
	awk -v idx="$idx" '
		FNR == 1 { tcx = iface = ingress = 0 }
		$1 == "link_type:" && $2 == "tcx" { tcx = 1 }
		$1 == "ifindex:" && idx > 0 && $2 == idx { iface = 1 }
		$1 == "attach_type:" && ($2 == 46 || $2 == "ingress") { ingress = 1 }
		tcx && iface && ingress { found = 1; exit }
		END { exit !found }
	' /proc/"$pid"/fdinfo/* 2>/dev/null ||
		tc filter show dev "$dev" ingress 2>/dev/null |
			grep -Eq '(^|[^A-Za-z0-9_-])(uarf_tc_fastpath|uarf-ebpf)([^A-Za-z0-9_-]|$)' || return 1
	[ "$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)" = "$start" ]
}

# Keep empty TSV columns. The newest record for an address wins.
cg_dhcp_sets() {
	awk -v now="$(date +%s)" -F '\t' '
		function valid(ip, oct, i) {
			if (split(ip, oct, /[.]/) != 4) return 0
			for (i = 1; i <= 4; i++)
				if (oct[i] !~ /^[0-9]+$/ || oct[i] ~ /^0./ || oct[i]+0 > 255) return 0
			return 1
		}
		NF >= 9 && $7 > now && valid($1) {
			if (!($1 in cls)) order[++n] = $1
			cls[$1] = $5; ttl[$1]=$7-now
		}
		END {
			for (i = 1; i <= n; i++) {
				ip = order[i]
				c = cls[ip]
				if (c == "pc" || c == "mobile")
					ips[c] = ips[c] (ips[c] ? ", " : "") ip " timeout " ttl[ip] "s"
			}
			print ips["pc"] "|" ips["mobile"]
		}
	' "$1"
}
