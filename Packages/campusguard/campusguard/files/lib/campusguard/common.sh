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

# Only a UARF-owned TCX link on this device, or its named legacy classifier.
cg_uarf_ebpf_attached() {
	local dev="$1" idx="" pid
	if [ -r "/sys/class/net/$dev/ifindex" ]; then
		read -r idx < "/sys/class/net/$dev/ifindex"
		for pid in $(pidof uarf-core 2>/dev/null); do
			awk -v idx="$idx" '
				FNR == 1 { tcx = iface = 0 }
				$1 == "link_type:" && $2 == "tcx" { tcx = 1 }
				$1 == "ifindex:" && idx > 0 && $2 == idx { iface = 1 }
				tcx && iface { found = 1; exit }
				END { exit !found }
			' /proc/"$pid"/fdinfo/* 2>/dev/null && return 0
		done
	fi
	tc filter show dev "$dev" ingress 2>/dev/null |
		grep -Eq '(^|[^A-Za-z0-9_-])(uarf_tc_fastpath|uarf-ebpf)([^A-Za-z0-9_-]|$)'
}

# Keep empty TSV columns. The newest record for an address wins.
cg_dhcp_sets() {
	awk -F '\t' '
		function valid(ip, oct, i) {
			if (split(ip, oct, /[.]/) != 4) return 0
			for (i = 1; i <= 4; i++)
				if (oct[i] !~ /^[0-9]+$/ || oct[i] ~ /^0./ || oct[i]+0 > 255) return 0
			return 1
		}
		NF >= 5 && valid($1) {
			if (!($1 in cls)) order[++n] = $1
			cls[$1] = $5
		}
		END {
			for (i = 1; i <= n; i++) {
				ip = order[i]
				c = cls[ip]
				if (c == "pc" || c == "mobile")
					ips[c] = ips[c] (ips[c] ? ", " : "") ip
			}
			print ips["pc"] "|" ips["mobile"]
		}
	' "$1"
}
