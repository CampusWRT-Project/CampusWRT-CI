#!/bin/sh
# SPDX-License-Identifier: MIT
# Whole-board grants. Never dispatch an unverified grant.
cg_zero() {
	printf '%s\n' "$1" | grep -Eq '^0+(\.0+)?$'
}

cg_ecn() {
	case "$1:$2" in
		preserve:0|'':0) ecn_policy=preserve; clear_ecn=0 ;;
		preserve:1|'':1|qos_managed:1) ecn_policy=qos_managed; clear_ecn=0 ;;
		explicit_clear:0) ecn_policy=explicit_clear; clear_ecn=1 ;;
		*) return 1 ;;
	esac
}

cg_grant() {
	local total="$1" avail="$2" cpus="$3" n
	case "$total:$avail:$cpus" in *[!0-9:]*|:*|*::*|*:) return 1 ;; esac
	[ "$cpus" -gt 0 ] || return 1
	# MemTotal excludes reserved pages. Never infer a tier with missing data.
	if [ "$total" -ge 458752 ]; then
		tier=512; maxlen=1024; uarf_queues=4; dual_q_cnt=2; charge=152
	elif [ "$total" -ge 229376 ]; then
		tier=256; maxlen=512; uarf_queues=2; dual_q_cnt=2; charge=80
	elif [ "$total" -ge 98304 ]; then
		tier=128; maxlen=256; uarf_queues=2; dual_q_cnt=1; charge=41
	else
		return 1
	fi
	reserve=$((tier*128))
	[ "$avail" -ge "$reserve" ] && [ "$total" -ge "$((charge*1024+reserve))" ] || return 1
	session_limit=$((tier*16))
	rcvbuf=$((maxlen*1024))
	[ "$uarf_queues" -le "$cpus" ] || uarf_queues="$cpus"
	for n in "$pc_q_start" "$mb_q_start"; do
		case "$n" in ''|0?*|*[!0-9]*|??????*) return 1 ;; esac
	done
	n="$uarf_queues"
	if [ "$mode" = dual_split ]; then
		session_limit=$((session_limit/2))
		n="$dual_q_cnt"
		[ "$cpus" -ge "$((2*n))" ] || return 1
		[ "$mb_q_start" -ge "$((pc_q_start+n))" ] || [ "$pc_q_start" -ge "$((mb_q_start+n))" ] || return 1
	fi
	shard_cap=$((session_limit/16))
	[ "$((pc_q_start+n))" -le 65536 ] && [ "$((mb_q_start+dual_q_cnt))" -le 65536 ] || return 1
	pc_q_spec="$pc_q_start"
	mb_q_spec="$mb_q_start"
	[ "$n" -eq 1 ] || pc_q_spec="$pc_q_start-$((pc_q_start+n-1))"
	[ "$dual_q_cnt" -eq 1 ] || mb_q_spec="$mb_q_start-$((mb_q_start+dual_q_cnt-1))"
	return 0
}

cg_capabilities() {
	local bin="${UARF_BIN:-/usr/bin/uarf-core}" caps rc flag
	cg_abi_v3=0
	set -- -q -n --session-limit --shard-cap --rcvbuf-bytes --reserve-kib --role --generation \
		--operation-id --status-file --stats-file --maxlen --preserve-mark-mask --ecn-policy
	[ "$mode" != dual_split ] || set -- "$@" --peer-queue-start --peer-queues
	if caps="$(timeout 2 "$bin" --print-capabilities 2>&1)"; then
		cg_abi_v3="$(printf '%s' "$caps" | ucode -e '
			import { stdin } from "fs";
			let raw=stdin.read(4097);
			if (length(raw)>4096) exit(1);
			let c=json(raw);
			if (c.schema_version!==1 || c.producer!=="ua2f-rs" || c.budget_version!==1 ||
			    c.receipt_version!==1 || c.stats_version!==2 || type(c.flags)!="array") exit(1);
			for (let flag in ARGV) if (index(c.flags,flag)<0) exit(1);
			print(c.ebpf===true && c.ebpf_abi===3 ? 1 : 0);
		' -- "$@")" || return 1
		case "$cg_abi_v3" in 0|1) return 0 ;; *) return 1 ;; esac
	else
		rc=$?
	fi
	# Only an unsupported option permits legacy discovery. Never downgrade
	# malformed JSON, incompatible versions, timeouts or missing binaries.
	case "$rc" in 1|2|64) ;; *) return 1 ;; esac
	case "$caps" in
		''|*unknown*|*unrecognized*|*unsupported*|*unexpected*|*invalid\ option*) ;;
		*) return 1 ;;
	esac
	caps="$(timeout 2 "$bin" --help 2>&1)" || return 1
	for flag do
		printf '%s\n' "$caps" | grep -Eq -- "(^|[[:space:],])$flag([[:space:],=]|$)" || return 1
	done
}

# Charge the entire new set of roles before touching a running set.
cg_launch() {
	cg_grant "$@" && [ "$2" -ge "$((reserve + tier * 160))" ]
}

cg_cpu_count() {
	awk '/^Cpus_allowed_list:/ {
		n=split($2,r,",")
		for(i=1;i<=n;i++) {
			if(r[i] !~ /^[0-9]+(-[0-9]+)?$/) exit 1
			k=split(r[i],a,"-"); total+=a[k]-a[1]+1
		}
		print total
	}' /proc/self/status
}

cg_preflight() {
	local available qos=0 policy
	if [ "$(uci -q get campusqos.main.enabled)" = 1 ]; then
		qos="$(uci -q get campusqos.main.ecn || echo 1)"
	fi
	policy="$(uci -q get campusguard.main.ecn_policy || true)"
	cg_ecn "$policy" "$qos" || return 1
	available="$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
	cg_launch "$(awk '/^MemTotal:/{print $2}' /proc/meminfo)" "$available" "$(cg_cpu_count)" &&
		cg_capabilities
}

cg_prepare_queues() {
	local qos=0 policy identity
	umask 077
	qos_enabled=0
	if [ "$(uci -q get campusqos.main.enabled)" = 1 ]; then
		qos_enabled=1
		qos="$(uci -q get campusqos.main.ecn || echo 1)"
		qos="${qos:-1}"
	fi
	policy="$(uci -q get campusguard.main.ecn_policy)"
	cg_ecn "$policy" "$qos" || return 1
	cg_grant "$(awk '/^MemTotal:/{print $2}' /proc/meminfo)" "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" "$(cg_cpu_count)" || return 1
	grants_v1=0
	cg_capabilities || return 1
	grants_v1=1
	mkdir -m700 /tmp/campuswrt 2>/dev/null || {
		[ ! -L /tmp/campuswrt ] && [ "$(stat -c %u:%a /tmp/campuswrt)" = 0:700 ] || return 1
	}
	network_get_device cg_lan lan || return 1
	read -r cg_idx < "/sys/class/net/$cg_lan/ifindex" || return 1
	local resolved
	resolved="$(cg_resolve_offload_mode "${flow_offload_mode:-strict}" "$ttl_enabled" "$ipid_enabled" "$dscp_zero")" || return 1
	identity="$(ucode /lib/campusguard/budget.uc "$tier" "$reserve" "$mode" "$pc_q_start" "$mb_q_start" \
		"$uarf_queues" "$dual_q_cnt" "$maxlen" "$session_limit" "$shard_cap" "$rcvbuf" \
		"$ecn_policy" "$cg_idx" "$qos_enabled" "${1:-start}" "${resolved%|*}")" || return 1
	read -r operation_id generation standalone <<END
$identity
END
	[ "${#operation_id}" -eq 32 ] && [ "$generation" -gt 0 ]
}

cg_dispatch_ready() {
	ucode /lib/campusguard/ready.uc "$operation_id" "$generation" 2>/dev/null
}
