#!/bin/bash
# SPDX-License-Identifier: MIT
# Sourced inside a private network and mount namespace, once per memory tier.
transit="$SCRIPT_DIR/probe/transit.py"
vm_gateways() {
	for leg in 1 2; do
		ns="ns_cg_w$leg"
		ip netns add "$ns"
		ip link add "gw$leg" type veth peer name eth0 netns "$ns"
		ip link set "gw$leg" master "br_cg_w$leg"
		ip link set "gw$leg" up
		ip -n "$ns" link set lo up
		ip -n "$ns" link set eth0 up
		ip -n "$ns" addr add "10.88.$leg.1/24" dev eth0
		ip -n "$ns" addr add 203.0.113.10/32 dev lo
		: > "$WORK/$leg.jsonl"
		ip netns exec "$ns" python3 "$transit" serve "$leg" "$WORK/$leg.jsonl" &
	done
}

vm_transit() {
	local leg="$1" client="$2" nonce name iface
	local -a pids=()
	nonce="$(openssl rand -hex 16)"
	for name in lan 1 2; do
		iface="br_cg_w$name"
		[[ "$name" != lan ]] || iface=br_cg_lan
		: > "$WORK/$name.ready"
		tcpdump --immediate-mode -Z root -U -i "$iface" -nn -s256 -c 128 -w "$WORK/$name.cap" \
			'tcp port 18080 and dst host 203.0.113.10' 2>"$WORK/$name.ready" &
		pids+=("$!")
		for _ in {1..30}; do
			grep -q 'listening on' "$WORK/$name.ready" && break
			sleep .1
		done
		grep -q 'listening on' "$WORK/$name.ready"
	done
	ip netns exec "$client" python3 "$transit" sample "$leg" "$nonce" > "$WORK/response"
	local drained=0
	for _ in {1..40}; do
		if grep -aqF "$nonce" "$WORK/lan.cap" && grep -aqF "$nonce" "$WORK/$leg.cap" &&
		   grep -qF "$nonce" "$WORK/response" && grep -qF "$nonce" "$WORK/$leg.jsonl"; then
			drained=1
			break
		fi
		sleep .1
	done
	for pid in "${pids[@]}"; do kill -INT "$pid"; wait "$pid"; done
	[[ "$drained" == 1 ]] || return 1
	for name in lan 1 2; do
		grep -q '^0 packets dropped by kernel' "$WORK/$name.ready"
		tcpdump -nn -A -r "$WORK/$name.cap" > "$WORK/$name.trace" 2>/dev/null
	done
	python3 "$transit" verify "$WORK" "$leg" "$nonce"
	pass "Verified LAN, translated tuple and independent backend $leg"
}

vm_rpc_ready() {
	for _ in {1..30}; do
		if vm_ssh 'ubus -t 1 call session list >/dev/null && ubus -t 1 call luci.campusauth summary_v2' 4 2>/dev/null |
			grep -q '"schema_version"'; then return 0; fi
		sleep .2
	done
	return 1
}

vm_wizard() {
	local password hash
	password="$(openssl rand -hex 16)"
	hash="$(printf '%s\n' "$password" | openssl passwd -6 -stdin)"
	vm_ssh "uci set rpcd.cwrt_wizard=login
		uci set rpcd.cwrt_wizard.username=cwrt_wizard
		uci set rpcd.cwrt_wizard.password='$hash'
		uci add_list rpcd.cwrt_wizard.read=campuswrt-operate
		uci add_list rpcd.cwrt_wizard.write=campuswrt-operate
		uci commit rpcd && /etc/init.d/rpcd restart" || return 1
	local rc=0
	vm_rpc_ready && vm_ssh "ucode - <<'WIZARD'
const login_password='$password';
$(cat "$SCRIPT_DIR/probe/wizard.uc")
WIZARD" 285 | grep -q '^WIZARD_APPLIED_AND_ROLLED_BACK' || rc=1
	vm_ssh 'uci delete rpcd.cwrt_wizard && uci commit rpcd && /etc/init.d/rpcd restart' || return 1
	vm_rpc_ready && return "$rc"
	return 1
}

vm_acl() {
	local password hash
	password="$(openssl rand -hex 16)"
	hash="$(printf '%s\n' "$password" | openssl passwd -6 -stdin)"
	vm_ssh "uci set rpcd.cwrt_test=login; uci set rpcd.cwrt_test.username=cwrt_test
		uci set rpcd.cwrt_test.password='$hash'
		uci add_list rpcd.cwrt_test.read=campuswrt-read
		uci set campusauth.weblogin.username=CWRT_CANARY
		uci commit rpcd; uci commit campusauth; /etc/init.d/rpcd restart"
	vm_rpc_ready
	printf '%s\n' "$password" | python3 "$SCRIPT_DIR/probe/acl.py"
	vm_ssh 'uci delete rpcd.cwrt_test; uci commit rpcd; /etc/init.d/rpcd restart'
	vm_rpc_ready
	pass 'HTTP read-only RPC union and denied jobs'
}

vm_pressure() {
	local pc mb start end avail low=2147483647 worst=0
	: > "$WORK/pc.samples"
	: > "$WORK/mb.samples"
	ip netns exec ns_cg_pc python3 "$transit" continuity 1 "$WORK/pc.samples" &
	pc=$!
	ip netns exec ns_cg_mb python3 "$transit" continuity 2 "$WORK/mb.samples" &
	mb=$!
	local started=0
	for _ in {1..50}; do
		kill -0 "$pc" "$mb" 2>/dev/null || break
		if grep -q 'held continued' "$WORK/pc.samples" && grep -q 'new continued' "$WORK/pc.samples" &&
		   grep -q 'held continued' "$WORK/mb.samples" && grep -q 'new continued' "$WORK/mb.samples"; then
			started=1
			break
		fi
		sleep .1
	done
	if [[ "$started" != 1 ]]; then
		kill "$pc" "$mb" 2>/dev/null || true
		return 1
	fi
	for tick in {1..10}; do
		case "$tick" in
			3) ip netns exec ns_cg_w2 nft "add table inet fault; add chain inet fault input { type filter hook input priority -10; policy accept; }; add rule inet fault input tcp dport 18080 drop" ;;
			5) ip netns exec ns_cg_w2 nft delete table inet fault ;;
			7) vm_ssh '/etc/init.d/campusguard reload' ;;
		esac
		start="$(date +%s%3N)"
		avail="$(vm_ssh "awk '/^MemAvailable:/ {print \$2}' /proc/meminfo" | tr -d '\r\n ')"
		end="$(date +%s%3N)"
		[[ "$avail" =~ ^[0-9]+$ && "$avail" -ge "$RESERVE_KIB" && "$((end-start))" -le 3000 ]]
		(( avail >= low )) || low=$avail
		(( end-start <= worst )) || worst=$((end-start))
		sleep 1
	done
	kill "$pc" "$mb"
	grep -q 'held continued' "$WORK/pc.samples"
	grep -q 'new continued' "$WORK/mb.samples"
	! grep -Eq 'reset|timeout' "$WORK/pc.samples" || return 1
	grep -Eq 'reset|timeout' "$WORK/mb.samples"
	tail -6 "$WORK/mb.samples" | grep -q 'new continued'
	printf 'KVM_METRIC minimum_available_kib=%s\nKVM_METRIC maximum_management_ms=%s\n' "$low" "$worst"
	pass 'Unaffected held and fresh TCP, fault recovery and management reserve'
}

vm_reboot() {
	local old new
	old="$(vm_ssh 'cat /proc/sys/kernel/random/boot_id' | tr -d '\r\n')"
	vm_ssh 'sync; reboot' || true
	for _ in {1..90}; do
		sleep 2
		new="$(vm_ssh 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r\n' || true)"
		if [[ "$new" =~ ^[0-9a-f-]{36}$ && "$old" != "$new" ]]; then
			vm_ssh 'nft list chain inet campusguard forward_guard >/dev/null' || continue
			vm_transit 1 ns_cg_pc
			pass 'Overlay reboot with new boot identity and fresh transit'
			return 0
		fi
	done
	return 1
}

vm_denial() {
	local nonce start end
	nonce="$(openssl rand -hex 16)"
	start="$(wc -l < "$WORK/1.jsonl")-$(wc -l < "$WORK/2.jsonl")"
	vm_ssh 'nft add table inet campus_test &&
		nft "add chain inet campus_test deny { type filter hook forward priority -25; policy accept; }" &&
		nft add rule inet campus_test deny ip saddr 192.168.100.101 ip daddr 203.0.113.10 tcp dport 18080 counter drop'
	if ip netns exec ns_cg_pc python3 "$transit" sample 1 "$nonce" >/dev/null 2>&1; then
		fail 'Denied control reached backend'
		return 1
	fi
	vm_ssh 'nft list chain inet campus_test deny' | grep -Eq 'counter packets [1-9][0-9]* bytes .*drop'
	end="$(wc -l < "$WORK/1.jsonl")-$(wc -l < "$WORK/2.jsonl")"
	[[ "$start" == "$end" ]]
	vm_ssh 'nft delete table inet campus_test'
	pass 'Denied ingress counted with no backend receipt'
}
