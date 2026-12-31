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
		track_child "$!"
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
		track_child "$!"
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
	for pid in "${pids[@]}"; do owned_child "$pid" && kill -INT "$pid"; wait "$pid"; unset 'children[$pid]'; done
	[[ "$drained" == 1 ]] || return 1
	for name in lan 1 2; do
		grep -q '^0 packets dropped by kernel' "$WORK/$name.ready"
		tcpdump -nn -A -r "$WORK/$name.cap" > "$WORK/$name.trace" 2>/dev/null
	done
	python3 "$transit" verify "$WORK" "$leg" "$nonce"
	pass "${3:-leg_$leg}" "Verified LAN, translated tuple and independent backend $leg"
}

vm_dns_fixture() {
	# Use an isolated TLS resolver with a one-run trust anchor. Only the
	# public certificate enters the guest. Do not depend on external DNS.
	openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=cwrt.test \
		-addext 'subjectAltName=IP:10.88.1.1' -keyout "$WORK/doh.key" -out "$WORK/doh.pem" 2>/dev/null
	ip netns exec ns_cg_w1 python3 - "$WORK" <<'PY' &
import http.server, ssl, sys, pathlib
base = pathlib.Path(sys.argv[1])
class DNS(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers['Content-Length'])
        if not 16 <= size <= 4096:
            return self.send_error(400)
        packet = self.rfile.read(size)
        end = packet.index(b'\0', 12) + 5
        hit = packet[12:end].lower() == b'\x06health\x04cwrt\x04test\x00\x00\x01\x00\x01'
        answer = bytes.fromhex('c00c000100010000000a0004c000020a') if hit else b''
        flags = bytes.fromhex('81800001000100000000' if hit else '81830001000000000000')
        result = packet[:2] + flags + packet[12:end] + answer
        self.send_response(200)
        self.send_header('Content-Type', 'application/dns-message')
        self.send_header('Content-Length', str(len(result)))
        self.end_headers()
        self.wfile.write(result)
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(('10.88.1.1', 8443), DNS)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(base/'doh.pem', base/'doh.key')
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
	track_child "$!"
	vm_ssh "set -e
		cat >> /etc/ssl/certs/ca-certificates.crt <<'PEM'
$(cat "$WORK/doh.pem")
PEM
		uci set campusguard.main.doh_preset=custom
		uci set campusguard.main.doh_primary_url=https://10.88.1.1:8443/dns-query
		uci set campusguard.main.doh_primary_bootstrap=10.88.1.1
		uci -q delete campusguard.main.doh_secondary_url || true
		uci set campusguard.main.dns_probe_name=health.cwrt.test
		uci set campusguard.main.dns_probe_answer=192.0.2.10
		uci commit campusguard
		/etc/init.d/campusguard reload
		ucode /lib/campusguard/dns_probe.uc health.cwrt.test 192.0.2.10 1"
	pass dns_proxy 'Configured answer through local HTTPS proxy and dnsmasq'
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
	pass rpc_acl 'HTTP read-only RPC union and denied jobs'
}

vm_pressure() {
	local pc mb start end avail low=2147483647 worst=0
	: > "$WORK/pc.samples"
	: > "$WORK/mb.samples"
	ip netns exec ns_cg_pc python3 "$transit" continuity 1 "$WORK/pc.samples" &
	pc=$!
	track_child "$pc"
	ip netns exec ns_cg_mb python3 "$transit" continuity 2 "$WORK/mb.samples" &
	mb=$!
	track_child "$mb"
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
		owned_child "$pc" && kill "$pc" 2>/dev/null || true
		owned_child "$mb" && kill "$mb" 2>/dev/null || true
		return 1
	fi
	for tick in {1..10}; do
		case "$tick" in
			3) fault_start="$(python3 -c 'import time; print(time.monotonic_ns())')"; ip netns exec ns_cg_w2 nft "add table inet fault; add chain inet fault input { type filter hook input priority -10; policy accept; }; add rule inet fault input tcp dport 18080 drop" ;;
			5) ip netns exec ns_cg_w2 nft delete table inet fault; fault_end="$(python3 -c 'import time; print(time.monotonic_ns())')" ;;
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
	owned_child "$pc" && owned_child "$mb" || return 1
	kill "$pc" "$mb"
	wait "$pc" || true
	wait "$mb" || true
	unset 'children[$pc]' 'children[$mb]'
	grep -q 'held continued' "$WORK/pc.samples"
	grep -q 'new continued' "$WORK/mb.samples"
	! grep -Eq 'reset|timeout' "$WORK/pc.samples" || return 1
	grep -Eq 'reset|timeout' "$WORK/mb.samples"
	awk -v start="$fault_start" -v end="$fault_end" '
		$1>=start && $1<end && ($3=="timeout" || $3=="reset") { loss=1 }
		$1>end && $2=="new" && $3=="continued" { recovered=1 }
		END {exit !(loss && recovered)}' "$WORK/mb.samples"
	printf 'KVM_METRIC minimum_available_kib=%s\nKVM_METRIC maximum_management_ms=%s\n' "$low" "$worst"
	pass reserve 'Unaffected held and fresh TCP, fault recovery and management reserve'
}

# Replay a data-only predecessor archive on a disabled fixture interface.
# No real credential, site configuration or interface is exported.
vm_migration() {
	vm_ssh 'set -e
		test -f /etc/campusguard/.migrated_v1
		grep -Fxq /etc/campusguard/dhcp.json /lib/upgrade/keep.d/campusguard
		grep -Fxq /etc/campusguard/dns.json /lib/upgrade/keep.d/campusguard
		! uci -q get network.cwrt_fixture
		uci set network.cwrt_fixture=interface
		uci set network.cwrt_fixture.proto=dhcp
		uci set network.cwrt_fixture.disabled=1
		uci set network.cwrt_fixture.vendorid="MSFT 5.0"
		uci set network.cwrt_fixture.sendclientid=hardware
		uci commit network
		umask 077
		cd /tmp
		printf "%s\n" hostname=before vendorid=original reqopts=1 defaultreqopts=1 classlessroute=1 sendclientid=0 > dhcp_orig_cwrt_fixture.env
		tar czf predecessor.tgz dhcp_orig_cwrt_fixture.env
		tar xzf predecessor.tgz -C /etc/campusguard
		ucode /lib/campusguard/preimage.uc dhcp apply cwrt_fixture after "MSFT 5.0" "1 3"
		test -f /etc/campusguard/dhcp.json
		sysupgrade -l | grep -q "etc/campusguard/dhcp.json"
		ucode /lib/campusguard/preimage.uc dhcp apply cwrt_fixture after "MSFT 5.0" "1 3"'
	vm_reboot migration_boot
	vm_ssh 'set -e
		ucode /lib/campusguard/preimage.uc dhcp restore cwrt_fixture
		ucode /lib/campusguard/preimage.uc dhcp restore cwrt_fixture
		uci get network.cwrt_fixture.vendorid | grep -Fxq original
		uci get network.cwrt_fixture.hostname | grep -Fxq before
		uci delete network.cwrt_fixture
		uci commit network'
	pass migration 'Synthetic predecessor import, replay and disable'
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
			vm_transit 1 ns_cg_pc "${1}_leg"
			pass "$1" 'Overlay reboot with new boot identity and fresh transit'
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
	pass denial 'Denied ingress counted with no backend receipt'
}
