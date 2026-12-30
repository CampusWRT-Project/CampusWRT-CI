#!/bin/sh
# SPDX-License-Identifier: MIT
# Runtime DNS telemetry blocklist, campus DHCP DNS passthrough & DoH/AAAA hygiene

. /lib/functions.sh
. /lib/functions/network.sh

CG_DNS_CONF="/tmp/dnsmasq.d/campusguard.conf"
CG_DNS_MANAGED="/etc/campusguard/dns_managed"
CG_DNS_ORIG="/etc/campusguard/dns_orig_servers"
CG_DNS_BAK="/tmp/campusguard/campusguard.conf.bak"
CG_CUSTOM_GAME_DOMAINS="/etc/campusguard/custom_game_domains.list"

cg_valid_bootstrap() {
	local addr
	case "$1" in ''|*[!0-9.,]*|,*|*,|*,,*) return 1 ;; esac
	local IFS=,
	# The validation above limits the split to digits and address separators.
	# shellcheck disable=SC2086
	set -- $1
	for addr in "$@"; do
		cg_valid_ipv4 "$addr" || return 1
	done
}

_cg_dns_snapshot() {
	local tmp srv servers noresolv
	[ -f "$CG_DNS_ORIG" ] && return 0
	mkdir -p /etc/campusguard || return 1
	tmp="$(mktemp "$CG_DNS_ORIG.XXXXXX")" || return 1
	(
		set -f
		servers="$(uci -q get dhcp.@dnsmasq[0].server)"
		noresolv="$(uci -q get dhcp.@dnsmasq[0].noresolv)"
		for srv in $servers; do
			# Legacy managed installations have no snapshot. Do not restore
			# noresolv=1 with only a stopped proxy as the upstream.
			case "$srv" in
				127.0.0.1#5053|127.0.0.1#5054)
					if [ -f "$CG_DNS_MANAGED" ]; then
						noresolv=0
						continue
					fi
					;;
			esac
			printf 'server=%s\n' "$srv" || exit 1
		done
		printf 'noresolv=%s\n' "$noresolv" || exit 1
	) > "$tmp" && mv "$tmp" "$CG_DNS_ORIG" || { rm -f "$tmp"; return 1; }
}

_cg_dns_servers() {
	local srv current
	current="$(uci -q get dhcp.@dnsmasq[0].server)"
	[ "$current" != "$*" ] || return 0
	[ -z "$current" ] || uci -q delete dhcp.@dnsmasq[0].server || return 1
	for srv in "$@"; do
		uci add_list "dhcp.@dnsmasq[0].server=$srv" || return 1
	done
	changed_dhcp=1
}

_cg_dns_restore() {
	local entry orig=""
	[ -f "$CG_DNS_ORIG" ] || return 0
	set --
	while IFS= read -r entry; do
		case "$entry" in
			server=*) set -- "$@" "${entry#server=}" ;;
			noresolv=*) orig="${entry#noresolv=}" ;;
		esac
	done < "$CG_DNS_ORIG"
	_cg_dns_servers "$@" || return 1
	if [ "$cleanup" = 1 ] && [ "$(uci -q get dhcp.@dnsmasq[0].noresolv)" != "$orig" ]; then
		if [ -n "$orig" ]; then
			uci set "dhcp.@dnsmasq[0].noresolv=$orig" || return 1
		else
			uci -q delete dhcp.@dnsmasq[0].noresolv || return 1
		fi
		changed_dhcp=1
	fi
}

_cg_dns_listener() {
	awk -v secondary="${s_url:+1}" '
		$4 == "0A" || $4 == "07" {
			if ($2 == "0100007F:13BD") primary=1
			if ($2 == "0100007F:13BE") backup=1
		}
		END {exit !(primary && (!secondary || backup))}
	' /proc/net/tcp /proc/net/udp
}

_cg_dns_options() {
	if [ "${dns_hijack:-1}" = 1 ]; then
		if [ "$(uci -q get dhcp.@dnsmasq[0].dns_redirect)" = 1 ]; then
			grep -qx 'dns_redirect=1' "$CG_DNS_ORIG" || echo dns_redirect=1 >> "$CG_DNS_ORIG" || exit 1
			uci set dhcp.@dnsmasq[0].dns_redirect='0' || exit 1
			changed_dhcp=1
		fi
	elif grep -qx 'dns_redirect=1' "$CG_DNS_ORIG" && [ "$(uci -q get dhcp.@dnsmasq[0].dns_redirect)" != 1 ]; then
		uci set dhcp.@dnsmasq[0].dns_redirect='1' || exit 1
		changed_dhcp=1
	fi

	if [ "$(uci -q get dhcp.@dnsmasq[0].confdir)" != "/tmp/dnsmasq.d" ]; then
		uci set dhcp.@dnsmasq[0].confdir='/tmp/dnsmasq.d' || return 1
		changed_dhcp=1
	fi

	local eff_filter_aaaa="$filter_aaaa"
	if [ "$ipv6_guard" = "0" ] && [ "$ipv6_nat66" = "1" ]; then
		eff_filter_aaaa="0"
	fi
	local cur_aaaa cur_https
	cur_aaaa="$(uci -q get dhcp.@dnsmasq[0].filter_aaaa)"
	if [ "$cur_aaaa" != "$eff_filter_aaaa" ]; then
		uci set "dhcp.@dnsmasq[0].filter_aaaa=${eff_filter_aaaa}" || return 1
		changed_dhcp=1
	fi
	cur_https="$(uci -q get dhcp.@dnsmasq[0].filter_https)"
	if [ "$cur_https" != "0" ]; then
		uci set dhcp.@dnsmasq[0].filter_https='0' || return 1
		changed_dhcp=1
	fi
	# Clamp overly aggressive upstream ROM cache TTLs (e.g. 3600s) so rotated/dead CDN IPs do not stall apps for an hour
	local cur_min_ttl cur_stale_ttl
	cur_min_ttl="$(uci -q get dhcp.@dnsmasq[0].min_cache_ttl)"
	case "$cur_min_ttl" in
		''|*[!0-9]*) ;;
		*)
			if [ "$cur_min_ttl" -gt 120 ]; then
				uci set dhcp.@dnsmasq[0].min_cache_ttl='60' || return 1
				changed_dhcp=1
			fi
			;;
	esac
	cur_stale_ttl="$(uci -q get dhcp.@dnsmasq[0].use_stale_cache)"
	case "$cur_stale_ttl" in
		''|*[!0-9]*) ;;
		*)
			if [ "$cur_stale_ttl" -gt 600 ]; then
				uci set dhcp.@dnsmasq[0].use_stale_cache='300' || return 1
				changed_dhcp=1
			fi
			;;
	esac

	if [ "$dns_upstream_mode" = "campus_dhcp" ]; then
		if [ "$(uci -q get dhcp.@dnsmasq[0].noresolv)" != "0" ]; then
			uci set dhcp.@dnsmasq[0].noresolv='0' || return 1
			changed_dhcp=1
		fi
		_cg_dns_restore || return 1
	elif [ -x /etc/init.d/https-dns-proxy ]; then
		set -- "127.0.0.1#5053"
		[ -z "$s_url" ] || set -- "$@" "127.0.0.1#5054"
		_cg_dns_servers "$@" || return 1
		if [ "$(uci -q get dhcp.@dnsmasq[0].noresolv)" != "1" ]; then
			uci set dhcp.@dnsmasq[0].noresolv='1' || return 1
			changed_dhcp=1
		fi
	fi
}

cg_apply_dns_rules() (
	local mode="$1"
	local telemetry="$2"
	local filter_aaaa="$3"
	local ntp_hijack="$4"
	local dpi_split="${5:-1}"
	local campus_dns_pass="${6:-1}"
	local wan_iface="${7:-wan}"
	local dns_upstream_mode="${8:-doh}"
	local block_httpdns="${9:-smart}"
	case "$block_httpdns" in
		strict|2) block_httpdns="strict" ;;
		0|off|false|no) block_httpdns="0" ;;
		*) block_httpdns="smart" ;;
	esac
	local block_pcdn="${10:-1}"
	local ipv6_guard="${11:-1}"
	local ipv6_nat66="${12:-0}"
	local changed_dhcp=0 changed_include=0 pending=/tmp/campusguard/dns_restart_pending
	local changed_sys=0

	local doh_tmp="" tmpf="" marker_tmp="" cleanup=0 family=auto
	lock /tmp/campusguard-dns.lock || exit 1
	trap 'rm -f "$doh_tmp" "$tmpf" "$marker_tmp"; lock -u /tmp/campusguard-dns.lock' EXIT
	mkdir -p /tmp/dnsmasq.d /tmp/campusguard || exit 1
	[ "$ipv6_guard" != 1 ] || family=4
	_cg_dns_snapshot || exit 1
	if [ "$dns_upstream_mode" != campus_dhcp ]; then
		if [ -x /etc/init.d/https-dns-proxy ]; then
			# Reconcile /etc/config/https-dns-proxy directly from CampusGuard UCI so
			# luci-app-https-dns-proxy is unnecessary and CampusGuard is the single owner
			# of dnsmasq upstream + DoT/DoQ/HttpDNS firewall policy.
			local doh_preset p_url p_boot s_url s_boot
			doh_preset="$(uci -q get campusguard.main.doh_preset || echo cn_dual)"
			case "$doh_preset" in
				ali_only)
					p_url="https://223.5.5.5/dns-query"
					p_boot="223.5.5.5,223.6.6.6"
					s_url=""
					s_boot=""
					;;
				tencent_only)
					p_url="https://1.12.12.12/dns-query"
					p_boot="119.29.29.29,119.28.28.28"
					s_url=""
					s_boot=""
					;;
				cf_google)
					p_url="https://1.1.1.1/dns-query"
					p_boot="1.1.1.1,1.0.0.1"
					s_url="https://8.8.8.8/dns-query"
					s_boot="8.8.8.8,8.8.4.4"
					;;
				custom)
					p_url="$(uci -q get campusguard.main.doh_primary_url || echo https://223.5.5.5/dns-query)"
					p_boot="$(uci -q get campusguard.main.doh_primary_bootstrap || echo 223.5.5.5,223.6.6.6)"
					s_url="$(uci -q get campusguard.main.doh_secondary_url || true)"
					s_boot="$(uci -q get campusguard.main.doh_secondary_bootstrap || true)"
					case "$p_url" in *[[:space:][:cntrl:]]*|*\'*|*\"*|*\\*) p_url="" ;; https://?*) ;; *) p_url="" ;; esac
					case "$s_url" in *[[:space:][:cntrl:]]*|*\'*|*\"*|*\\*) s_url="" ;; https://?*) ;; *) s_url="" ;; esac
					cg_valid_bootstrap "$p_boot" || p_boot=""
					cg_valid_bootstrap "$s_boot" || s_boot=""
					[ -n "$p_url" ] || p_url="https://223.5.5.5/dns-query"
					[ -n "$p_boot" ] || p_boot="223.5.5.5,223.6.6.6"
					;;
				cn_dual|*)
					p_url="https://223.5.5.5/dns-query"
					p_boot="223.5.5.5,223.6.6.6"
					s_url="https://1.12.12.12/dns-query"
					s_boot="119.29.29.29,119.28.28.28"
					;;
			esac

			doh_tmp="$(mktemp /tmp/campusguard-doh.XXXXXX)" || exit 1
			cat > "$doh_tmp" <<EOF || exit 1

config main 'config'
	option canary_domains_icloud '0'
	option canary_domains_mozilla '0'
	option dnsmasq_config_update '-'
	option force_dns '0'
	option notrack_dns '1'
	option procd_trigger_wan6 '0'
	option user 'nobody'
	option group 'nogroup'
	option listen_addr '127.0.0.1'
	option force_ip_family '${family}'

config https-dns-proxy
	option resolver_url '${p_url}'
	option bootstrap_dns '${p_boot}'
	option listen_addr '127.0.0.1'
	option listen_port '5053'
	option user 'nobody'
	option group 'nogroup'
EOF
			if [ -n "$s_url" ]; then
				cat >> "$doh_tmp" <<EOF || exit 1

config https-dns-proxy
	option resolver_url '${s_url}'
	option bootstrap_dns '${s_boot:-119.29.29.29,119.28.28.28}'
	option listen_addr '127.0.0.1'
	option listen_port '5054'
	option user 'nobody'
	option group 'nogroup'
EOF
			fi

			local doh_changed=0 proxy_failed=0 previous=/tmp/campusguard/proxy.bak
			if [ ! -f /etc/config/https-dns-proxy ] || ! cmp -s "$doh_tmp" /etc/config/https-dns-proxy; then
				rm -f "$previous" || exit 1
				[ ! -f /etc/config/https-dns-proxy ] || cp -p /etc/config/https-dns-proxy "$previous" || exit 1
				: > /tmp/campusguard/doh_restart_pending || exit 1
				rm -f /tmp/.uci/https-dns-proxy
				mv -f "$doh_tmp" /etc/config/https-dns-proxy || exit 1
				doh_changed=1
			else
				rm -f "$doh_tmp"
			fi

			if [ "$doh_changed" -eq 1 ] || [ -f /tmp/campusguard/doh_restart_pending ]; then
				/etc/init.d/https-dns-proxy enable >/dev/null 2>&1 &&
					/etc/init.d/https-dns-proxy restart >/dev/null 2>&1 || proxy_failed=1
			elif ! pidof https-dns-proxy >/dev/null 2>&1; then
				/etc/init.d/https-dns-proxy enable >/dev/null 2>&1 &&
					/etc/init.d/https-dns-proxy start >/dev/null 2>&1 || proxy_failed=1
			fi

			# Explicitly wire dnsmasq upstream to active local https-dns-proxy listeners
			local tries=0
			while [ "$proxy_failed" = 0 ] && ! _cg_dns_listener; do
				[ "$tries" -lt 3 ] || { proxy_failed=1; break; }
				sleep 1
				tries=$((tries + 1))
			done
			if [ "$proxy_failed" = 1 ]; then
				logger -p daemon.err -t campusguard "DoH startup or listener check failed; retaining previous upstreams"
				: > /tmp/campusguard/doh_restart_pending
				if [ -f "$previous" ]; then
					mv "$previous" /etc/config/https-dns-proxy && /etc/init.d/https-dns-proxy restart >/dev/null 2>&1
				fi
				exit 1
			fi
			rm -f "$previous" /tmp/campusguard/doh_restart_pending || exit 1
		else
			logger -p daemon.err -t campusguard "DoH proxy unavailable; retaining previous upstreams"
			exit 1
		fi
	fi

	rm -f "$CG_DNS_BAK"
	if [ "$telemetry" = "1" ] || [ "$block_httpdns" != "0" ] || [ "$block_pcdn" = "1" ] || [ "$dpi_split" = "1" ] || [ "$campus_dns_pass" = 1 ] || [ "$dns_upstream_mode" = campus_dhcp ]; then
		tmpf="$(mktemp /tmp/campusguard-dns.XXXXXX)" || exit 1
		if [ "$telemetry" = "1" ]; then
			cat >> "$tmpf" <<'EOF'
# CampusGuard anti-telemetry & sharing-probe blocklist
address=/android.bugly.qq.com/0.0.0.0
address=/ios.bugly.qq.com/0.0.0.0
address=/rqd.uu.qq.com/0.0.0.0
address=/otheve.beacon.qq.com/0.0.0.0
address=/astrategy.beacon.qq.com/0.0.0.0
address=/h.trace.qq.com/0.0.0.0
address=/mobilelog.upqzfile.com/0.0.0.0
address=/dig.bdurl.net/0.0.0.0
address=/hmma.baidu.com/0.0.0.0
address=/log.snssdk.com/0.0.0.0
address=/mon.snssdk.com/0.0.0.0
address=/data.mistat.xiaomi.com/0.0.0.0
address=/metrics.data.hicloud.com/0.0.0.0
address=/btrace.qq.com/0.0.0.0
address=/rs1.qq.com/0.0.0.0
address=/rs2.qq.com/0.0.0.0
address=/ts1.qq.com/0.0.0.0
address=/ts2.qq.com/0.0.0.0
address=/epdg.epc.mnc011.mcc460.pub.3gppnetwork.org/0.0.0.0
server=/in-addr.arpa/
server=/ip6.arpa/
server=/ipv4only.arpa/
EOF
			if [ "$mode" = "single_mb" ]; then
				cat >> "$tmpf" <<'EOF'
address=/www.msftncsi.com/131.107.255.255
address=/dns.msftncsi.com/131.107.255.255
address=/www.msftconnecttest.com/2.19.198.170
EOF
			fi
		fi

		if [ "$block_httpdns" != "0" ]; then
			cat >> "$tmpf" <<'EOF'
# CampusGuard App HttpDNS & iCloud Private-Relay guard (NXDOMAIN forces apps back to router dnsmasq)
address=/mask.icloud.com/
address=/mask-h2.icloud.com/
# App proprietary HttpDNS SDK endpoints
address=/httpdns.aliyuncs.com/
address=/httpdns-api.aliyuncs.com/
address=/httpdns.danuoyi.tbcache.com/
address=/httpdns.alicdn.com/
address=/httpdns.baidu.com/
address=/httpsdns.baidu.com/
address=/httpdns.baidubce.com/
address=/httpdns.bcelive.com/
address=/httpdns.volcengineapi.com/
address=/httpdns.n.netease.com/
address=/httpdns.music.163.com/
address=/httpdns.bilivideo.com/
address=/httpdns.meituan.com/
address=/httpdns.jd.com/
address=/httpdns.c.cdnhwc2.com/
address=/kuaishou.httpdns.pro/
address=/httpdns.mi.com/
address=/httpdns.cal.miui.com/
address=/httpdns.platform.dbankcloud.com/
address=/httpdns.push.oppomobile.com/
address=/httpdns.ocloud.oppomobile.com/
address=/httpdns.vivo.com.cn/
EOF
			if [ "$block_httpdns" = "strict" ]; then
				cat >> "$tmpf" <<'EOF'
# Strict mode: also block browser/client public DoH/DoT bootstrap domains
address=/use-application-dns.net/
address=/dns.google/
address=/dns.google.com/
address=/cloudflare-dns.com/
address=/one.one.one.one/
address=/mozilla.cloudflare-dns.com/
address=/dns.quad9.net/
address=/dns.adguard.com/
address=/dns.adguard-dns.com/
address=/doh.opendns.com/
address=/dns.nextdns.io/
address=/dns.alidns.com/
address=/doh.pub/
address=/sm2.doh.pub/
address=/dot.pub/
address=/dns.pub/
address=/doh.360.cn/
EOF
			fi
		fi

		if [ "$block_pcdn" = "1" ]; then
			cat >> "$tmpf" <<'EOF'
# CampusGuard background PCDN / P2P upload tracker guard (prevents abnormal high-concurrency UDP bans & keeps live streams on clean edge CDNs)
address=/szbdyd.com/
address=/xycdn.com/
address=/onethingpcs.com/
address=/mcdn.bilivideo.cn/
address=/mcdn.bilivideo.com/
address=/pcdn.bilivideo.cn/
address=/pcdn.bilivideo.com/
address=/p2p.bilivideo.com/
address=/p2p.douyucdn.cn/
address=/pcdn.douyucdn.cn/
address=/p2p.douyu.com/
address=/p2p.huya.com/
address=/pcdn.huya.com/
address=/vcloud-p2p.com/
address=/p2p.kuaishou.com/
address=/pcdn.yximgs.com/
address=/pcdn.xmcdn.com/
address=/stun.hitv.com/
address=/p2p.baidubce.com/
EOF
		fi

		if [ "$dpi_split" = "1" ]; then
			cat >> "$tmpf" <<'EOF'
# CampusGuard DPI-style nftset traffic classification (mirrors dpimark.ko)
# 1. Game patch/resource CDNs, storefronts, anti-cheat & game servers -> bypass UARF NFQUEUE & fast-path flowtable (L3 TTL/IPID stays active)
nftset=/down.qq.com/down-update.qq.com/downv6.qq.com/dldir1.qq.com/dnet.mb.qq.com/dlied1.qq.com/dlied4.qq.com/dlied5.qq.com/dlied6.qq.com/game.gtimg.cn/down.myapp.com/tcdnlive.com/qqgamecdn.com/mgame.qq.com/4#inet#campusguard#game_cdn_ips
nftset=/dlied1.myapp.com/dlied2.myapp.com/dlied3.myapp.com/dlied4.myapp.com/dlied5.myapp.com/dlied5sdk.myapp.com/sqdd.myapp.com/tcdn.qq.com/cdn-go.cn/4#inet#campusguard#game_cdn_ips
nftset=/gcloudsdk.com/gcloud.qq.com/gcloudcs.com/gcloudsvcs.com/gcld.qq.com/smoba.qq.com/pvp.qq.com/sgame.qq.com/sgameglobal.com/msdk.qq.com/itop.qq.com/puffer.qq.com/dolphin.qq.com/tcdnos.com/igame.qq.com/ingame.qq.com/tgpa.qq.com/4#inet#campusguard#game_cdn_ips
nftset=/wegame.com/wegame.com.cn/tgp.qq.com/rail.qq.com/game.qq.com/qt.qq.com/ptlogin2.qq.com/4#inet#campusguard#game_cdn_ips
nftset=/anticheatexpert.com/gamesafe.qq.com/ace.qq.com/tguard.qq.com/tp.qq.com/pvp.ingame.qq.com/val.qq.com/valorant.qq.com/val-api.qq.com/4#inet#campusguard#game_cdn_ips
nftset=/biligame.net/biligame.com/manjuu.com/4#inet#campusguard#game_cdn_ips
nftset=/steamcontent.com/steamstatic.com/steamgames.com/steampowered.com/steamcommunity.com/valve.net/steamserver.net/4#inet#campusguard#game_cdn_ips
nftset=/mihoyo.com/yuanshen.com/hoyoverse.com/starrails.com/zenlesszonezero.com/mhyurl.cn/4#inet#campusguard#game_cdn_ips
nftset=/hypergryph.com/kurogames.com/nie.netease.com/gdl.netease.com/papegames.com/lilithgames.com/seasungames.com/4#inet#campusguard#game_cdn_ips
nftset=/perfectworld.com/pwrd.com/taptap.cn/taptap.com/4399.com/4#inet#campusguard#game_cdn_ips
nftset=/riotgames.com/riotgames.net/riotcdn.net/pvp.net/rgpub.io/lolesports.com/playvalorant.com/valorant.com/rdatas.com/vivox.com/4#inet#campusguard#game_cdn_ips
nftset=/epicgames.com/epicgames.dev/unrealengine.com/easy.ac/4#inet#campusguard#game_cdn_ips
nftset=/battle.net/blizzard.com/battlenet.com.cn/blzstatic.cn/4#inet#campusguard#game_cdn_ips
nftset=/ea.com/origin.com/ubisoft.com/ubi.com/rockstargames.com/battleye.com/4#inet#campusguard#game_cdn_ips
nftset=/playstation.net/playstation.com/sonyentertainmentnetwork.com/xboxlive.com/xbox.com/nintendo.net/nintendo.com/nintendowifi.net/4#inet#campusguard#game_cdn_ips
# 2. High-risk telemetry / PCDN probe UDP endpoints -> DROP in forward_guard
nftset=/udpolimenew.baidu.com/smw.ssad.qq.com/mi.gdt.qq.com/4#inet#campusguard#dpi_drop_udp_ips
# 2b. Live-streaming & video CDN acceleration -> marked 0x01000000 for CampusQoS P1-Media anti-stutter lane (keeps UARF UA safety intact)
nftset=/live-play.acgvideo.com/bilivideo.com/bilivideo.cn/bilivideo.net/hdslb.com/acgvideo.com/4#inet#campusguard#live_cdn_ips
nftset=/douyucdn.cn/douyucdn2.cn/douyucdn3.cn/huya.com/msstatic.com/hycdn.cn/4#inet#campusguard#live_cdn_ips
nftset=/douyinliving.com/bytefcdn.com/ibytedtos.com/zjcdn.com/kwimgs.com/yximgs.com/ttvnw.net/googlevideo.com/4#inet#campusguard#live_cdn_ips
EOF
			if [ "$mode" = "dual_split" ]; then
				cat >> "$tmpf" <<'EOF'
# 3. Dual-WAN OS & PC game pinning (prevents cross-OS leakage & VAL 5 dual-IP kicks on PC games)
nftset=/msftconnecttest.com/msftncsi.com/windowsupdate.com/update.microsoft.com/dl.delivery.mp.microsoft.com/officecdn.microsoft.com/4#inet#campusguard#pc_only_ips
nftset=/val.qq.com/valorant.qq.com/val-api.qq.com/wegame.com/wegame.com.cn/anticheatexpert.com/gamesafe.qq.com/ace.qq.com/riotgames.com/riotgames.net/riotcdn.net/pvp.net/rgpub.io/playvalorant.com/valorant.com/vivox.com/4#inet#campusguard#pc_only_ips
nftset=/icloud.com/apple.com/miui.com/hicloud.com/heytapmobi.com/heytapmobile.com/vivo.com.cn/samsungcloud.com/4#inet#campusguard#mobile_only_ips
EOF
			fi
			if [ -f "$CG_CUSTOM_GAME_DOMAINS" ]; then
				awk '
					{
						sub(/#.*/, "")
						sub(/^[[:space:]]+/, "")
						sub(/[[:space:]]+$/, "")
					}
					/^[A-Za-z0-9.-]+$/ && length <= 253 {
						print "nftset=/" $0 "/4#inet#campusguard#game_cdn_ips"
					}
				' "$CG_CUSTOM_GAME_DOMAINS" >> "$tmpf" || exit 1
			fi

			_cg_emit_uci_domain() {
				local dom="$1" target="$2"
				dom="${dom#"${dom%%[![:space:]]*}"}"
				dom="${dom%"${dom##*[![:space:]]}"}"
				case "$dom" in ''|*[!A-Za-z0-9.-]*) return 0 ;; esac
				printf 'nftset=/%s/4#inet#campusguard#%s\n' "$dom" "$target" >> "$tmpf"
			}
			config_load campusguard
			config_list_foreach main custom_game_domains _cg_emit_uci_domain game_cdn_ips
			config_list_foreach main custom_drop_udp_domains _cg_emit_uci_domain dpi_drop_udp_ips
		fi

		if [ "$campus_dns_pass" = 1 ] || [ "$dns_upstream_mode" = campus_dhcp ]; then
			local wan_dns_list="" valid_dns="" d_ip
			network_flush_cache
			network_get_dnsserver wan_dns_list "$wan_iface" 2>/dev/null || true
			if [ -z "$wan_dns_list" ] && [ -r /tmp/resolv.conf.d/resolv.conf.auto ]; then
				wan_dns_list="$(awk '/^nameserver[[:space:]]+/ {print $2}' /tmp/resolv.conf.d/resolv.conf.auto)"
			fi
			for d_ip in $wan_dns_list; do
				cg_valid_ipv4 "$d_ip" || continue
				case "$d_ip" in 127.*|0.*) continue ;; esac
				valid_dns="$valid_dns $d_ip"
			done
			{
				echo "# CampusGuard WAN DHCP DNS passthrough & private-IP rebind exemption (keeps school portal & intranet resolvable under DoH)" >> "$tmpf"
				echo "rebind-domain-ok=/edu.cn/drcom.cn/srun.com/ruijie.com.cn/eportal.cn/msftncsi.com/msftconnecttest.com/xunyou.mobi/" >> "$tmpf"
				for d_ip in $valid_dns; do
					for c_dom in edu.cn drcom.cn srun.com ruijie.com.cn eportal.cn; do
						echo "server=/${c_dom}/${d_ip}" >> "$tmpf"
					done
				done
				# Auto-detect DHCP Option 15 search/domain suffixes issued by school DHCP
				local rfile search_doms s_dom
				for rfile in /tmp/resolv.conf.d/resolv.conf.auto /tmp/resolv.conf.auto; do
					[ -r "$rfile" ] || continue
					search_doms="$(awk '/^(search|domain)[[:space:]]+/ {for(i=2;i<=NF;i++) print $i}' "$rfile" | sort -u)"
					for s_dom in $search_doms; do
						s_dom="$(printf '%s' "$s_dom" | sed 's/^\*\.//; s/\.$//')"
						case "$s_dom" in ""|lan|local|localdomain|arpa|home.arpa) continue ;; esac
						printf '%s' "$s_dom" | grep -qE '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' || continue
						for d_ip in $valid_dns; do
							echo "server=/${s_dom}/${d_ip}" >> "$tmpf"
						done
					done
				done
				_cg_emit_uci_campus_dom() {
					local dom="$1" ip_item
					dom="${dom#"${dom%%[![:space:]]*}"}"
					dom="${dom%"${dom##*[![:space:]]}"}"
					case "$dom" in ''|*[!A-Za-z0-9.-]*) return 0 ;; esac
					echo "rebind-domain-ok=/${dom}/" >> "$tmpf"
					for ip_item in $valid_dns; do
						echo "server=/${dom}/${ip_item}" >> "$tmpf"
					done
				}
				config_load campusguard
				config_list_foreach main custom_campus_domains _cg_emit_uci_campus_dom
			}
		fi

		if [ ! -f "$CG_DNS_CONF" ] || ! cmp -s "$tmpf" "$CG_DNS_CONF"; then
			if dnsmasq --help 2>&1 | grep -q -e '--test'; then
				dnsmasq --test -C "$tmpf" || exit 1
			fi
			[ ! -f "$CG_DNS_CONF" ] || cp -p "$CG_DNS_CONF" "$CG_DNS_BAK" || exit 1
			: > "$pending" || exit 1
			chmod 644 "$tmpf" && mv -f "$tmpf" "$CG_DNS_CONF" || exit 1
			changed_include=1
		else
			rm -f "$tmpf"
		fi
	else
		if [ -f "$CG_DNS_CONF" ]; then
			: > "$pending" || exit 1
			mv "$CG_DNS_CONF" "$CG_DNS_BAK" || exit 1
			changed_include=1
		fi
	fi

	_cg_dns_options || exit 1
	if [ "$changed_dhcp" -eq 1 ]; then
		: > "$pending" || exit 1
		uci commit dhcp || exit 1
	fi
	local managed_mode=""
	[ ! -f "$CG_DNS_MANAGED" ] || read -r managed_mode < "$CG_DNS_MANAGED"
	if [ "$managed_mode" != "$dns_upstream_mode" ]; then
		mkdir -p /etc/campusguard || exit 1
		marker_tmp="$(mktemp "${CG_DNS_MANAGED}.XXXXXX")" || exit 1
		printf '%s\n' "$dns_upstream_mode" > "$marker_tmp" &&
			mv -f "$marker_tmp" "$CG_DNS_MANAGED" || exit 1
	fi
	if [ -f "$pending" ]; then
		/etc/init.d/dnsmasq restart >/dev/null 2>&1 || {
			if [ "$changed_include" = 1 ]; then
				if [ -f "$CG_DNS_BAK" ]; then
					mv "$CG_DNS_BAK" "$CG_DNS_CONF" || exit 1
				else
					rm -f "$CG_DNS_CONF"
				fi
				/etc/init.d/dnsmasq restart >/dev/null 2>&1 || :
			fi
			exit 1
		}
		rm -f "$pending" "$CG_DNS_BAK" || exit 1
	fi
	if [ "$dns_upstream_mode" = campus_dhcp ] && [ -x /etc/init.d/https-dns-proxy ]; then
		/etc/init.d/https-dns-proxy stop >/dev/null 2>&1 || true
		/etc/init.d/https-dns-proxy disable >/dev/null 2>&1 || true
	fi

	# Enable local NTP server and strip default *.openwrt.pool.ntp.org fingerprint
	if [ "$ntp_hijack" = "1" ]; then
		if [ "$(uci -q get system.ntp.enable_server)" != "1" ]; then
			uci set system.ntp.enable_server='1'
			changed_sys=1
		fi
		local cur_ntp
		cur_ntp="$(uci -q get system.ntp.server)"
		if printf '%s' "$cur_ntp" | grep -q 'openwrt\.pool\.ntp\.org'; then
			uci -q delete system.ntp.server
			uci add_list system.ntp.server='time.windows.com'
			uci add_list system.ntp.server='cn.pool.ntp.org'
			uci add_list system.ntp.server='ntp.aliyun.com'
			uci add_list system.ntp.server='ntp.tencent.com'
			changed_sys=1
		fi
	fi

	if [ "$changed_sys" -eq 1 ]; then
		uci commit system || exit 1
		/etc/init.d/sysntpd restart >/dev/null 2>&1 || exit 1
	fi
)

cg_clear_dns_rules() (
	local changed_dhcp=0 pending=/tmp/campusguard/dns_restart_pending
	local removed_doh=0
	local was_managed=0 cleanup=1

	lock /tmp/campusguard-dns.lock || exit 1
	trap 'lock -u /tmp/campusguard-dns.lock' EXIT
	mkdir -p /tmp/campusguard || exit 1
	[ -f "$CG_DNS_MANAGED" ] && was_managed=1

	if [ -f "$CG_DNS_CONF" ]; then
		: > "$pending" || exit 1
		rm -f "$CG_DNS_CONF" || exit 1
	fi

	# Restore dnsmasq upstream & AAAA resolution only if CampusGuard managed them
	# (or legacy 127.0.0.1#5053/5054 DoH entries are still present in UCI).
	local cur_servers srv
	cur_servers="$(uci -q get dhcp.@dnsmasq[0].server || true)"
	for srv in 127.0.0.1#5053 127.0.0.1#5054; do
		if printf '%s\n' "$cur_servers" | grep -qw "$srv"; then
			: > "$pending" || exit 1
			uci -q del_list "dhcp.@dnsmasq[0].server=${srv}" || exit 1
			removed_doh=1
			changed_dhcp=1
		fi
	done

	local managed_mode=""
	[ -f "$CG_DNS_MANAGED" ] && managed_mode="$(cat "$CG_DNS_MANAGED" 2>/dev/null || true)"

	if [ "$removed_doh" -eq 1 ] || [ "$was_managed" -eq 1 ]; then
		: > "$pending" || exit 1
		if [ "$removed_doh" -eq 1 ] || [ "$managed_mode" = "doh" ]; then
			if [ -x /etc/init.d/https-dns-proxy ]; then
				/etc/init.d/https-dns-proxy stop >/dev/null 2>&1 || true
				/etc/init.d/https-dns-proxy disable >/dev/null 2>&1 || true
			fi
			if [ "$(uci -q get dhcp.@dnsmasq[0].noresolv || echo 0)" = "1" ]; then
				uci set dhcp.@dnsmasq[0].noresolv='0' || exit 1
				changed_dhcp=1
			fi
		fi
		if [ "$(uci -q get dhcp.@dnsmasq[0].filter_aaaa || echo 0)" = "1" ]; then
			uci set dhcp.@dnsmasq[0].filter_aaaa='0' || exit 1
			changed_dhcp=1
		fi
	elif [ -x /etc/init.d/https-dns-proxy ] && [ "$(uci -q get https-dns-proxy.config.dnsmasq_config_update 2>/dev/null || true)" = "-" ]; then
		# Catch keep-settings sysupgrade where S20https-dns-proxy was re-enabled by the new image
		# even though CampusGuard was already disabled and CG_DNS_MANAGED was previously cleared.
		if pidof https-dns-proxy >/dev/null 2>&1 || /etc/init.d/https-dns-proxy enabled 2>/dev/null; then
			/etc/init.d/https-dns-proxy stop >/dev/null 2>&1 || true
			/etc/init.d/https-dns-proxy disable >/dev/null 2>&1 || true
		fi
	fi

	_cg_dns_restore || exit 1
	if grep -qx 'dns_redirect=1' "$CG_DNS_ORIG" 2>/dev/null; then
		uci set dhcp.@dnsmasq[0].dns_redirect='1' || exit 1
		changed_dhcp=1
	fi
	if [ "$changed_dhcp" -eq 1 ]; then
		: > "$pending" || exit 1
		uci commit dhcp || exit 1
	fi
	if [ -f "$pending" ]; then
		/etc/init.d/dnsmasq restart >/dev/null 2>&1 || exit 1
	fi
	rm -f "$CG_DNS_MANAGED" "$CG_DNS_ORIG" "$pending"
)
