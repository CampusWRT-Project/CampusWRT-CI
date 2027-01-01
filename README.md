# CampusWRT-CI

Clean-room, open-source, multi-architecture (**x86_64 VM + ARM64 Routers**) cloud-compiled OpenWrt/ImmortalWrt firmware project modeled on the [`VIKINGYFY/OpenWRT-CI`](https://github.com/VIKINGYFY/OpenWRT-CI) workflow paradigm.

Before pushing firmware or workflow changes, run the [CI guardrails and pre-push checklist (中文)](docs/ci-pitfalls-and-guardrails.md).

## Highlights

- **Cross-Architecture by Design (`x86_64` + `ARM64`)**:
  - Core orchestration package `campusguard` and modern client-side JS UI `luci-app-campusguard` are pure `PKGARCH:=all` (zero Lua bytecode, zero out-of-tree `.ko` modules).
  - Full-source CI builds ship `CONFIG_BPF_SYSCALL=y` (Linux 6.18) + `kmod-sched-bpf` across `x86_64`, `MEDIATEK` (MT7981/MT7986/MT7987/MT7988: 65 build selections (62 distinct MediaTek device IDs)), `QUALCOMMAX` (IPQ60xx/IPQ807x), `QUALCOMMBE` (IPQ53xx/IPQ95xx), and `ROCKCHIP` (RK3328/RK3399/RK3568/RK3588: R2S/R4S/R5C/R5S/R6C/R6S), with [`maofan`](https://github.com/huladabang/luci-theme-maofan) (`luci-theme-maofan` + `luci-app-maofan` + `maofan-data`) as the default LuCI theme.
- **Modern Rust + Aya eBPF TCX + `nftables` Anti-Detection Stack**:
  - **L3/L7 Rewriting & DPI Desync (`CampusWRT-Project/ua2f-rs` — UARF)**: Rust NFQUEUE streaming HTTP DFA (`uarf-core`) and Aya eBPF TCX (`uarf-ebpf`) support IPID normalization for DF packets, TCP SYN timestamp stripping and window normalization, equal-length HTTP UA rewriting and optional DPI Desync. Native `--preserve-mark-mask 0xfff00000` preserves the upper 12 bits for routing and QoS across conntrack and raw sockets. UARF uses the low 20 bits (`0x000fffff`).
  - **Dual-Terminal Mode (`dual_split`)**: Early `nftables` `PREROUTING` 4-tier classification (manual per-client override -> OS domain `nftset` pinning -> native `dnsmasq` DHCP Option 60 / Hostname / Option 55 classifier so macOS/Linux TTL=64 laptops accurately route via PC WAN even under Apple Private Wi-Fi Address -> TTL `<=64` Mobile vs `>64` PC fallback) with egress-device-bound (`oifname`) UARF queue dispatch so `fallback` failover never leaks Mobile UA onto Windows WAN1.
  - **Per-Client Governance (`clients.js` + `arpbind` + `CampusQoS`)**: Live LAN client inventory with one-click PC/Mobile exit override, one-click WAN ban (`@banned_ips`/`@banned_macs`), `nftables` per-IP KB/s caps, `luci-app-campus-qos` for per-client priority and shaping, and `luci-app-arpbind` permanent ARP bindings.
  - **One-Click Diagnostics & Quick Wizard (`campus-diag` + `diag.js`)**: 3-step beginner setup wizard plus 7-subsystem diagnostics and six repairs (`renew_wan`, `restart_campusguard`, `restart_campusauth`, `auto_ifdown`, `auto_ifup`, `fix_offload`).
  - **WAN Topology Adapter & ARM64 WISP**: Dual independent vNICs on x86 VMs or persistent-MAC `macvlan` in `private` mode on single-WAN ARM routers, plus `luci-app-travelmate` on ARM64 Wi-Fi profiles (`MEDIATEK-WIFI-YES`, `IPQ60XX-WIFI-YES`, `IPQ807X-WIFI-YES`, `IPQ53XX`, `IPQ95XX`).
  - **Native DHCP Fingerprint Spoofing**: Windows (`MSFT 5.0` / `LAPTOP-*` / Win Option 55) & Android (`android-dhcp-16` / `Xiaomi-15` / Android Option 55) using stock OpenWrt `netifd` UCI options (no `dhcp.sh` patching).
  - **DNS guards**: By default, CampusGuard redirects UDP/53 to the router, allows local TCP/53 retries (RFC 7766) and rejects forwarded external TCP/53. The default `smart` policy filters proprietary and plaintext HTTP-DNS while allowing standard DoH/DoT. Optional `strict` also blocks direct-IP DoH to listed public resolvers and DoT/DoQ on port 853. The router uses `https-dns-proxy` with campus-domain passthrough to DHCP-provided DNS.
  - **Other protocol controls**: Defaults include PCDN and telemetry blocklists, AAAA filtering, UDP/123 redirection to `sysntpd` and IPv6 leak protection. QUIC and STUN blocking are optional. CERNET2 NAT66 with Hop Limit/DSCP normalization requires disabling the IPv6 guard. Flow offload defaults to `strict`; selective hardware/software modes admit eligible flows in `forward_offload` after `fw4` (`filter + 5`).
  - **Unified CampusAuth Suite (`Packages/campusauth/`, `PKGARCH:=all` + native C plugins)**:
    - **Ruijie / H3C 802.1X**: `mentohust` (with dual-config primary+secondary cascade & `renewip` DHCP renewal) + `minieap` (Ruijie V3/V4 & H3C).
    - **Dr.COM**: `dogcom` (DHCP & PPPoE modes with online `dogcom.conf` editor).
    - **AnLang / AnTeng BAS**: `atclient` (UDP 3848/3850 heartbeat & auth).
    - **China Telecom ESurfing (`adial_yn` / `hubei_web` + Guangdong `ESurfingClient-CVersion`)**: Clean-room WISPr XML Portal engine (`hubei_mac` `!^Mswx0`, `hubei_android` `!^Adcm0`, `yunnan_web` `!^B6EA`, `yunnan_pppoe`, `yunnan_dhcp_pppoe` with `campus-switch-dhcp`/`campus-switch-pppoe`, `generic_wispr`) plus [`BadGhost520/ESurfingClient-CVersion`](https://github.com/BadGhost520/ESurfingClient-CVersion) (`esurfingclient` + `luci-app-esurfingclient`) for Guangdong China Telecom encrypted campus dialer (multi-account & time windows).
    - **NetKeeper / ShanXun / YiXun (`campus-netkeeper`)**: Native `pppd 2.5+` plugin (`campus_netkeeper.so`, PAP + CHAP + `0600` passfile) + `campus-nk-pin` CLI + `netifd` `netkeeper` protocol covering 15 named regional PIN profiles (incl. Hainan hex mode & regional variants) & automatic WAN protocol restoration.
    - **Pluggable WebLogin Engine & Native Srun 4K**: 7 built-in campus portal presets + custom shell script hook. Presets cover **Srun 4000/4K `{SRBX1}`** via native C `campus-srun-sign` XXTEA/HMAC-MD5/SHA1, Ruijie ePortal with URL-encoded `queryString`, Dr.COM Web, Srun 3K, WISPr, generic POST and generic GET. Templates support RFC 3986 URL-encoded `{{USER}}`/`{{PASS}}`/`{{QUERY_ENC}}` expansion.
    - **PortalRelay**: A kernel-timed `portal_lease` grants a single DHCP client access to one approved IPv4 address and TCP port for 15–300 seconds.
    - **Ops & PPPoE Tools (`ops.js`)**: Cron-managed scheduled disconnect/reconnect (`campus-auto-ifdown` / `campus-auto-ifup`), unified multi-protocol outer-network Watchdog, and LuCI-managed `rp-pppoe-server`, `rp-pppoe-relay`, `ppp-mod-pptp`, `xl2tpd`.
  - **Network & Ops**: [`CampusWRT-Project/campus-qos`](https://github.com/CampusWRT-Project/campus-qos) (per-packet Rust + Aya eBPF clsact (SchedClassifier) QoS & Gaming Fast-Lane coexisting on `br-lan` via `clsact`), [`CampusWRT-Project/campus-mwan`](https://github.com/CampusWRT-Project/campus-mwan) (Rust + Aya eBPF Multi-WAN & Single-Line Multi-Dial), `luci-app-arpbind`, `luci-app-nlbwmon`, `luci-app-upnp`, `luci-app-autoreboot`, and live `campusguard-verify` WAN verifier.
- **Security & persistence**: Strict `wan -> lan` REJECT, `syn_flood=1`, SSH & Failsafe preserved. Temporary runtime state lives in `/tmp`. Configuration and rollback metadata are persistent; `keep.d` entries for `campusguard`, `campusauth` and `campuswrt-defaults` retain listed files across sysupgrades that preserve settings.

## Repository Layout

- `.github/workflows/`:
  - `PR-Checks.yml` runs host-side preflight checks. Reusable `WRT-CORE.yml` runs the read-only `core` build and `sign` job separately from writable `publish`. Publication checks the signature, recovery predecessor and downloaded draft. Protected refs can opt into trusted build caches with `ALLOW_BUILD_CACHE=1`.
  - `X86-BUILD.yml` runs KVM E2E checks covering boot, routing, packet fingerprints, DNS/NTP, authentication, QoS and LuCI. ARM targets use `MTK-ALL.yml`, `QCA-ALL.yml`, `QCB-ALL.yml`, `ROCKCHIP-ALL.yml` or manual single-target `ARM-ALL.yml`.
  - `Auto-Clean.yml` runs daily at 04:00 China Standard Time. `Cache-Clean.yml` is manually dispatched with `prefix` and `dry_run` inputs.
- `Config/`: `GENERAL.txt`, `X86.txt`, `MEDIATEK-WIFI-YES.txt`, `MEDIATEK-WIFI-NO.txt`, `IPQ60XX-WIFI-YES.txt`, `IPQ60XX-WIFI-NO.txt`, `IPQ807X-WIFI-YES.txt`, `IPQ807X-WIFI-NO.txt`, `IPQ53XX.txt`, `IPQ95XX.txt`, `ROCKCHIP.txt`
- `Scripts/`: `Packages.sh`, `Handles.sh`, `Settings.sh`, `local-build.sh`, `test-x86-vm.sh` (KVM E2E suite)
- `Packages/campusguard/`: `campusguard` + `luci-app-campusguard`
- `Packages/campusauth/`: `campusauth` + `luci-app-campusauth` + `campus-netkeeper`

## Routing and offload

Guard owns policy tables 1240 and 1241 during dual routing. CampusMWAN reserves
1000–1023 by slot. OwnerLease serializes changes between routing owners.
See [handover and staging](docs/guard-handover-and-staging.md) for the
verification and recovery requirements.

`strict` is the default. `auto` selects a candidate software or hardware
flowtable and can fall back to CPU handling. The telemetry distinguishes a
registered flowtable, signed path qualification, installation and observed
traffic. A QCA PPE upload shaper can coexist with a hardware flowtable.
Global download shaping and AutoRate prevent that selection.

## First-boot Wi-Fi

Fresh units leave unkeyed access points disabled.
Use wired LAN or console to set the administrator password and a unique wireless key before enabling the AP. Existing keyed APs keep their credentials.
Wi-Fi-only devices need a verified per-device enrollment path before rollout.

## Local / Build-Server Quickstart

```bash
# Build x86_64 VM firmware (.img.gz + .qcow2 + .vmdk)
WRT_CONFIG=X86 ./Scripts/local-build.sh

# Build ARM64 MediaTek Filogic firmware (includes Wi-Fi + travelmate WISP)
WRT_CONFIG=MEDIATEK-WIFI-YES ./Scripts/local-build.sh

# Run end-to-end QEMU/KVM automated verification suite (requires root/KVM)
sudo ./Scripts/test-x86-vm.sh ./dist/X86/*squashfs-combined*.img.gz
```
