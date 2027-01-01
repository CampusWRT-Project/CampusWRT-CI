#!/bin/bash
# SPDX-License-Identifier: MIT
# CampusWRT-CI Package & Source Patches (VIKINGYFY/OpenWRT-CI compatible)

set -euo pipefail

PACKAGE_PATH="./package"
CI_ROOT="${GITHUB_WORKSPACE:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
PATCHES_DIR="$CI_ROOT/Patches"

. "$CI_ROOT/Scripts/target.sh"
resolve_target "$CI_ROOT/Config/${WRT_CONFIG:-}.txt" || { echo "Unresolved or conflicting target" >&2; exit 1; }

# Both companion packages require tc-full. APK cannot install two providers of tc.
python3 - <<'PY'
import re
from pathlib import Path


def logical_lines(text):
    """Keep source offsets while folding Make continuations and hiding comments."""
    start = end = 0
    for line in text.splitlines(keepends=True):
        end += len(line)
        if line.endswith(('\\\n', '\\\r\n')):
            continue
        joined = re.sub(r'\\\r?\n', lambda m: ' ' * len(m[0]), text[start:end])
        yield start, joined.partition('#')[0].strip('\r\n')
        start = end
    if start != end:
        raise SystemExit('Unterminated Makefile continuation')


for family in ('qualcommax', 'qualcommbe'):
    path = Path('target/linux') / family / 'Makefile'
    if not path.is_file():
        continue
    text = path.read_bytes().decode()
    lines = list(logical_lines(text))
    if not any('qca-ppe-qos' in line for _, line in lines):
        continue
    # Only unconditional, literal package lists can be evaluated without running make.
    defaults = None
    edits = []
    depth = 0
    for start, line in lines:
        if re.match(r'\s*(?:ifeq|ifneq|ifdef|ifndef|define)\b', line):
            depth += 1
        elif re.match(r'\s*(?:endif|endef)\b', line):
            depth -= 1
        assignment = re.match(r'\s*DEFAULT_PACKAGES\s*([:+?]?=)', line)
        if not assignment:
            if re.search(r'\bDEFAULT_PACKAGES\s*[:+?!]*=|\b(?:undefine|define)\s+DEFAULT_PACKAGES\b', line):
                raise SystemExit(f'{path}: unsupported DEFAULT_PACKAGES assignment: {line}')
            continue
        rhs = line[assignment.end():]
        if depth or not re.fullmatch(r'[\w.+\s-]*', rhs):
            raise SystemExit(f'{path}: conditional or dynamic DEFAULT_PACKAGES: {line}')
        packages = set()
        for token in re.finditer(r'\S+', rhs):
            if token[0] == 'tc-tiny':
                edits.append(start + assignment.end() + token.start())
                packages.add('tc-full')
            else:
                packages.add(token[0])
        op = assignment[1]
        if defaults is None or op in ('=', ':='):
            defaults = packages
        elif op == '+=':
            defaults.update(packages)
        # A later ?= is ignored even if the previous assignment was empty.
    if not defaults or not {'qca-ppe-qos', 'tc-full'} <= defaults or defaults & {'tc-tiny', 'tc-bpf'}:
        raise SystemExit(f'{path}: expected qca-ppe-qos and only tc-full in DEFAULT_PACKAGES')
    if edits:
        for pos in reversed(edits):
            text = text[:pos] + 'tc-full' + text[pos + len('tc-tiny'):]
        path.write_bytes(text.encode())
PY

FIX() {
	local NAME=$1
	local GUARD=$2
	shift 2
	[ -e "$GUARD" ] || return 0
	echo "=== Applying fix: $NAME ==="
	if "$@"; then
		echo "$NAME fixed successfully."
	else
		echo "WARNING: $NAME fix returned non-zero; continuing."
	fi
}

# 1. UARF (CampusWRT-Project/ua2f-rs) & CampusQoS (CampusWRT-Project/campus-qos):
#    - Upper conntrack/SO_MARK routing bits (0xf0000000) & media mark (0x01000000) are preserved natively.
#    - Both eBPF TCX programs return TCX_NEXT (-1) so they coexist cleanly on br-lan without IFB/eqos patches.

# 1c. Disable GnuTLS TPM2 auto-detection to prevent undeclared TSS2 dependency on clean runners
GNUTLS_MK="./feeds/packages/libs/gnutls/Makefile"
FIX "gnutls" "$GNUTLS_MK" bash -c "grep -q -- '--without-tpm2' '$GNUTLS_MK' || sed -i '/package\.mk/a CONFIGURE_ARGS += --without-tpm2' '$GNUTLS_MK'"

# 2. Fix openwrt-dogcom APK version format (leading 'v' rejected by apk mkpkg) & GCC flags
if [ -f "$PACKAGE_PATH/openwrt-dogcom/Makefile" ]; then
	echo "=== Fixing openwrt-dogcom APK PKG_VERSION ==="
	sed -i 's/^PKG_VERSION[:?]*=v/PKG_VERSION:=/' "$PACKAGE_PATH/openwrt-dogcom/Makefile"
fi

for DIALER_MK in \
	"$PACKAGE_PATH/MentoHUST-OpenWrt-ipk/Makefile" \
	"$PACKAGE_PATH/openwrt-dogcom/Makefile" \
	"$PACKAGE_PATH/openwrt-atclient/Makefile" \
	"$PACKAGE_PATH/openwrt-minieap/Makefile"; do
	if [ -f "$DIALER_MK" ]; then
		echo "=== Normalizing & hardening C flags for $DIALER_MK ==="
		sed -i 's/\r$//' "$DIALER_MK"
		# Keep -Werror=implicit-function-declaration active so 64-bit LP64 pointer-truncation bugs
		# fail loudly at compile time instead of segfaulting at runtime; only relax benign legacy C99 warnings.
		if ! grep -q 'TARGET_CFLAGS += -D_GNU_SOURCE' "$DIALER_MK"; then
			sed -i '/include \$(INCLUDE_DIR)\/package.mk/a TARGET_CFLAGS += -D_GNU_SOURCE -Wno-error=deprecated-declarations -Wno-error=format-truncation -Wno-error=pointer-sign -Wno-error=incompatible-pointer-types -Werror=implicit-function-declaration' "$DIALER_MK"
		fi
	fi
done

# 2b. Adapt BadGhost520/ESurfingClient-CVersion for OpenWrt full-firmware buildroot:
#     - Link dynamically against OpenWrt's SSL-enabled libcurl.so instead of static NOSSL libcurl.a
#     - Guard postinst with IPKG_INSTROOT so squashfs rootfs assembly never touches build host /etc
#     - Install luci-app-esurfingclient modern JS files directly (avoid /tmp/luci-staging host postinst)
#     - Fast-exit init.d boot/start before sleep/wait_network when disabled (0ms boot overhead)
ES_DIR="$PACKAGE_PATH/ESurfingClient-CVersion"
if [ -d "$ES_DIR/esurfingclient" ]; then
	echo "=== Adapting ESurfingClient-CVersion for OpenWrt buildroot ==="
	python3 - "$ES_DIR" <<'PYEOF'
import json
import os
import re
import sys

root = sys.argv[1]

# (a) CMakeLists.txt: do not force static libcurl.a when building inside OpenWrt buildroot
cm_path = os.path.join(root, "esurfingclient", "app", "CMakeLists.txt")
if os.path.isfile(cm_path):
    with open(cm_path, "r", encoding="utf-8") as f:
        s = f.read()
    old_block = """else ()
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pthread")

    set(BUILD_SHARED_LIBS OFF)
    set(CURL_USE_STATIC_LIBS TRUE)

    set(CMAKE_FIND_LIBRARY_SUFFIXES .a ${CMAKE_FIND_LIBRARY_SUFFIXES})
endif ()"""
    new_block = """else ()
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pthread")
    if (NOT __OPENWRT__)
        set(BUILD_SHARED_LIBS OFF)
        set(CURL_USE_STATIC_LIBS TRUE)
        set(CMAKE_FIND_LIBRARY_SUFFIXES .a ${CMAKE_FIND_LIBRARY_SUFFIXES})
    endif ()
endif ()"""
    if old_block in s:
        s = s.replace(old_block, new_block, 1)
    with open(cm_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)

# (b) esurfingclient/Makefile: dynamic libcurl + libpthread + libatomic, IPKG_INSTROOT-safe postinst
mk_path = os.path.join(root, "esurfingclient", "Makefile")
if os.path.isfile(mk_path):
    with open(mk_path, "r", encoding="utf-8") as f:
        s = f.read().replace("\r\n", "\n")
    s = s.replace("-DBUILD_SHARED_LIBS=OFF \\\n", "")
    s = s.replace('-DCMAKE_EXE_LINKER_FLAGS="-static -lpthread -latomic"', '-DCMAKE_EXE_LINKER_FLAGS="-lpthread -latomic"')
    s = s.replace("-DCURL_STATICLIB ", "")
    if not re.search(r"^\s+DEPENDS:=", s, re.M):
        s = s.replace(
            "\tTITLE:=ESurfingClient\n",
            "\tTITLE:=ESurfingClient (Guangdong China Telecom Campus Dialer)\n\tDEPENDS:=+libcurl +libpthread +libatomic\n",
            1,
        )
    s = s.replace(
        "define Package/esurfingclient/postinst\n#!/bin/sh\n",
        "define Package/esurfingclient/postinst\n#!/bin/sh\n[ -n \"$${IPKG_INSTROOT}\" ] && exit 0\n",
        1,
    )
    with open(mk_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)

# (c) esurfingclient init.d: skip boot sleep & wait_network when disabled / no enabled accounts
init_path = os.path.join(root, "esurfingclient", "files", "etc", "init.d", "esurfingclient")
if os.path.isfile(init_path):
    with open(init_path, "r", encoding="utf-8") as f:
        s = f.read().replace("\r\n", "\n")
    s = s.replace(
        "boot() {\n  sleep 5\n  start\n}",
        "boot() {\n  local cfg_dir accounts\n  cfg_dir=\"$(get_cfg_dir)\"\n  accounts=\"$($PROG --list-accounts --config-dir \"$cfg_dir\" 2>/dev/null)\"\n  [ -n \"$accounts\" ] || return 0\n  sleep 5\n  start\n}",
        1,
    )
    old_wait = """  if ! wait_network; then
      echo "esurfingclient: 等待网络服务超时"
      return 1
  fi

  sleep 5

  local cfg_dir
  cfg_dir="$(get_cfg_dir)"

  # 换过配置目录时把旧配置搬过去 (幂等: 目标已存在就跳过)
  migrate_cfg "$cfg_dir"

  local accounts
  accounts="$($PROG --list-accounts --config-dir "$cfg_dir" 2>/dev/null)"

  if [ -z "$accounts" ]; then
      echo "esurfingclient: 没有可用账号, 或程序 enabled 参数未设置为启用, 未启动任何实例, 请检查配置文件"
      return 0
  fi"""
    new_wait = """  local cfg_dir
  cfg_dir="$(get_cfg_dir)"

  # 换过配置目录时把旧配置搬过去 (幂等: 目标已存在就跳过)
  migrate_cfg "$cfg_dir"

  local accounts
  accounts="$($PROG --list-accounts --config-dir "$cfg_dir" 2>/dev/null)"

  if [ -z "$accounts" ]; then
      echo "esurfingclient: 没有可用账号, 或程序 enabled 参数未设置为启用, 未启动任何实例, 请检查配置文件"
      return 0
  fi

  if ! wait_network; then
      echo "esurfingclient: 等待网络服务超时"
      return 1
  fi

  sleep 2"""
    if old_wait in s:
        s = s.replace(old_wait, new_wait, 1)
    with open(init_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)

# (d) luci-app-esurfingclient/Makefile: direct modern LuCI install (no /tmp/luci-staging host postinst)
luci_mk = os.path.join(root, "luci-app-esurfingclient", "Makefile")
if os.path.isfile(luci_mk):
    with open(luci_mk, "r", encoding="utf-8") as f:
        orig = f.read()
    m_ver = re.search(r"^PKG_VERSION:=([^\r\n]+)", orig, re.M)
    m_rel = re.search(r"^PKG_RELEASE:=([^\r\n]+)", orig, re.M)
    pkg_ver = m_ver.group(1).strip() if m_ver else "1.0.0"
    pkg_rel = m_rel.group(1).strip() if m_rel else "1"
    clean_mk = f"""include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-esurfingclient
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE

PKG_VERSION:={pkg_ver}
PKG_RELEASE:={pkg_rel}

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-esurfingclient
\tSECTION:=luci
\tCATEGORY:=LuCI
\tTITLE:=LuCI interface for ESurfingClient
\tDEPENDS:=+esurfingclient +luci-base
\tPKGARCH:=all
endef

define Package/luci-app-esurfingclient/description
\tLuCI web interface for ESurfingClient (Guangdong China Telecom Campus Dialer).
endef

define Build/Compile
\ttrue
endef

define Package/luci-app-esurfingclient/install
\t$(INSTALL_DIR) $(1)/www/luci-static/resources/view
\t$(INSTALL_DATA) $(CURDIR)/rootfs/www/luci-static/resources/view/esurfingclient.js $(1)/www/luci-static/resources/view/
\t$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
\t$(INSTALL_DATA) $(CURDIR)/rootfs/usr/share/luci/menu.d/luci-app-esurfingclient.json $(1)/usr/share/luci/menu.d/
\t$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
\t$(INSTALL_DATA) $(CURDIR)/rootfs/usr/share/rpcd/acl.d/luci-app-esurfingclient.json $(1)/usr/share/rpcd/acl.d/
endef

$(eval $(call BuildPackage,luci-app-esurfingclient))
"""
    with open(luci_mk, "w", encoding="utf-8", newline="\n") as f:
        f.write(clean_mk)

# Upstream helper ACLs include file execution. Keep this legacy UI root-only.
acl_path = os.path.join(root, "luci-app-esurfingclient", "rootfs", "usr", "share", "rpcd", "acl.d", "luci-app-esurfingclient.json")
with open(acl_path, "w", encoding="utf-8") as f:
    json.dump({"luci-app-esurfingclient": {"description": "Local administrator only", "read": {}, "write": {}}}, f)

# (f) luci-app-esurfingclient menu: fold into CampusAuth Center (admin/services/campusauth/esurfingclient)
menu_path = os.path.join(root, "luci-app-esurfingclient", "rootfs", "usr", "share", "luci", "menu.d", "luci-app-esurfingclient.json")
if os.path.isfile(menu_path):
    folded_menu = {
        "admin/services/campusauth/esurfingclient": {
            "title": "广东天翼 (ESurfing)",
            "order": 14,
            "action": {
                "type": "view",
                "path": "esurfingclient"
            },
            "depends": {
                "acl": ["luci-app-esurfingclient"]
            }
        }
    }
    with open(menu_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(folded_menu, f, ensure_ascii=False, indent=4)
        f.write("\n")
PYEOF
	chmod +x "$ES_DIR/esurfingclient/files/etc/init.d/esurfingclient"
fi

# 2c. Patch luci-theme-maofan (maofan-data) WAN counter aggregation so multi-dial macvlan/VLAN
#     upper interfaces (e.g. mdw1/mdm2 over wan) do not double-count total WAN throughput and
#     daily traffic alongside their underlying physical parent interface.
MAOFAN_WAN_UC="$PACKAGE_PATH/luci-theme-maofan/packages/maofan-data/root/usr/share/maofan/wan.uc"
if [ -f "$MAOFAN_WAN_UC" ]; then
	echo "=== Patching maofan-data wan.uc for macvlan parent/child counter deduplication ==="
	python3 - "$MAOFAN_WAN_UC" <<'PYEOF'
import os
import re
import sys

p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    s = f.read().replace("\r\n", "\n")

if "collect_shadowed_lower_devs" in s:
    print("maofan wan.uc already patched")
    sys.exit(0)

helper = """function collect_shadowed_lower_devs(wans) {
\tlet shadowed_by = {};
\tfor (let w in (wans ?? [])) {
\t\tif (!w?.up)
\t\t\tcontinue;
\t\tlet owner = w.name ?? w.device ?? '';
\t\tlet queue = [];
\t\tif (type(w.device) == 'string' && length(w.device))
\t\t\tpush(queue, [w.device, 0]);
\t\tlet l2 = w.status?.device;
\t\tif (type(l2) == 'string' && length(l2) && l2 != w.device)
\t\t\tpush(queue, [l2, 0]);
\t\tlet qi = 0;
\t\twhile (qi < length(queue)) {
\t\t\tlet dev = queue[qi][0];
\t\t\tlet depth = queue[qi][1];
\t\t\tqi++;
\t\t\tif (depth > 3 || type(dev) != 'string' || !match(dev, /^[A-Za-z0-9_.:-]{1,32}$/))
\t\t\t\tcontinue;
\t\t\tfor (let lp in (fs.glob('/sys/class/net/' + dev + '/lower_*') ?? [])) {
\t\t\t\tlet base = split(lp, '/')[5];
\t\t\t\tif (type(base) == 'string' && substr(base, 0, 6) == 'lower_') {
\t\t\t\t\tlet ldev = substr(base, 6);
\t\t\t\t\tif (length(ldev) && ldev != dev) {
\t\t\t\t\t\tlet prev = shadowed_by[ldev];
\t\t\t\t\t\tif (!prev)
\t\t\t\t\t\t\tshadowed_by[ldev] = owner;
\t\t\t\t\t\telse if (prev != owner)
\t\t\t\t\t\t\tshadowed_by[ldev] = '*';
\t\t\t\t\t\tif (prev != shadowed_by[ldev])
\t\t\t\t\t\t\tpush(queue, [ldev, depth + 1]);
\t\t\t\t\t}
\t\t\t\t}
\t\t\t}
\t\t}
\t}
\treturn shadowed_by;
}

"""

# (a) Inject helper right before read_wan_device_counters and compute shadowed_by inside it
anchor_fn = "function read_wan_device_counters(wan_info) {\n\tlet wans = wan_info?.wans ?? [];\n"
assert anchor_fn in s, "read_wan_device_counters anchor not found"
s = s.replace(
    anchor_fn,
    helper + anchor_fn + "\tlet shadowed_by = collect_shadowed_lower_devs(wans);\n",
    1,
)

# (b) Tag shadowed lower devices in read_wan_device_counters' list push (supports both pinned & newer entry shapes)
push_old_1 = "\t\t\tif (!seen_key[key]) {\n\t\t\t\tseen_key[key] = true;\n\t\t\t\tpush(list, { dev: key, rx: rx, tx: tx });\n\t\t\t}"
push_new_1 = "\t\t\tif (!seen_key[key]) {\n\t\t\t\tseen_key[key] = true;\n\t\t\t\tlet is_shadowed = !!(shadowed_by[key] && shadowed_by[key] != w.name);\n\t\t\t\tpush(list, { dev: key, rx: rx, tx: tx, shadowed: is_shadowed });\n\t\t\t}"
push_old_2 = "\t\t\t\tlet entry = { wan: w.name, dev: key, rx: rx, tx: tx };"
push_new_2 = "\t\t\t\tlet entry = { wan: w.name, dev: key, rx: rx, tx: tx, shadowed: !!(shadowed_by[key] && shadowed_by[key] != w.name) };"
if push_old_1 in s:
    s = s.replace(push_old_1, push_new_1, 1)
elif push_old_2 in s:
    s = s.replace(push_old_2, push_new_2, 1)
else:
    raise AssertionError("read_wan_device_counters push anchor not found")

# (c) Exclude shadowed lower devices from total_rx_rate / total_tx_rate / total_drx / total_dtx in sample_wan_counters
#     while keeping per_dev[dev] populated for per-WAN cards.
sum_pat = re.compile(
    r"(\t+)(total_rx_rate \+= rx_rate;\n"
    r"\t+total_tx_rate \+= tx_rate;\n"
    r"\t+total_drx \+= drx;\n"
    r"\t+total_dtx \+= dtx;\n"
    r"\t+has_sample = true;)"
)
new_s, nsub = sum_pat.subn(
    lambda m: (
        f"{m.group(1)}if (!item.shadowed) {{\n"
        + "\n".join("\t" + line for line in m.group(2).splitlines())
        + f"\n{m.group(1)}}}"
    ),
    s,
)
assert nsub >= 1, "sample_wan_counters total aggregation block not found"
s = new_s

with open(p, "w", encoding="utf-8", newline="\n") as f:
    f.write(s)
print(f"maofan wan.uc patched cleanly ({nsub} aggregation block(s))")
PYEOF
fi

# 3. Ensure executable bits on CampusGuard & CampusAuth scripts and rpcd backends
if [ -d "$PACKAGE_PATH/campusguard" ]; then
	chmod +x \
		"$PACKAGE_PATH/campusguard/campusguard/files/etc/init.d/campusguard" \
		"$PACKAGE_PATH/campusguard/campusguard/files/etc/hotplug.d/iface/70-campusguard" \
		"$PACKAGE_PATH/campusguard/campusguard/files/etc/hotplug.d/dhcp/50-campusguard-classify" \
		"$PACKAGE_PATH/campusguard/campusguard/files/etc/uci-defaults/99-campusguard" \
		"$PACKAGE_PATH/campusguard/campusguard/files/lib/campusguard/portal_keepalive.sh" \
		"$PACKAGE_PATH/campusguard/campusguard/files/usr/bin/campusguard-verify" \
		"$PACKAGE_PATH/campusguard/campusguard/files/usr/bin/campusguard-audit" \
		"$PACKAGE_PATH/campusguard/campusguard/files/usr/bin/campus-diag" \
		"$PACKAGE_PATH/campusguard/luci-app-campusguard/root/usr/libexec/rpcd/luci.campusguard"
fi

if [ -d "$PACKAGE_PATH/campusauth" ]; then
	chmod +x \
		"$PACKAGE_PATH/campusauth/campus-netkeeper/files/netkeeper.sh" \
		"$PACKAGE_PATH/campusauth/campusauth/files/etc/init.d/campusauth" \
		"$PACKAGE_PATH/campusauth/campusauth/files/etc/campusauth/weblogin-custom.sh" \
		"$PACKAGE_PATH/campusauth/campusauth/files/lib/campusauth/"*.sh \
		"$PACKAGE_PATH/campusauth/campusauth/files/usr/bin/campusauth-ctl" \
		"$PACKAGE_PATH/campusauth/campusauth/files/usr/bin/multidial-ctl" \
		"$PACKAGE_PATH/campusauth/campusauth/files/usr/bin/renewip" \
		"$PACKAGE_PATH/campusauth/campusauth/files/usr/bin/campus-auto-ifdown" \
		"$PACKAGE_PATH/campusauth/campusauth/files/usr/bin/campus-auto-ifup" \
		"$PACKAGE_PATH/campusauth/campusauth/files/usr/bin/campus-switch-dhcp" \
		"$PACKAGE_PATH/campusauth/campusauth/files/usr/bin/campus-switch-pppoe" \
		"$PACKAGE_PATH/campusauth/luci-app-campusauth/root/usr/libexec/rpcd/luci.campusauth"
fi

# 4. Enable Qualcomm NSS ECM MACVLAN hardware offload when kernel/patch support is present
ECM_MK="./feeds/nss/qca-nss-ecm/Makefile"
if [[ "$WRT_TARGET" == qualcommax && -f "$ECM_MK" ]]; then
	if ls ./feeds/nss/qca-nss-ecm/patches/*macvlan*.patch >/dev/null 2>&1 || \
	   grep -rq 'macvlan_get_mode' ./target/linux/ 2>/dev/null; then
		echo "=== Enabling qca-nss-ecm MACVLAN offload for multi-dial NSS compatibility ==="
		if ! grep -q 'ECM_INTERFACE_MACVLAN_ENABLE=y' "$ECM_MK"; then
			sed -i 's/ECM_INTERFACE_VLAN_ENABLE=y \\/ECM_INTERFACE_VLAN_ENABLE=y \\\n\t\t\t   ECM_INTERFACE_MACVLAN_ENABLE=y \\/' "$ECM_MK"
		fi
	fi
fi

# 5. Kernel & Qualcomm PPE macvlan flowtable hardware offload compatibility
#    (a) Generic Kernel patch: implement macvlan .ndo_fill_forward_path & SW NEIGH outdev
#        preservation so single-line multi-dial macvlan WANs offload cleanly via nf_flow_table
#        across Qualcomm PPE, MediaTek Filogic PPE, and software flowtable targets.
MACVLAN_KPATCH="$PATCHES_DIR/kernel/990-net-macvlan-fill-forward-path.patch"
for HACK_DIR in ./target/linux/generic/hack-6.*; do
	[ -d "$HACK_DIR" ] || continue
	KVER="${HACK_DIR##*hack-}"
	if grep -rq 'nf_flow_upper_stats_add' \
		"./target/linux/generic/pending-${KVER}" \
		"./target/linux/generic/backport-${KVER}" \
		"$HACK_DIR" 2>/dev/null; then
		echo "=== Installing generic macvlan flowtable patch into $HACK_DIR ==="
		tr -d '\r' < "$MACVLAN_KPATCH" > "$HACK_DIR/990-net-macvlan-fill-forward-path.patch"
	else
		echo "=== Skipping generic macvlan flowtable patch for $HACK_DIR (requires 6.18+ nf_flow_table_path/upper_stats) ==="
	fi
done

# Check the entire overlay in either direction. A single existing symbol
# does not prove that every hunk was applied.
apply_driver_patch() (
	local source="$1" patch_file="$2" tmp
	if [[ ! -f "$source" ]]; then
		echo "Driver source unavailable: $source" >&2
		[[ "${WRT_PRODUCTION:-0}" != 1 ]] || return 1
		return 0
	fi
	tmp="$(mktemp)"
	trap 'rm -f "$tmp"' EXIT
	tr -d '\r' < "$patch_file" > "$tmp"
	local -a args=(-p1 --batch --fuzz=0 -i "$tmp")
	if patch "${args[@]}" --forward --dry-run; then
		patch "${args[@]}" --forward --no-backup-if-mismatch
	elif patch "${args[@]}" --force --reverse --dry-run; then
		echo "Already applied $patch_file"
	else
		echo "Required patch failed for $source ($patch_file)" >&2
		return 1
	fi
)

if [[ "$WRT_TARGET" == qualcommax ]]; then
	apply_driver_patch ./target/linux/qualcommax/files/drivers/net/ethernet/qualcomm/qca_ppe_flow_offload.c \
		"$PATCHES_DIR/qualcommax/990-qca-ppe-macvlan-offload.patch"
	if [[ "$WRT_WIFI" == WIFI-YES ]]; then
		apply_driver_patch ./package/qca-nss/nss-wifi-drv/src/nss_flow.c \
			"$PATCHES_DIR/qualcommax/991-nss-wifi-drv-macvlan-src-mac.patch"
	fi

	# (d) Cap IPQ6000 boards without cpu-supply at the rated 1.2 GHz OPP.
	IPQ6000_OPP_PATCH="$PATCHES_DIR/qualcommax/992-cpufreq-ipq6000-cap-unregulated-1200mhz.patch"
	if [[ "$WRT_SUBTARGET" == ipq60xx && -f "$IPQ6000_OPP_PATCH" ]]; then
		for QCA_PDIR in ./target/linux/qualcommax/patches-6.*; do
			[ -d "$QCA_PDIR" ] || continue
			if grep -rq --include='*.patch' --exclude="${IPQ6000_OPP_PATCH##*/}" 'opp-1512000000' "$QCA_PDIR"; then
				echo "=== Installing IPQ6000 unregulated 1.2GHz CPU OPP cap into $QCA_PDIR ==="
				tr -d '\r' < "$IPQ6000_OPP_PATCH" > "$QCA_PDIR/${IPQ6000_OPP_PATCH##*/}"
			fi
		done
	fi

	if [[ "$WRT_WIFI" == WIFI-YES ]]; then
		apply_driver_patch ./package/qca-nss/nss-wifi-drv/src/nss_ring.c \
			"$PATCHES_DIR/qualcommax/993-nss-wifi-drv-log-poll-interval.patch"
	fi

	# (f) Enable the IPQ60xx/IPQ807x ramoops@4ed00000 panic log across reboots.
	for QCA_KCFG in ./target/linux/qualcommax/config-6.*; do
		[ -f "$QCA_KCFG" ] || continue
		for sym in \
			"CONFIG_PSTORE=y" \
			"CONFIG_PSTORE_DEFAULT_KMSG_BYTES=10240" \
			"CONFIG_PSTORE_COMPRESS=y" \
			"CONFIG_PSTORE_CONSOLE=y" \
			"CONFIG_PSTORE_RAM=y" \
			"CONFIG_REED_SOLOMON=y" \
			"CONFIG_REED_SOLOMON_ENC8=y" \
			"CONFIG_REED_SOLOMON_DEC8=y"
		do
			key="${sym%%=*}"
			sed -i "/^# ${key} is not set$/d; /^${key}=/d" "$QCA_KCFG"
			echo "$sym" >> "$QCA_KCFG"
		done
	done
fi
