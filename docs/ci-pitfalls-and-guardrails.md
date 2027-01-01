# CI 故障复盘与推送前检查

遇到红灯，先看失败的步骤和第一条具体错误。`Compile Firmware` 返回 2 时，下载 `build-reports-*`，先查 `serial-error-tail.txt` 的最后 300 行，再用 `parallel.tsv`、`serial.tsv` 确认失败阶段。

## 七类故障与防复发措施

1. **旧版 nft 解析与冷启动。** Ubuntu 24.04 的 `nftables 1.0.9` 要求按位或的右操作数为常量。Ubuntu 26.04 的 `1.1.6` 接受动态表达式，因此在新版本通过仍须回测 24.04。`nft_rules.sh` 按 `0xfc000000` 掩码分别匹配 `0x10000000`、`0x20000000`，保留低 26 位。`owner_tests` 对实际生成的规则执行 `nft -c`、装载、租约确认和 UDP 验证。Azure 冷启动若缺 `/proc/sys/net/netfilter/nf_conntrack_acct`，先运行 `sudo modprobe nf_conntrack`，再用 `sudo unshare -n test -e /proc/sys/net/netfilter/nf_conntrack_acct` 复核。
2. **APK 的四处 tc 选择。** `tc-full` 与 `tc-tiny` 同时声明 `PROVIDES:=tc`，APK 在组装根文件系统时拒绝共存。逐一核对 `campus-mwan`、`campus-qos` 的 `+tc-full`、`Config/GENERAL.txt` 和上游 `qualcommax`、`qualcommbe` 的 `DEFAULT_PACKAGES`。`Handles.sh` 只改默认包列表中的独立词项，按赋值顺序处理覆盖、追加和 `?=`。遇到条件分支或动态列表时先检查上游变化。`make defconfig` 后必须有 `CONFIG_PACKAGE_tc-full=y`，禁止 `tc-tiny` 或 `tc-bpf` 取 `y`、`m`。独立 Rust CI 不执行固件的 APK 联合安装。更新 `Scripts/deps.lock` 前先确认配套仓库已发布对应提交。
3. **无 Wi-Fi 设备树。** `qualcommax` 的板级文件在 `dts/`，覆盖文件优先从 `files/arch/arm64/boot/dts/qcom/` 查找，兼容回退到 `dts/`。`ipq60xx` 需要 `ipq6018-nowifi.dtsi`，`ipq807x` 需要 `ipq8074-nowifi.dtsi`。仅改板级有效的 `#include`，跳过注释和 `*nowifi*` 文件。用 `cpp` 核实带行内注释的引用已切换。缺覆盖文件或没有匹配的板级引用必须失败，已改好的引用可重复执行。
4. **补丁上下文漂移。** 上游 `987-netfilter-flowtable-match-untagged-bridge-pvid.patch` 改变了头文件顺序，导致 `990-net-macvlan-fill-forward-path.patch` 在 `toolchain/kernel-headers` 准备时无法应用。`8e0f97e` 已调整插入位置，保留该修复。`git apply --numstat` 仅检查格式。升级内核时在独立构建机按上游实际顺序重放补丁并检查内核头准备步骤。
5. **制品边界和 ELF 架构。** `packages/Packages.manifest` 是包索引，缺少 `kernel - ` 行。`release.py stage` 和工作流只读目标目录顶层，排除 `Packages.manifest`。x86 转换只检查 `upload/` 顶层，避免子目录里的虚拟磁盘阻止生成或嵌套的 EFI 镜像被误用。手工混入的无内核清单仍须被 `manifest` 和 `verify` 拒绝。`rootfs.py` 显式校验 `rockchip`、`qualcommbe` 的 AArch64，未知目标直接失败。`ET_REL` 的 BPF 和内核对象不参与动态链接检查。
6. **WSL2 物理磁盘。** `df -h /` 显示的约 1 TB 是虚拟上限。每次运行前后都要在 Windows 查看 `(Get-PSDrive C).Free / 1GB`，并用 `fsutil.exe sparse queryrange <ext4.vhdx的完整路径>` 核对实际分配区间。禁止在 C 盘承载的 WSL 上运行完整 OpenWrt `make world`。只用独立临时目录，任务结束立即删除本次临时文件并运行 `sudo fstrim /`，再核对 Windows 剩余空间。
7. **Action 和发布条件。** [GitHub 已弃用 Node 20](https://github.blog/changelog/2025-09-19-deprecation-of-node-20-on-github-actions-runners/)。按完整提交 SHA 固定 Action，分别核验 `action.yml`、`restore/action.yml`、`save/action.yml` 的 `runs.using: node24` 及输入输出。`sign` 要求受保护的分支或标签、非 PR、非测试构建、`firmware-signing` 环境的 `FIRMWARE_SIGNING_PEM`、`FIRMWARE_KEY_ID` 与 `REVIEWED_BUILD_LOCKS`。`publish` 依赖 `sign`，通过 `firmware-publishing` 的 `FIRMWARE_TRUST_PEM` 验签，`VERIFIED_RECOVERY_TAGS` 必须指向同一配置下已签名且仍有效、计数较低的前一版。缺少前一版时须先评审恢复方案，禁止绕过校验。

**待实机核对。** MediaTek 的 `tplink_wma301-v2-256m-ubootmod` 和 `tplink_wma301-v2-ubootmod` 已不能按原名选中。上游只列 `tplink_wma301-v2`，更改配置前先确认硬件版本、RAM、闪存分区和引导方式，不能直接替换两个名称。

## Pre-Push Verification Checklist

在可丢弃的 Ubuntu 24.04 测试机、仓库根目录下运行以下 Bash 命令。需要 sudo、Git、GCC、Clang、Node.js、Ruff 和可用的网络命名空间。先确认磁盘空间，使用受信任的工作流副本。`python3-yaml` 仅用于逐步读取工作流，门禁脚本本身只需 Python 标准库、仓库脚本和 Bash。

```bash
(
set -euo pipefail
sudo apt-get update
sudo apt-get install -y python3-yaml curl make gcc clang zlib1g-dev pkg-config \
  libjson-c-dev cmake iproute2 conntrack nftables busybox openssl wireguard-tools qemu-utils
export PYTHONDONTWRITEBYTECODE=1
python3 Scripts/check-ci-invariants.py
ruff check --no-cache Scripts/{check-ci-invariants,release,rootfs,test-phase3}.py
git diff --check
git diff --exit-code HEAD -- Patches
test "$(git rev-parse HEAD:Patches)" = c39ffe6b0d037c54b4fc11619f0308081929b782
test -z "$(git ls-files --others --exclude-standard -- Patches)"

DEPS_LOCK="$PWD/Scripts/deps.lock"
source <(sed -n '/^LOOKUP_LOCK_COMMIT() {$/,/^}$/p' Scripts/Packages.sh)
count=0
while read -r repo branch sha; do
  [[ -z "$repo" || "$repo" == \#* ]] && continue
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]]
  [[ "$(LOOKUP_LOCK_COMMIT "$repo" "$branch")" == "$sha" ]]
  ((count+=1))
done < "$DEPS_LOCK"
test "$count" -eq 10

. /etc/os-release
test "$VERSION_ID" = 24.04
nft --version | grep -F 'v1.0.9 '
python3 -V | grep -F 'Python 3.12.'
export RUNNER_TEMP="$(mktemp -d /var/tmp/cwrt-verify.XXXXXXXX)"
trap 'sudo rm -rf -- "$RUNNER_TEMP"' EXIT
python3 - <<'PY'
import subprocess
import yaml

with open('.github/workflows/PR-Checks.yml') as stream:
    jobs = yaml.safe_load(stream)['jobs']
for job in ('host-checks', 'phase3'):
    for step in jobs[job]['steps']:
        if 'run' in step:
            print(job, step['name'], flush=True)
            subprocess.run(['bash', '-eo', 'pipefail', '-c', step['run']], check=True)
PY
)
```

核对 `PHASE3_PASS` 共 14 行、`PHASE3_COMPLETE 14`、退出码 0。`PHASE3_NATIVE_PRODUCERS=skipped` 与 `PHASE3_NATIVE_UARF=skipped` 表示本轮未测试独立原生组件。另在 Ubuntu 26.04 上重复运行工作流步骤，保留两套输出，固件安装、启动和签名结果另行验收。
