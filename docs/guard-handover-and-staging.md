# Guard handover and offline verification

## Routing

Guard coordinates one boot-local writer through `/tmp/campuswrt/owner-lease.json`. Route mutations take the owner, multidial, Guard and MWAN flocks in that order. The short actions in `/lib/campusguard/owner.sh` release all four before requesting a service stop. The management check uses the connected LAN on `br-lan` by default. Guard init supplies the actual device through `CAMPUSWRT_MANAGEMENT_DEV`.

During transfer the nft fence temporarily drops forwarding and marked local output. The coordinator rechecks the connected management route, exact selectors and device identity. It waits for an empty routing mark field in conntrack and for withdrawal evidence. It never flushes conntrack. Any outstanding high-bit reference can therefore delay a transfer. A crash, ambiguous ownership, or failed readback can leave `repair_required` with forwarding fenced. Retain out-of-band management. Inspect the lease, `ip -j -N -4 rule show`, `ip -j -N -4 route show table all`, `nft list ruleset`, conntrack and both services before any operator repair. Deleting a lease or restarting a writer cannot establish ownership.

Multidial persists account IDs in UCI and non-secret slot metadata in `/etc/campusauth/line-slots.json`. It respects the MWAN boot-local reservations in `/tmp/campus-mwan/line-slots.json`. A removed line can still occupy a slot until boot changes. WG endpoint repair in MWAN mode requires `wg_stun.main.allow_mwan_local_out=1`, a delegated predecessor or matching journal, and a fresh, unique, non-tunnel path. The default is disabled.

## Evidence and provisioning

The Guard `forward_guard` chain marks live CDN traffic with `0x01000000` at
`filter - 5`. At `filter + 2`, `campusqos_hw` reads the bit and sets skb priority
`0:5` for media or `0:9` for higher-priority games and VIPs without writing
packet or connection marks. At `filter + 5`, every Guard flow add checks
`cg_admitted` against the ingress and egress ifindices and the masked MWAN
slot. It also requires original direction and terminal class 43. The set starts
empty and expires in the kernel. The admission worker verifies every renewal
and requires independent evidence of a drain before ownership can change.

The `effective_offload` file tells QoS which flowtable is provisioned.
A detected QCA PPE or a shaper marker permits upload-only bootstrap with
`nss_qdisc` enabled. Neither observation supplies a signed grant. AutoRate,
download shaping or software fallback with an upload cap keeps traffic on
the CPU. The legacy `passthrough` value receives strict handling.

The default offload decision is `cpu_required`. Both selective modes are requests. Only a single independently verified IPv4 path with terminal inspection, complete accounting and no additional CPU work can use the timed flowtable gate. Every other scope stays on CPU. Pending QoS obligations, stale or missing companion evidence, unsupported backends and unverified drains prevent admission. The driver integration must publish a private `/tmp/campusguard/backend.json` attesting the current interface, line, policy, path epoch, enforcement, accounting and withdrawal capabilities. A successful setup command cannot prove a hardware hit or a drain.

Provision root-owned trust material in `/etc/campuswrt` independently of downloads. Keep signing keys off the device. Provision current-boot clock evidence at `/var/run/campuswrt-clock.json` with `boot_id`, boolean `synchronized` and integer `unix_s`. The clock service must invalidate evidence on loss of trust.

* `qualification.pem` is the Ed25519 public key for `board-matrix.json` and detached `board-matrix.sig`. The installed identity in `board.json` supplies the tuple fields listed in `Scripts/board_matrix.py`. Update this trusted identity whenever the image, board, driver, topology or policy changes. An independent qualification run must supply the positive control, excluded CPU controls, five matched pairs, byte error in basis points, and recovery and withdrawal evidence. VM rows cannot qualify hardware.
* `image.pem` is the image authority. `device.json` binds `role` (image), `channel`, `key_id`, `board`, `subtarget`, `arch`, `kernel`, `abi`, a protected integer `release_floor`, and boolean `clock_trusted` and `recovery_verified`. Provision `erase_block_bytes` on flash so reserve accounting rounds up to the board's erase size.

The host accepts a JSON array of measured rows. The verifier takes one expected tuple.

```sh
python3 Scripts/board_matrix.py sign board-matrix.json "$QUALIFICATION_KEY" rows.json
python3 Scripts/board_matrix.py verify board-matrix.json qualification.pem expected-tuple.json
python3 Scripts/release.py preflight ./download /trusted/device
```

The device command accepts a flat bundle directory and an existing root-owned private staging parent on the target writable partition.

```sh
campuswrt-upgrade-check /mnt/download /mnt/staging
```

The command verifies a private copy and atomically renames it to `verified`. It refuses to overwrite a previous successful stage. It leaves the release floor untouched. Only a board-specific installer with measured storage fit, an authenticated predecessor, boot confirmation and proven recovery may flash or advance that floor.

## Linux regression suite

Run in a disposable WSL2 or Linux environment with root privileges, real iproute2, nftables, conntrack, BusyBox, ucode including fs and resolv, Python 3.11+ and OpenSSL 3. Keep TMPDIR outside /tmp. The test bind-mounts a private runtime directory over /tmp in its own namespace.

```sh
mkdir -p /var/tmp/cwrt-p3-ci
TMPDIR=/var/tmp/cwrt-p3-ci PYTHONDONTWRITEBYTECODE=1 unshare -mnpf --mount-proc python3 Scripts/test-phase3.py
```

The suite uses synthetic service receipts, qualification data, WG and DNS commands. It exercises kernel state, signatures and staging locally. Hardware acceleration, actual OpenWrt boot ordering, power interruption and flash recovery require separate board trials.
