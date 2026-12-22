This is a (long overdue) test harness for the nat46.ko module.

The goal is to trivially run it in two modes:

- as a CI in github
- as a local test bench

The high-level setup is more or less how this module was originally written some years ago:
a kernel running under KVM, mounting the host filesystem via p9, and loading
the module from there.

However, as an experiment, I decided to do it in a much more lightweight fashion -
rather than going the classic route of building the disk image of the root device and
mounting that, with the help of LLM I built a custom /init, which gives enough of
a shell-like experience to do the system bring-up and tests within it.

In part it is done to test-drive another project of mine: https://github.com/ayourtch/oside,
whose purpose in life is to allow to relatively easily do packet manipulations from Rust.

Admittedly, it is a fair bit less feature-complete than Scapy at this point, but not having
to deal with installation and management of Python inside the disk image is arguably worth the hassle.

The init shell has a command "oside", which gives a rudimentary TUI to edit the jsonl files with
the packets. Also one can use "pcap2json" command inside the shell to convert the files inside the shell.

The tests are sitting under tests/ directory, and need to be executed one-by-one from startup.run - this
script is executed immediately at bootup. In the future the tests *may* be moved into autoexec.run, which
is also run at startup, but with a delay that allows the user to break into interactive shell.

Each test should configure nat46 device(s) as it sees fit, inject some packets, and capture the expected
packets into test-data/captured/*testname*.jsonl. After the VM run concludes, each captured file is compared
with its sibling file in test-data/expected/*testname*.jsonl, and is expected to be identical, modulo timestamps.

Admittedly this is not *too* much of a framework, but hopefully should allow for some relatively useful tests
to be done relatively easily.

## Tests

- `tests/basic/` — the original vector: an IPv4 TCP packet (192.168.1.100 →
  8.8.8.8, sport 12345/dport 81, 44 payload bytes of 0x2a) injected on tap0
  and translated to IPv6 (2001:db8:1:1::1 → 2001:4860:4860::8888).
- `tests/badcsum/` — see "Checksum vectors and the P1 limit" below.

`startup.run` runs each `tests/*/test.run` in turn, and `run-test-harness`
compares every `test-data/captured/<name>.jsonl` against
`test-data/expected/<name>.jsonl` (timestamps stripped).

## Checksum vectors and the P1 limit

The TCP packet in `inject-tap0.jsonl` is 20 (TCP) + 44 (payload) = 64 bytes
of L4 data, so the L4 length in both pseudoheaders is 64.

| case | input IPv4/TCP checksum | translated IPv6/TCP checksum |
|---|---|---|
| `basic` (valid) | 60784 | 22663 |
| `badcsum` (invalid) | 60790 (+6) | 22669 (+6) |

Both were verified with an independent userspace recomputation (Python:
one's-complement sum over pseudoheader + TCP segment, with the checksum
field zeroed) and cross-checked against the incremental model in
`tests/csum_model.py` (the same `csum16_upd`/`csum_ipv4_unmagic`/
`csum_ipv6_remagic` math as the kernel patch): feeding 60784 yields 22663,
feeding the deliberately wrong 60790 yields 22669.

History: the `basic` vector originally injected 60790 (6 too high) and
expected the stock full-recompute result 22663. That matched only because
stock recomputes the checksum from scratch. The P1 patch updates it
incrementally — it swaps the pseudoheader contribution in/out of the
received checksum and preserves any error already in it — so the old
vector produced 22669 and failed. The fix applied here is to make the
`basic` input valid (60784, so both paths agree on 22663) and to keep the
old invalid vector as its own explicit test, `tests/badcsum/`
(`tests/badcsum/inject-tap0.jsonl` carries 60790; `test-data/expected/badcsum.jsonl`
expects 22669).

> Limit of P1: the incremental path *assumes the incoming L4 checksum is
> valid*. Real forwarded traffic normally satisfies this (the sender and
> any offload computed it), and a receiver of the translated packet will
> drop it if it does not verify. What P1 must never do is silently
> "repair" an invalid checksum, and the `badcsum` test pins that the
> +6 error is preserved rather than masked. If a future change wants
> validation/repair, it needs a full recompute (with its cost) — that is
> a datapath decision, not a harness tweak.

Note: the `badcsum` expected file is derived from the verified checksum
arithmetic above; it has not yet been confirmed by an actual KVM run in
the environment where this fix was prepared (no `/dev/kvm` there). Run
`./run-test-harness` on a KVM-capable host to confirm both tests.

## Known gap: injected UDP/IPv6 packet is not asserted

Both inject files also contain an IPv6 UDP packet on tap0
(2001:db8::1 → 2001:db8::2, sport 6666/dport 888). The packet itself is
valid: the raw payload after the UDP header is **57 bytes**, so
8 + 57 = 65 = UDP `len` = IPv6 `payload_length`, and its checksum
**49112 is correct** (one's-complement recomputation over the IPv6
pseudoheader with length 65 / next-header 17 gives exactly 49112 —
verified independently). No translation of it appears in any expected
file, solely because nothing routes it through nat46: its Ethernet
destination (86:8B:D5:ED:1E:03) matches neither tap0 nor tap1, and
2001:db8::1/::2 have no nat46 mapping or route via nat46dev (the
mappings in `test.run` are only 2001:db8:1:1::1/2 ↔ 192.168.1.100/101).
Asserting a v6→v4 UDP translation therefore needs a test that inserts a
matching mapping/route for this packet and a real KVM capture to record
the expected output first; it is not asserted here rather than inventing
an unverified expected file.

## Runner hardening (`run-test-harness`)

- `myinit` is downloaded only if missing, from the pinned `v0.0.10`
  release, and verified against a pinned SHA-256
  (`d79578710c94f4fc9c6a5f52a2d6380ec03a0221b810e1f75bc3902f5ac1991a`,
  computed by downloading — not executing — the asset). A mismatch, or
  an empty `MYINIT_SHA256`, fails closed. `MYINIT_ALLOW_UNVERIFIED=1`
  bypasses this and is only for a locally built `myinit` you trust.
  If upstream publishes a new `myinit`, bump `MYINIT_VERSION` and
  `MYINIT_SHA256` together.
- 9p layout (verified against myinit v0.0.10, whose strings show it
  mounts tag `host-code` at `/mnt/host` and then looks for
  `/mnt/host/test-harness/startup.run`, falling back to `/startup.run`):
  the share is only this `test-harness/` directory (guest `/mnt/host/`),
  **read-only**, not the whole repo checkout — so the primary path does
  not exist and the runner instead copies `startup.run` and
  `autoexec.run` into the initrd root, where the `/startup.run` /
  `/autoexec.run` fallback finds them. Captures come back through a
  second 9p share, `host-capture`, exposing only
  `test-data/captured/` (writable), mounted by `startup.run` over
  `/mnt/host/test-data/captured` with myinit's own mount syntax. The
  guest thus cannot rewrite `bin/check-test-result` or
  `test-data/expected/*.jsonl` (which the host executes/compares right
  after shutdown); as defence in depth the host hashes those files
  (plus the harness scripts) before the VM run and re-verifies them
  afterwards, refusing to compare if anything changed.
- No `sudo`: the kernel image must already be readable; otherwise the
  script fails with instructions. `./my-kernel` is refreshed from
  `KERNEL_FILE` on every run (no stale reuse), unless `KERNEL_FILE`
  already points at a pre-placed `./my-kernel`.
- KVM/qemu is preflighted: `kvm` or `qemu-system-x86_64` must exist
  (`qemu-system-x86_64` is preferred under `ALLOW_TCG=1`, since a `kvm`
  wrapper may force `-enable-kvm` and conflict with `-accel tcg`),
  `/dev/kvm` must be readable+writable, otherwise the script fails
  closed (`ALLOW_TCG=1` explicitly opts into slow emulation). A bare
  `-s` (QEMU's gdb-stub shortcut, which would pause the guest) was
  dropped from the command line.
- The VM run is wrapped in `timeout` (`HARNESS_TIMEOUT`, default 900s);
  if `timeout` is missing the script fails closed, unless
  `HARNESS_TIMEOUT=0` explicitly disables the timeout.
- Missing kernel modules, a missing `nat46/modules/nat46.ko`, a missing
  emulator, or a missing captured/expected file all fail fast with a
  named error instead of surfacing inside the guest or as a bare
  `diff` failure. Compressed modules (`.ko.xz`/`.ko.zst`/`.ko.gz`, as
  shipped e.g. by Fedora) are decompressed to plain `.ko` in the initrd.
- Test coupling: tests run via the `run /mnt/host/tests/<name>/test.run`
  lines in `startup.run` but are compared by iterating
  `tests/*/test.run`; the runner checks both sets match *before*
  starting the VM and fails fast if a test was added in only one place.
- Kernel caveat: by default the harness boots the *host* kernel and
  modules (`/boot`, `/lib/modules` for `$(uname -r)`). In CI that is
  the runner kernel — **not** the 6.12.112 deployment target. Set
  `KERNEL_FILE` / `KERNEL_MODULE_PATH` to pin a specific kernel tree.
