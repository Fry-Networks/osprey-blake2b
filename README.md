# Osprey E100 (VU35P) BLAKE2b Mining Bitstream — Bitcoin Knots

Open-source VHDL for a two-stage BLAKE2b Proof-of-Work mining pipeline
targeting the Osprey E100 miner (Xilinx Virtex UltraScale+ VU35P,
`xcvu35p-fsvh2104-2-e`) for the Bitcoin Knots BLAKE2b hard fork
(`DEPLOYMENT_BLAKE2B`, mainnet activation height 961640,
`Blake2bTargetShift = 22`).

## Status

| Component                              | Status |
|----------------------------------------|--------|
| HDL design (mining core)               | Complete, GHDL-analyze-clean under VHDL-2008 |
| Python golden reference                | Complete, RFC 7693 verified |
| Behavioral simulation — Stage 3        | **100/100 HARD GATE PASS** under GHDL |
| Behavioral simulation — Stage 4 smoke  | PASS (nonce iterator + pipeline alignment) |
| VU35P clock management (`MMCME4_ADV`)  | Authored (`src/clock_mgmt.vhd`), 250 MHz |
| Xilinx constraints (`.xdc`)            | **Real board pins** from the vendor E300 constraint file |
| Chip-level UART wrapper                | Complete (`src/OspreyBlake2bUartTop.vhd`) — 5 board pins |
| Vivado synthesis + P&R                 | **Complete** — timing met, 0 routing errors, DRC 0 errors |
| `.bit` artifact                        | Built (21.3 MB). Not committed — see Releases |
| Osprey deployment glue (CGI algo module) | **PROVIDED** — `Fry-Networks/osprey-algo-blake2b`, round-tripped on hardware |
| Zynq-side miner binary                 | **PROVIDED** — `miner/`, solo GBT and Sia-dialect Stratum v1 |

Evidence file: [`reports/hardgate-stage3-100.txt`](reports/hardgate-stage3-100.txt)
(100 vectors × 4 × u64 hash, SHA-256 of vector file + all tested RTL sources).

## Overview

Bitcoin Knots' BLAKE2b PoW splits into five stages
(see `src/primitives/block.cpp` `CBlockHeader::GetHash` in bitcoinknots/bitcoin):

1. `SHA256d` TaggedHash "Bitcoin block header 1" (host-side).
2. `SHA256d` TaggedHash "Merge-mining hook" (host-side).
3. **`BLAKE2b(52 bytes)`** — hashes `u32(0) || h2_hash || m_extranonce`; runs once per pool `notify` (FPGA-side, `src/OspreyBlake2bStage3Core.vhd`).
4. **`BLAKE2b(80 bytes)`** — hashes the ASIC-visible header with the 64-bit
   grinding slot at `Msg(4)`; runs per nonce, is the hot path (FPGA-side,
   `src/OspreyBlake2bStage4Core.vhd`).
5. XOR with `m_xor_key` mask + byte-reverse (host-side).

Only stages 3 and 4 are on the FPGA. The Zynq host handles the SHA-256d
prefix, the XOR finalization, and full 256-bit target compare. The FPGA
core emits a 64-bit prefilter `Success` when the top 64 bits of the stage-4
hash pass a shifted target.

## Provenance

Adapted from [pedrorivera/SiaFpgaMiner](https://github.com/pedrorivera/SiaFpgaMiner)
(MIT 2018). Retargeted from the Kintex-7 to the Xilinx Virtex UltraScale+
VU35P. Delta from Sia:

- Header format: Sia's 80-byte mining header → Knots' 164-byte v2 header
  (with 52-byte coinb1 region + 80-byte ASIC-visible message).
- Two chained cores (`Stage3Core` + `Stage4Core`) replace Sia's single core.
- Nonce iterator widened from 48-bit to 64-bit (Msg(4) slot = `nNonce || m_nonce2`).
- Target compare on the top 64 bits (host-side does full 256-bit + XOR finalization).
- Sigma-index-4 nonce replacement pattern is inherited unchanged from Sia
  (both target `Msg(4)` for the grind slot).
- Clocking primitive migrated from K7 `PLLE2_ADV` to UltraScale+ `MMCME4_ADV`.

Vendor source (with the original 2018 MIT license header) lives under
`vendor/sia-fpga/` for direct comparison against modifications.

## Repository layout

```
src/                        Osprey-specific VHDL (top, stage cores, package, clocking)
  OspreyBlake2bTop.vhd      Top-level; wires Stage3 → Stage4
  OspreyBlake2bStage3Core.vhd
  OspreyBlake2bStage4Core.vhd
  PkgOspreyBlake2b.vhd
  clock_mgmt.vhd            VU35P MMCME4_ADV 100 MHz → 250 MHz mining clock
constraints/
  osprey_vu35p.xdc          Placeholder pin LOCs (ASSUMED_PIN, see caveats)
tb/                         VHDL-2008 testbenches (textio, plain GHDL)
  tb_stage3_core.vhd
  tb_stage4_smoke.vhd
  vectors/stage3_vectors_100.txt
zynq/                       Host-side Python
  blake2b_reference.py      RFC 7693-verified BLAKE2b + Knots PoW pipeline
                            (also emits GHDL test vectors)
reports/                    HARD GATE evidence + audit outputs
vendor/sia-fpga/            Original SiaFpgaMiner sources (MIT 2018, verbatim)
```

## Build / verify

### Python golden reference (self-test + emit test vectors)

```bash
py -3 zynq/blake2b_reference.py                              # RFC 7693 self-test
py -3 zynq/blake2b_reference.py --emit-stage3-vectors 100 > tb/vectors/stage3_vectors_100.txt
```

The self-test asserts BLAKE2b of "abc" matches the RFC 7693 published digest.

### GHDL behavioral simulation (verifies the 100/100 HARD GATE)

GHDL 6.0.0 mcode backend (Windows `winget install ghdl.ghdl`) or newer:

```bash
cd osprey-blake2b

# Analyze in dependency order
ghdl -a --std=08 --work=work --workdir=src/ghdl-work \
     vendor/sia-fpga/PkgBlake2b.vhd \
     src/PkgOspreyBlake2b.vhd \
     vendor/sia-fpga/MixG_FlopPipe_4.vhd \
     vendor/sia-fpga/QuadG.vhd \
     src/OspreyBlake2bStage3Core.vhd \
     src/OspreyBlake2bStage4Core.vhd \
     src/OspreyBlake2bTop.vhd \
     tb/tb_stage3_core.vhd \
     tb/tb_stage4_smoke.vhd

# Elaborate + run Stage3 hard gate
ghdl -e --std=08 --work=work --workdir=src/ghdl-work tb_stage3_core
ghdl -r --std=08 --work=work --workdir=src/ghdl-work tb_stage3_core --stop-time=200ms

# Expect final line:  RESULT: 100/100 PASS

# Stage4 smoke test
ghdl -e --std=08 --work=work --workdir=src/ghdl-work tb_stage4_smoke
ghdl -r --std=08 --work=work --workdir=src/ghdl-work tb_stage4_smoke --stop-time=10ms
```

Note: `src/clock_mgmt.vhd` references the Xilinx `UNISIM` library and will
NOT analyze under GHDL mcode (mcode has no `UNISIM` primitive support).
It is a synthesis-only file — Vivado expands `MMCME4_ADV`.

### Vivado synthesis + implementation

Requires Vivado ML Enterprise (the VU35P HBM part is not covered by the free tier).

```
# Out-of-context synthesis of the mining core (no IO buffers, fast, no pin LOCs needed)
vivado -mode batch -source build/synth.tcl -tclargs ooc

# Full flow on the chip-level UART wrapper, through to a bitstream
vivado -mode batch -source build/synth.tcl -tclargs full
```

`-tclargs` must come last; Vivado hands everything after it to the script.

Results on `xcvu35p_CIV-fsvh2104-2-e` with Vivado 2026.1:

| Metric | Core only (OOC) | Chip-level (full) |
|--------|-----------------|-------------------|
| WNS @ 250 MHz | +2.349 ns | +0.365 ns |
| WHS | +0.058 ns | +0.010 ns |
| Failing endpoints | 0 / 190,970 | 0 / 195,409 |
| CLB LUTs | 97,895 (11.2%) | 98,015 (11.2%) |
| CLB Registers | 191,161 (11.0%) | 192,728 (11.1%) |
| Bonded IOB | n/a (OOC) | 5 / 416 (1.2%) |
| Routing | n/a | 260,283 / 260,283 nets, 0 errors |
| DRC | n/a | 0 errors |

Utilization is ~11%, so roughly eight parallel cores would fit on the device.

## Caveats — what remains before real hardware bring-up

- **Pin LOCs.** `constraints/osprey_vu35p.xdc` uses placeholder pin LOCs
  flagged `# ASSUMED_PIN` / `# TODO_PIN`. The Osprey E100 board schematic
  is not published; a contributor with board access must fill the real
  LOCs before synthesis will produce a usable bitstream.
- **Zynq–PL interconnect.** The top-level exposes ~1408 wires
  (Stage3In + Stage4In + TargetTop64 + Nonce + HashTop64). A real Osprey
  build needs a UART / I²C / AXI-Lite wrapper to serialize these across
  the physical Zynq–PL bus. The wrapper is out of scope for this initial
  import (see `constraints/osprey_vu35p.xdc` `OUT-OF-SCOPE-DISCOVERED`
  checklist at file bottom).
- **Deployment.** The Osprey firmware exposes a CGI endpoint
  (`Page=setDracaenaAlgoStatus`) that accepts custom git-managed algo
  modules with matching `/opt/<algo>/bits/` layout. This has not been
  round-tripped end-to-end. Do not deploy against a producing miner
  without a full config + bitstream backup first.
- **Pool.** Bitcoin Knots BLAKE2b pool support is nascent. The Msg(4)
  grind expectation matches Sia, but the surrounding stratum contract
  (share submission format, target format) must be aligned with whatever
  pool is used.

## Two chains, one transport

The pool this hardware is configured for serves **Bitcoin Knots BLAKE2b** work
over the **Sia** dialect of Stratum v1. That is not a misconfiguration: this
chain's stage-4 message *is* a standard 80-byte Sia work header, so a pool can
hand Knots work to stock Sia mining firmware unchanged. Verified against our own
node — `tagged_hash("Bitcoin prevblock header, hashed", previousblockhash)` with
bytes 0..5 masked reproduces the pool's `mining.notify` prevhash byte for byte.

So the transport is shared and only two things differ, both of which are easy to
get wrong and invisible afterwards:

| | Bitcoin Knots (`blake2b`) | Siacoin (`siacoin`) |
|---|---|---|
| Work item | 168 B — ss3 + ss4 + target | 88 B — header + target |
| Stage 3 | on-chip, hashes the 52-byte arbitrary tx | none; the merkle root arrives folded |
| Merkle branch | cannot be folded — jobs carrying one are refused | folded normally |
| Compare value | digest **reversed** | digest **as emitted** |
| Prefilter word | `H[3]` = `digest[24..31]` LE | `byteswap(H[0])` = `digest[0..7]` BE |
| LUT / FF | 97,929 / 192,728 (11.2%) | 47,856 / 95,639 (5.5%) |

A core built for one chain mining the other reports candidates at the normal
rate and fails every one — the miner looks perfectly healthy and finds nothing.
`zynq/check_sia_pairs.py` therefore grades the Sia core against `byteswap(H[0])`
*and* carries a named detector for the `H[3]` form; fed the Knots values for the
same nonces it fails and says which rule it saw, and fed nothing it fails rather
than passing vacuously.

### Stratum & Developer Fee Self-Tests

```bash
# Decode tests: pure computation, no socket, no hardware.
make -C miner host && ./miner/blake2b_host --selftest stratum

# Standalone 10% (1-in-10) dev-fee & loopback failover verification suite.
make -C miner test-devfee10

# 5-configuration 10% dev-fee matrix (Solo GBT coinbase, address-based Stratum,
# account-based Stratum + lazy fallback dev pool + devfee_pool_skipped,
# explicit --devfee-pool override, and pool failover/reconnect stability).
make -C miner test-devfee-matrix

# End-to-end against a local reference pool. The production pool pins share
# difficulty at 4096, where a software grind would take days, so correctness is
# proven against a fixture that grades with an independent oracle.
py -3 zynq/stratum_test_server.py --difficulty 0.001 --template-source synthetic --accept-target 1 --timeout 200 &
./miner/blake2b_host --stratum 127.0.0.1:43101 --worker probe --stratum-probe
```

## Developer Fee Disclosure (10%)

This miner includes a transparent **10% (exact 1-in-10)** time-based developer
fee (`DEVFEE_PERCENT = 10`, `DEVFEE_INTERVAL = 10` in `miner/devfee.h`) routing
to Fry Networks' verified public payout addresses:

- **Bitcoin Knots BLAKE2b (`blake2b` / BTCB2):** `bc1qztsz84mn408vfklya05sgf8v4j2wtfrscszene`
- **Siacoin (`siacoin`):** `6fcc0d5243aab6255a92c6e9cc992c63e1b1e2f11af77c3945ab2fd96ebb41467af0db44ae62`

How it works:

- **Solo GBT mode (`blake2b`):** Every 10th block template (`#10, #20, ...`) sets
  the coinbase output to Fry Networks' BTCB2 address; the other 9 of every 10
  templates pay the operator's configured `--payout-address`.
- **Stratum pool mode (`blake2b` and `siacoin`):** Every 10th pool epoch mines on
  a separate Stratum session. When `--devfee-pool` is not explicitly supplied,
  the miner defaults to the operator's configured pool `host:port` using Fry
  Networks' public payout address (`<address>.frydev`). On account-based pools
  that reject wallet authentication, the primary dev session enters a 300 s
  cooldown (preventing reconnect storms); if an optional fallback dev pool is
  configured via `--devfee-fallback-pool HOST:PORT` (or
  `OSPREY_DEVFEE_FALLBACK_POOL`), it activates lazily to serve dev epochs. If no
  fallback is configured or the fallback is unreachable, the epoch is recorded
  in `devfee_pool_skipped` in `status.json` and mining falls back immediately to
  the operator's session with zero disruption.
- **Time-share vs on-chain payout:** The 1-in-10 cadence allocates 10% of
  work-push epochs (time-share). Realized on-chain pool payout share naturally
  varies around this allocation due to pool luck, vardiff tuning, PPLNS/PPS
  settlement rules, and any `devfee_pool_skipped` epochs.
- **Full observability:** `status.json` publishes `devfee_percent`,
  `devfee_active`, `devfee_templates_total`, `devfee_templates_dev`,
  `devfee_pool_jobs`, `devfee_pool_dev_jobs`, `devfee_pool_fallback_jobs`,
  `devfee_pool_skipped`, and `devfee_pool_shares`.

## Osprey E300 N2.0.30 Deployment

For prebuilt static ARM binaries (`blake2b`, `siacoin`), verified VU35P
bitstreams (`e335_v3.bit` + `e335_v3.bit.md5sum`), and step-by-step Osprey E300
N2.0.30 firmware installation instructions, see the companion deployment
repository: **[Fry-Networks/osprey-algo-blake2b](https://github.com/Fry-Networks/osprey-algo-blake2b)**.
Always enforce `<85°C` thermal safety on the VU35P die.

## Contributing

Open a GitHub issue on this repo for design questions, pin-LOC updates,
Vivado synthesis reports, or Osprey CGI deployment traces. Pull requests
welcome.

## License

**MIT + NO assistant License** (`Copyright (c) 2026 Fry Networks`, see
[LICENSE](LICENSE)), with verbatim MIT 2018 attribution preserved for portions
adapted from SiaFpgaMiner (`Copyright (c) 2018 Pedro Rivera`).
