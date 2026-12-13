# MOLE VOLE-in-the-Head and UOV/MAYO Security Analysis

This repository audits Cloudflare Research's `vole-mole` at commit `87af6871`, `vole-mole-rs` at commit `21bf0670`, and the December 2026 MOLE drafts at `df3f48e8`. It ships compiled patches, malicious-prover adversarial suites, and interleaved paired benchmarks across C++23, native Rust, and Node.js V8 WebAssembly targeting scalar and `+simd128` `wasm32-unknown-unknown`. A zero-dependency Python model checks wire sizes, BAVC clustering, and Schur-Macaulay estimates. Pure-stdlib Lean 4 formalizes the quadratic polar, selector, carry-lookahead, and wire-byte conservation theorems.

## GitHub PR Previews

### Staged Upstream PR Series

Each stacked branch below isolates one reviewable change set with dedicated regression and cross-language interop tests across Rust and C++23. Experimental `rvoleith` is excluded from these upstream branches.

| PR | Target | Tip | Scope and Key Tests | GitHub Diff Preview |
| :--- | :--- | :--- | :--- | :--- |
| **PR-R1** | `vole-mole-rs` | `7bb031d` | Karatsuba GF(2^128), `wasm32 +simd128` UOV backend, WASM CI job | [Compare 5 files](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/compare/21bf06705c68421987b7180bbfcd6e8ddb9d69bb...grittygrease:vole-mole-rs:pr-r1-simd-arith) |
| **PR-R2** | `vole-mole-rs` | `8f9e9eb` | Constant-time `combine_ct`, lazy UOV reduction, decoupled `Qs` trait | [Compare 7 files](https://github.com/grittygrease/vole-mole-rs/compare/pr-r1-simd-arith...pr-r2-ct-uov-eval) |
| **PR-R3** | `vole-mole-rs` | `a7975ba` | Flat `Arc` shared-seed `AnchorSet`, `vinegar_seed` separation, `zeroize` | [Compare 23 files](https://github.com/grittygrease/vole-mole-rs/compare/pr-r2-ct-uov-eval...pr-r3-shared-seed-anchors) |
| **PR-R4** | `vole-mole-rs` | `ac7b3f3` | Additive `Suite` trait, degree-9 gadgets, CipherPoW `0x0b`, interop vectors | [Compare 15 files](https://github.com/grittygrease/vole-mole-rs/compare/pr-r3-shared-seed-anchors...pr-r4-gadgets-cipherpow) |
| **PR-R5** | `vole-mole-rs` | `be69a75` | Single-key Beullens codec, `Hardened128s`, cross-param vinegar and public API tests | [Compare 19 files](https://github.com/grittygrease/vole-mole-rs/compare/pr-r4-gadgets-cipherpow...pr-r5-beullens-suites) |
| **PR-R6** | `vole-mole-rs` | `e08c62d` | Research track: additive `d = 32` Keccak, Karatsuba QS, `tau = 10` and `9` | [Compare 21 files](https://github.com/grittygrease/vole-mole-rs/compare/pr-r5-beullens-suites...pr-r6-d32-keccak-research) ([full stack](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/compare/21bf06705c68421987b7180bbfcd6e8ddb9d69bb...grittygrease:vole-mole-rs:pr-r6-d32-keccak-research)) |
| **PR-C1** | `vole-mole` | `b5b2c14` | ABI-safe `em128s` Meson config, `zeroize`, include hygiene, PoMFRIT isolation test | [Compare 26 files](https://github.com/cloudflareresearch/vole-mole/compare/87af6871f49d29f9613ee893485c50566ca7d620...grittygrease:vole-mole:pr-c1-suite-config-ci) |
| **PR-C2** | `vole-mole` | `eabfb94` | Degree-9 tree selector, 8-bit CLA, refreshed KATs, CT verification | [Compare 17 files](https://github.com/grittygrease/vole-mole/compare/pr-c1-suite-config-ci...pr-c2-degree9-gadgets) |
| **PR-C3** | `vole-mole` | `b9a5e8c` | Opt-in Rivain Config 2 CipherPoW with `0x0b` interop, pinned KATs, and CI jobs | [Compare 19 files](https://github.com/grittygrease/vole-mole/compare/pr-c2-degree9-gadgets...pr-c3-rivain-cipherpow) ([full stack](https://github.com/cloudflareresearch/vole-mole/compare/87af6871f49d29f9613ee893485c50566ca7d620...grittygrease:vole-mole:pr-c3-rivain-cipherpow)) |

### Monolithic Benchmark Snapshot Branches

Two frozen monolithic fork branches match the benchmarked patch files in `rust_patch/` and `cpp_patch/` bit-for-bit. Treat these patches strictly as benchmark provenance snapshots, not upstream-ready code. They predate the staged PR hardening above, including `vinegar_seed` separation, secret `zeroize`, additive `Suite` types, ABI-safe C++ configuration, and the C++ `0x0b` CipherPoW byte, and still include Cargo-feature `adversarial-prover` and experimental `rvoleith`:
- `vole-mole-rs` at `21bf0670`: [`grittygrease/vole-mole-rs@mole-v2-full`](https://github.com/grittygrease/vole-mole-rs/tree/mole-v2-full), [compare 34 files](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/compare/21bf06705c68421987b7180bbfcd6e8ddb9d69bb...grittygrease:vole-mole-rs:mole-v2-full)
- `vole-mole` at `87af6871`: [`grittygrease/vole-mole@mole-gadgets-cipherpow`](https://github.com/grittygrease/vole-mole/tree/mole-gadgets-cipherpow), [compare 13 files](https://github.com/cloudflareresearch/vole-mole/compare/87af6871f49d29f9613ee893485c50566ca7d620...grittygrease:vole-mole:mole-gadgets-cipherpow)

## Implemented Stack and Key Verified Findings

All timings, sizes, and payloads below ceil outward, while speedups and percentage reductions floor outward. Native Apple M2 benchmarks ran interleaved against pristine `21bf0670` and `87af6871`; full testbed metadata and raw sample tables live in `rust_patch/BENCHMARKS_RUST_WASM.md` and `cpp_patch/BENCHMARKS.md`.

1. **Zero-Wire-Change Speed and Shared-Seed Memory Gains:** Keeping proofs byte-for-byte identical to upstream `21bf0670`, `rust_patch/` adds 3-mul Karatsuba $\mathbb{F}_{2^{128}}$ arithmetic, lazy per-row UOV reduction, constant-time `Combination::combine_ct`, and a register-only `wasm32 +simd128` `u8x16_swizzle` GF(256) backend. Factoring one shared $(P_1, P_2)$ across all $N$ anchors via `AnchorSet::from_shared_seed_p3s` speeds up 64-anchor `VOLE-IHAT` `3.59x` prove and `4.72x` verify natively, and `2.54x` and `1.74x` in V8 WebAssembly. Expanded map payload drops `6.31x` from `19.62 MiB` to `3.11 MiB` at `N = 64`. At `N = 256`, payload drops `6.74x` from `78.45 MiB` to `11.64 MiB`, while native speedups reach `4.62x` prove and `6.24x` verify.
2. **Up to 49.0% Smaller Proved Proofs:** Retaining FAEST v3's proved 32-byte One-Tree BAVC leaves with zero new assumptions, the v2 stack layers degree-nine gadgets, single-state degree-32 `Keccak-p[800, 12]` with Karatsuba QuickSilver, and mandatory Rivain Configuration 2 `w + 6` grinding. It adds flush skipping, `ov-Ip+2`, domain-separated profile `VERSION` bytes `100..=242`, and MOLE-tuned $\tau \in \{11, 10, 9\}$. `VOLE-ACT` drops `23.2%` to `13,344 B` on `mole-v2-fast`, `42.9%` to `9,910 B` on `mole-v2-compact`, `46.1%` to `9,359 B` on `em128mole10`, and `49.0%` to `8,856 B` on `mole-v2-ultra`. `VOLE-IHAT` drops `17.7%` to `42.2%`; latency tables appear in `FIELD_NOTE.md`. An opt-in experimental `--features rvoleith` option tests 16-byte leaf semi-commitments inspired by Kim-Lee-Son `ePrint 2025/1077`, trimming another `176–272 B`, and stays excluded from all proved presets pending a One-Tree VSC proof.
3. **Rivain Configuration 2 and UOV Hardening:** Decoupled AES-128 CipherPoW lifts planted-root Theorem 1 grinding soundness from `124.83` bits under unpatched RO grinding to `128.41` bits at `d = 9` with `w + 4`, and `128.58` bits at `d = 32` with `w + 6`. Separately compiled single-key Beullens Algorithm 2 compression shrinks `ov-Ip+2` `pkc` by `7.11%` from `46,591 B` to `43,278 B`. Enabling `wasm32 +simd128` speeds up V8 keygen `7.78x` standard and `7.85x` Beullens.
4. **Compiled Scope and Adversarial Verification:** C++23 in `cpp_patch/` compiles `ov-Ip` on `128f` and `128s` with degree-nine gadgets and Configuration 2. All 13 Rust Cargo feature matrices, 4 compiled V8 WebAssembly adversarial modules, 60 C++23 upstream test binaries, and 4 C++23 malicious-prover suites pass with 100% forgery rejection and zero AES domain violations. Single-show bound-IHAT with `ov-Ip+2` or `ov-Ip+4`, `128s` `ov-Ip+4`, combined shared-seed plus per-anchor Beullens compression, tight-$T$, AG-CRT, `ov-Is`, MAYO, QR-UOV, and Merkle accumulators remain modeled.

## Repository Contents

| Path | Contents |
| :--- | :--- |
| `FIELD_NOTE.md` | Concise field note, *Halving Proof Sizes and Hardening VOLEitH Credentials in MOLE*, for Cloudflare Research and the MOLE working drafts. |
| `MOLE_UOV_MAYO_ANALYSIS.md` | Full technical report covering wire sizes, AG-CRT-VOLE, Rivain Theorem 1 bounds, compiled v2 VOLEitH upgrades, native and V8 WASM benchmarks, Beullens compression, and UOV/MAYO frontier estimates. |
| `rust_patch/` | Unified patch `vole_mole_rs_full.patch` against `vole-mole-rs` `21bf0670`, paired native and V8 WASM harnesses, JSON logs, and `BENCHMARKS_RUST_WASM.md`. |
| `cpp_patch/` | Unified C++23 patch `vole_mole_gadgets_cipherpow.patch` against `cloudflareresearch/vole-mole` `87af6871`, test and adversarial runners, JSON logs, and `BENCHMARKS.md`. |
| `python/` | Zero-dependency Python 3 verification suite and GF(2^128) QuickSilver protocol harness. |
| `lean/MoleAnalysis.lean` | Pure-stdlib Lean `v4.28.0` formalization with zero Mathlib dependencies. |

## Reproducing All Checks

```sh
# 1. Pure-Rust 13-matrix adversarial tests + native paired bench + compiled V8 WASM audit & bench
#    (requires Rust, `rustup target add wasm32-unknown-unknown`, and Node.js)
python3 rust_patch/build_and_test_rust_wasm.py --work-dir /tmp/vole_mole_rs_v2_repro --rounds 3 --iters 10 --warmup 2

# 2. C++23 5-variant paired Apple Silicon bench (128f + 128s) + all 60 upstream tests + 4 adversarial suites
python3 cpp_patch/build_and_bench.py --work-dir /tmp/vole_mole_repro --rounds 5 --iters 15
python3 cpp_patch/run_tests_and_adversarial.py --work-dir /tmp/vole_mole_repro

# 3. Python verification suite + GF(2^128) QuickSilver protocol harness
python3 -I -B python/run_all.py

# 4. Lean 4 proofs (requires leanprover/lean4:v4.28.0)
cd lean && lake build && lake env lean -DwarningAsError=true MoleAnalysis.lean && lake env leanchecker MoleAnalysis
```
