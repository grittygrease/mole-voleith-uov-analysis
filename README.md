# MOLE VOLE-in-the-Head and UOV/MAYO Security Analysis

This repository audits Cloudflare Research's `vole-mole` (`87af6871`), `vole-mole-rs` (`21bf0670`), and the December 2026 MOLE drafts (`df3f48e8`). It ships compiled implementations, malicious-prover adversarial suites, and interleaved paired benchmarks across C++23, native Rust, and Node.js V8 WebAssembly (`wasm32-unknown-unknown`, scalar and `+simd128`). A zero-dependency Python model checks wire sizes, BAVC clustering, and Schur-Macaulay estimates, while pure-stdlib Lean 4 proves quadratic polar alternation, UOV oil-space isotropy, MAYO diagonal cancellation, the Witt bound, selector soundness, carry-lookahead addition, syntactic degree bounds, and wire-byte conservation.

## GitHub PR Previews

These fork branches render live GitHub diff previews against the pinned upstream commits without opening upstream PRs and match the patch files in this repository bit-for-bit.

| Target Repository | Pinned Base | Fork Branch | GitHub PR Preview | Matching Patch |
|---|---|---|---|---|
| `Moderation-of-unLinkable-Endorsements/vole-mole-rs` | `21bf0670` | [`grittygrease/vole-mole-rs@mole-v2-full`](https://github.com/grittygrease/vole-mole-rs/tree/mole-v2-full) | [Compare 34 files](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/compare/21bf06705c68421987b7180bbfcd6e8ddb9d69bb...grittygrease:vole-mole-rs:mole-v2-full) | `rust_patch/vole_mole_rs_full.patch` |
| `cloudflareresearch/vole-mole` | `87af6871` | [`grittygrease/vole-mole@mole-gadgets-cipherpow`](https://github.com/grittygrease/vole-mole/tree/mole-gadgets-cipherpow) | [Compare 13 files](https://github.com/cloudflareresearch/vole-mole/compare/87af6871f49d29f9613ee893485c50566ca7d620...grittygrease:vole-mole:mole-gadgets-cipherpow) | `cpp_patch/vole_mole_gadgets_cipherpow.patch` |

## Implemented Stack

In `rust_patch/`, the proved v2 stack (`mole-v2-fast`, `mole-v2-compact`, `mole-v2-ultra`, plus `em128mole10`) retains FAEST v3's proved 32-byte One-Tree BAVC leaves and adds four zero-new-assumption improvements on top of Rivain Configuration 2 CipherPoW, degree-nine gadgets, `ov-Ip+2`/`ov-Ip+4`, and Beullens key compression:
1. **Zero-wire-change arithmetic and constant-time `wasm32 +simd128`:** 3-mul Karatsuba $\mathbb{F}_{2^{128}}$ arithmetic, lazy per-row UOV reduction (`60x` fewer reductions), SIMD prover `eval_row_tops` with constant-time `Combination::combine_ct` (zero secret-dependent table lookups), and a register-only `wasm32 +simd128` `u8x16_swizzle` GF(256) backend.
2. **Shared-seed `AnchorSet` for `VOLE-IHAT`:** Factors out one shared $(P_1, P_2)$ across all $N$ anchors (`AnchorSet::from_shared_seed_p3s`), producing byte-for-byte identical proofs while shrinking expanded map payload `6.31x` at $N = 64$ (`19.62 MiB` to `3.11 MiB`) and `6.74x` at $N = 256$ (`78.45 MiB` to `11.64 MiB`).
3. **Compiled single-state degree-32 `Keccak-p[800, 12]` (`keccak-1state-d32`):** Commits only state `s8` (`-300 B` witness on `VOLE-ACT`, `-200 B` on `VOLE-IHAT`) with specialized zero-intermediate-reduction Karatsuba QuickSilver, 35-mask CRT-VOLE, public-structure flush skipping (`93.75%` of degree-2 streams skipped), and mandatory Rivain Configuration 2 `w + 6` (`128.58` bits Theorem 1 soundness).
4. **MOLE-tuned CRT-VOLE schedules (`em128mole10`, `em128mole9`) and domain-separated profile versions:** Extends `FAEST-EM-128f`/`128s` with $\tau = 10$ and $\tau = 9$ tables while assigning unique domain-separated `VERSION` bytes (`100..=242`) to every non-default wire profile. An explicitly experimental `--features rvoleith` option implements 16-byte leaf semi-commitments (Kim-Lee-Son `ePrint 2025/1077`, ACM CCS 2026) for research comparison; because that proof covers GGM forests and leaves One-Tree BAVC as future work, `rvoleith` is excluded from all proved release presets.

C++23 (`cpp_patch/`) builds `ov-Ip` on `128f` and `128s` with degree-nine gadgets and Configuration 2. Single-show bound-IHAT with `ov-Ip+2` or `ov-Ip+4`, `128s` `ov-Ip+4`, combined shared-seed plus per-anchor Beullens compression, tight-$T$, AG-CRT, `ov-Is`, MAYO, QR-UOV, and Merkle accumulators remain modeled.

## Repository Contents

- `FIELD_NOTE.md`: Concise field note (*Halving Proof Sizes and Hardening VOLEitH Credentials in MOLE*) prepared for Cloudflare Research and the MOLE working drafts.
- `MOLE_UOV_MAYO_ANALYSIS.md`: Full technical report covering the wire-size audit, AG-CRT-VOLE tradeoffs, Rivain Theorem 1 grinding bounds, all compiled v2 VOLEitH improvements, multi-runtime native and V8 WASM benchmarks, Beullens key compression, and conditional UOV/MAYO frontier estimates.
- `rust_patch/`: Unified patch (`vole_mole_rs_full.patch`) against pinned `vole-mole-rs` (`21bf06705c68421987b7180bbfcd6e8ddb9d69bb`). Includes `build_and_test_rust_wasm.py`, `native_bench/`, `wasm_harness/`, `rust_tests_and_adv.json` (13 matrices, `964` passed, `0` failed, `13` ignored, `0` warnings), raw native and V8 WASM JSON logs, and `BENCHMARKS_RUST_WASM.md`.
- `cpp_patch/`: Unified C++23 patch (`vole_mole_gadgets_cipherpow.patch`) against `cloudflareresearch/vole-mole` (`87af6871`) with `test_adversarial.cpp`, `gtest_shim/`, `run_tests_and_adversarial.py`, `build_and_bench.py`, raw JSON logs, and `BENCHMARKS.md`.
- `python/`: Zero-dependency Python 3 verification suite (`run_all.py`, `mole_voleith_uov_model.py`, `quicksilver_protocol_harness.py`).
- `lean/MoleAnalysis.lean`: Pure-stdlib Lean 4 formalization (`v4.28.0`, zero Mathlib, zero `sorry`, 100% `#print axioms`).

## Key Verified Findings

All timings, sizes, and payloads below are ceiled outward; speedups and percentage reductions are floored outward. Native Apple M2 benchmarks ran interleaved against pristine `21bf0670` with `QOS_CLASS_USER_INTERACTIVE`, `CLOCK_THREAD_CPUTIME_ID`, and `macos_lowpowermode = 1` recorded in JSON metadata.

1. **Drop-In Zero-Wire-Change Speed and Memory Gains:** With byte-identical proofs to pristine upstream `21bf0670`, shared-seed `AnchorSet` plus our arithmetic and WASM SIMD128 kernels speed up `N = 64` `VOLE-IHAT` by `3.59x` prove / `4.72x` verify natively (`4.59 / 3.06 ms` vs `16.50 / 14.46 ms`) and `2.54x` prove / `1.74x` verify in V8 WebAssembly (`82.43 / 67.93 ms` vs `209.71 / 118.37 ms`), while cutting expanded map payload `6.31x` (`19.62 MiB` to `3.11 MiB`). At `N = 256`, native speedups reach `4.62x` prove / `6.24x` verify with `6.74x` smaller payload (`78.45 MiB` to `11.64 MiB`).
2. **Up to 49.0% Smaller Proved Proofs (Zero New Assumptions, 32-Byte One-Tree Leaves):**
   - `mole-v2-fast` (`128f` + `d = 32` + shared-seed + Config 2 `w + 6` + `ov-Ip+2`): shrinks `VOLE-ACT` by `23.2%` (`17,383 B` to `13,344 B`) and `VOLE-IHAT` by `17.7%` (`12,498 B` to `10,278 B` at `N = 64`; `-20.2%` to `10,295 B` at `N = 256`). In V8 WebAssembly SIMD128, `VOLE-IHAT` runs `1.94x` faster to prove (`108.03 ms`) and `2.15x` faster to verify (`55.02 ms`) at `N = 64` (`4.35x` / `3.78x` faster at `N = 256`), while `VOLE-ACT` verifies `1.31x` faster (`60.50 ms`) at `+26.8%` prove time (`132.97 ms`).
   - `mole-v2-compact` (`128s` v2 stack): shrinks `VOLE-ACT` by `42.9%` vs `128f` (`-17.9%` vs `128s`) to `9,910 B` and `VOLE-IHAT` by `36.6%` vs `128f` (`-11.1%` vs `128s`) to `7,912 B`. In V8 WebAssembly SIMD128, it beats scalar `128s` on every operation (`1.37x` / `1.36x` faster on `IHAT`, `1.12x` / `1.25x` faster on `ACT`), and runs `1.65x` / `2.50x` faster than upstream `128f` on native `IHAT`.
   - `em128mole10` (`tau = 10`) and `mole-v2-ultra` (`tau = 9`): shrink `VOLE-ACT` to `9,359 B` (`-46.1%`) and `8,856 B` (`-49.0%`) and `VOLE-IHAT` to `7,539 B` (`-39.6%`) and `7,214 B` (`-42.2%`). Native `tau = 9` takes `22.83 / 18.89 ms` on `IHAT` and `23.88 / 19.98 ms` on `ACT`, whereas browser V8 WebAssembly takes `2.13–2.68 s` to prove (`2.06–2.68 s` across prove and verify; native/mobile profile). Experimental opt-in `rvoleith` trims another `176–272 B` (`13,072 B` fast / `9,734 B` compact ACT) pending a One-Tree VSC proof.
3. **Rivain Configuration 2 and UOV Hardening:** Decoupled AES-128 CipherPoW lifts planted-root Theorem 1 grinding soundness from `124.83` bits (unpatched RO) to `128.41` bits at `d = 9` (`w + 4`) and `128.58` bits at `d = 32` (`w + 6`). Separately compiled Beullens Algorithm 2 compression (constant-time arithmetic and Gaussian elimination per attempt with variable-time rejection sampling) shrinks single-key `ov-Ip+2` `pkc` by `7.11%` (`46,591 B` to `43,278 B`), and `wasm32 +simd128` speeds up V8 WASM keygen `7.78x` std (`37.40 ms` to `4.81 ms`) and `7.85x` Beullens (`39.31 ms` to `5.01 ms`).
4. **Multi-Runtime Adversarial Verification:** All 13 Rust Cargo feature matrices (`964` passed, `0` failed, `13` ignored `uov_bench`, `0` warnings under `-D warnings`), 4 compiled V8 WebAssembly adversarial modules (auditing `1,190,104` live PRG/BAVC AES calls and `904,129` CipherPoW calls with `0` domain violations), 60 C++23 upstream test binaries, and 4 C++23 malicious-prover suites pass with 100% forgery rejection.

## Reproducing All Checks

```sh
# 1. Pure-Rust 13-matrix adversarial tests + native paired bench + compiled V8 WASM audit & bench
#    (requires Rust, `rustup target add wasm32-unknown-unknown`, and Node.js)
python3 rust_patch/build_and_test_rust_wasm.py --work-dir /tmp/vole_mole_rs_v2_repro --rounds 3 --iters 10 --warmup 2

# 2. C++23 5-variant paired Apple Silicon bench (128f + 128s) + all 60 upstream tests + 4 adversarial suites
python3 cpp_patch/build_and_bench.py --work-dir /tmp/vole_mole_repro --rounds 5 --iters 15
python3 cpp_patch/run_tests_and_adversarial.py --work-dir /tmp/vole_mole_repro

# 3. Python verification suite + GF(2^128) QuickSilver protocol harness (stdlib only)
python3 -I -B python/run_all.py

# 4. Pure-stdlib Lean 4 proofs (requires leanprover/lean4:v4.28.0)
cd lean && lake build && lake env lean -DwarningAsError=true MoleAnalysis.lean && lake env leanchecker MoleAnalysis
```
