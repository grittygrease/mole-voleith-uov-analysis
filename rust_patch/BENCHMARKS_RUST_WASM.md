# Pure-Rust (`vole-mole-rs`) and WebAssembly Benchmarks and Adversarial Audit

This patch extends pinned upstream `Moderation-of-unLinkable-Endorsements/vole-mole-rs` (`21bf06705c68421987b7180bbfcd6e8ddb9d69bb`). It compiles cleanly with zero warnings under `-D warnings` to native `aarch64` (ARMv8 Crypto AES and NEON) and `wasm32-unknown-unknown` (both scalar and `+simd128` using pure-Rust constant-time software AES, Keccak, and a register-only `u8x16_swizzle` GF(256) backend). All WebAssembly audits and paired benchmarks execute directly on Node.js `v24.18.0` running V8 `13.6.233.17-node.50`, compared directly against pristine unpatched upstream `21bf0670`.

Implemented Cargo features and v2 architectural improvements cover the full VOLEitH stack:
- **Zero-wire-change speedups (always enabled in patched crate):** 3-mul Karatsuba $\mathbb{F}_{2^{128}}$ `Wide::mul` and `Wide::reduce` on portable/WASM targets, lazy per-row `Wide::add_mul` inside `src/circuit/uov.rs` (`60x` fewer modular reductions), SIMD prover `eval_row_tops` with constant-time `Combination::combine_ct` (traversing `self.l[0..M]` linearly via branchless `subtle::Choice` masking with zero secret-dependent table lookups, reserving `Combination::combine` strictly for public `pk` bytes), and a register-only `wasm32 +simd128` `u8x16_swizzle` GF(256) multiply-add backend.
- **Shared-seed `AnchorSet` (`AnchorSet::from_shared_seed_p3s`, `from_shared_seed_keys`):** Factors out a single shared $(P_1, P_2)$ across all $N$ anchors via the exact QuickSilver identity $\sum_u \chi_u(X)\cdot(L(P_{12}(s)) + L(P_{3,u}(s))) = (\sum_u \chi_u(X))\cdot L(P_{12}(s)) + \sum_u \chi_u(X)\cdot L(P_{3,u}(s))$. Proofs are byte-for-byte identical to unfactored `AnchorSet` across all $N \ge 1$, while expanded map payload (`P12 + N * P3`, excluding `32N` digests and container overhead) drops `6.31x` at $N = 64$ (`19.62 MiB` to `3.11 MiB`) and `6.74x` at $N = 256$ (`78.45 MiB` to `11.64 MiB`).
- **`keccak-1state-d32` (implies `cipherpow`):** Single-state degree-32 `Keccak-p[800, 12]` (`{{5, 3}} + 4`, committing only state `s8`, removing 300 witness bytes on `VOLE-ACT` and 200 on `VOLE-IHAT`), paired with specialized zero-intermediate-reduction Karatsuba QuickSilver (`2x2` through `16x16`), public-structure skipping in `Hashers::flush` (`93.75%` of degree-2 streams skipped), 35-mask CRT-VOLE (`u64` gate hashes), and mandatory Rivain Configuration 2 `w + 6` (`128.58` bits Theorem 1 soundness).
- **`em128s`, `em128mole10`, `em128mole9`, and wire profile `VERSION`:** Adds `FAEST-EM-128s` ($\tau = 11$) plus MOLE-tuned $\tau = 10$ ($\Delta = 120, k = 12, T_{\text{open}} = 104$) and $\tau = 9$ ($\Delta = 122, 5 \times 14 + 4 \times 13, T_{\text{open}} = 108$) CRT-VOLE tables. `wire_profile_version()` keeps upstream `VERSION = 0` (`act`) and `1` (`ihat`) on default builds while assigning a unique version byte in `100..=242` to every non-default wire profile.
- **Proved v2 Cargo presets (32-byte One-Tree BAVC leaves, zero new assumptions):** `mole-v2-fast` (`128f`), `mole-v2-compact` (`128s`), and `mole-v2-ultra` (`em128mole9`), each bundling `cipherpow, degree9-gadgets, keccak-1state-d32, ov-ip-plus-2`.
- **Experimental opt-in `rvoleith` (`mole-v2-fast-rvoleith-exp`, `mole-v2-compact-rvoleith-exp`):** Truncates BAVC leaf commitments to 16 bytes with unique per-leaf domain-separated tweaks (`leaf_pos >= first_leaf`) and unchanged 32-byte root commitment, inspired by Kim-Lee-Son `ePrint 2025/1077` (ACM CCS 2026, pp. 4372–4386). Because Kim-Lee-Son §§4.3–4.5 proves GGM forests and explicitly leaves One-Tree BAVC combination as future work, `rvoleith` is excluded from all proved release presets and labeled experimental throughout.
- **Beullens free UOV compression (`src/uov/beullens.rs`):** Separately compiled single-key Beullens Algorithm 2 compression across `ov-Ip/+2/+4` using constant-time field arithmetic and SIMD $V \times V$ Gaussian elimination per attempt, with variable-time rejection sampling on singular matrices.

## 1. Testbed and Provenance

| Property | Native Rust (`aarch64`) | Compiled WebAssembly (`wasm32`) |
| :--- | :--- | :--- |
| CPU / OS | Apple M2 / Darwin 25.6.0 (`arm64`) | Apple M2 / Darwin 25.6.0 (`arm64`) |
| Compiler / Runtime | `rustc 1.99.0 (b940084d7 2026-09-28)`, release LTO | `wasm32-unknown-unknown` LTO (scalar & `+simd128`) on Node.js `v24.18.0` (V8 `13.6.233.17-node.50`) |
| Upstream Base | Pristine `vole-mole-rs` `21bf06705c68421987b7180bbfcd6e8ddb9d69bb` | Same pinned pristine base and patch |
| Patch SHA-256 | `9fb46d953a8a767705b9cef66b46b1e454d22d94ec5642cd6739c9e4b5ccc59f` (`rustfmt`-clean, re-tested in `rust_tests_and_adv.json`; pre-format benchmarked patch `68eff869ac459ff9aeb7fb94ac71a563132f0d6d6a8d2016a60ad55f8c2c62a4`, differing only by `cargo fmt` whitespace and `src/lib.rs:57` comment) | Same patch |
| Test Provenance | `rust_patch/rust_tests_and_adv.json` (`RUSTFLAGS="-D warnings"`, 13 matrices, `964` passed, `0` failed, `13` ignored `uov_bench`, `0` warnings) | `rust_patch/benchmarks_wasm_v8.json` (4 V8 audit modules, 100% PASS) |
| Clock & Power State | `QOS_CLASS_USER_INTERACTIVE` + `CLOCK_THREAD_CPUTIME_ID`, `macos_lowpowermode = 1` recorded in JSON; 3 cyclic rounds x 10 iters (5 iters for `N = 256` baseline and `tau = 9`) | `perf_hooks` `performance.now()`, `macos_lowpowermode = 1` recorded in JSON; 3 cyclic rounds x 10 fast / 5 slow / 3 ultra timed iters |

## 2. Adversarial Security Suite Results (Native Rust and V8 WebAssembly)

The suite in `src/adversarial.rs` uses a malicious prover hook (`voleith::prove_malicious`) to forge wire-valid proofs from invalid witnesses across all protocol components, including shared-seed rogue-anchor attacks, degree-32 `Keccak-p[800, 12]` constraints, Rivain Configuration 2 `w + 4` / `w + 6` grinding, and both proved 32-byte and experimental 16-byte leaf commitments.

| Execution Target & Build | Status | Beullens Keys / Neg. Checks | `ACT` Honest / Forgeries Rej | `IHAT` Regimes / Forgeries Rej | Live AES Audit (PRG + Grind / `H1` Bind / Attacks Rej) | Strided Wire Mutations Rej |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: |
| Native Rust (13 matrices, `-D warnings`, `rust_tests_and_adv.json`) | **PASS** (`964` pass, `0` fail, `13` ign, `0` warn) | 16 / 15 | 5 / 24 | 7 (`N=1..150`) / 63–79 | 0 violations across all PRG + CipherPoW calls / 1,000 `H1` / 21 | 303–305 |
| V8 WASM `default_128f_ov_ip` (`1,467.5 KiB`, scalar) | **PASS** (`92.8 s`) | 4 / 15 | 5 / 24 | 7 (`N=1..150`) / 63 | N/A (SHAKE baseline) | 303 |
| V8 WASM `hardened_128f_ov_ip2` (`2,083.2 KiB`, scalar) | **PASS** (`74.9 s`) | 4 / 15 | 5 / 24 | 7 (`N=1..150`) / 79 | `128,382` PRG + `5,123` grind (0 viol.) / 1,000 `H1` / 21 | 303 |
| V8 WASM `mole_v2_fast_simd` (`1,854.2 KiB`, `+simd128`, proved 32B) | **PASS** (`56.2 s`) | 4 / 15 | 5 / 24 | 7 (`N=1..150`) / 79 | `109,956` PRG + `151,219` grind (0 viol.) / 1,000 `H1` / 21 | 303 |
| V8 WASM `mole_v2_compact_rvoleith_exp_simd` (`1,855.7 KiB`, `+simd128`, exp 16B) | **PASS** (`270.3 s`) | 4 / 15 | 5 / 24 | 7 (`N=1..150`) / 79 | `951,766` PRG + `747,787` grind (0 viol.) / 1,000 `H1` / 21 | 305 |

Every target verified five attack classes end to end:
1. **ACT credit wraparound:** Rejected mod-$2^{64}$ credit inflation, reverse overflow, every carry-bit flip across both carry bytes, and refund inflation, while accepting five honest 65-bit overflow transitions.
2. **IHAT selector, shared-seed, and multishow forgeries:** Rejected unused padding bits across 6-bit, 7-bit, and two-layer hybrid selectors, out-of-range anchor indices, zero-hot and multi-hot outer chunks, rogue issuers both outside and inside shared-seed anchor sets, forged show indices, and cross-context replays. Unit tests confirm byte-for-byte identical proofs between unfactored and shared-seed `AnchorSet` across `N in {1, 3, 63, 64, 65, 128, 129}`, plus 1,000-trial exact equivalence between `Combination::combine_ct` and `Combination::combine`.
3. **CipherPoW domain separation and binding:** Live thread-local AES monitoring recorded zero plaintext or key-selector violations across `1,190,104` PRG/BAVC AES calls and `904,129` CipherPoW grinding calls in V8 WebAssembly (`w + 4` and `w + 6`), plus 1,000 fixed-XOR `H1(c0 || c1)` checks and 21 explicit attacks per module.
4. **Degree-32 Karatsuba, CRT-VOLE, and leaf integrity:** Verified bit-for-bit equivalence between specialized Karatsuba and schoolbook polynomial multiplication, sampled CRT-VOLE reconstruction checks across three witness lengths (`[16, 256, 550]`) covering all active `DELTA_BITS` (including bits `120–121` on `em128mole9`), and 100% rejection across 303–305 adaptive-stride wire mutations (covering both 32-byte and experimental 16-byte leaf commitments) and truncations.
5. **Beullens UOV compression:** Verified oil-space isotropy, bit-exact expansion, `from_beullens_secret_bytes()` reload, non-Beullens key rejection, injected rank-deficiency handling, and tamper rejection.

## 3. Native Rust Paired Apple M2 Benchmarks

Timings, expanded map payloads (`P12 + N * P3`, excluding `32N` digests, container overhead, and benchmark-retained secret keys), and binary sizes are ceiled outward (`ceil`); speedup ratios (`vs 128f` pristine upstream at matched $N$) and percentage reductions are floored outward (`floor`). Raw samples live in `rust_patch/benchmarks_rust_native.json`.

| Native Rust Variant (Apple M2, `lowpowermode=1`) | $N$ | Map Payload | Expand | `IHAT` Req (B) | `ACT` Req (B) | `IHAT` Prove (vs Up) | `IHAT` Verify (vs Up) | `ACT` Prove (vs Up) | `ACT` Verify (vs Up) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- | :--- |
| `upstream_128f_pristine` (`21bf0670`) | 64 | 19.62 MiB | 10.79 ms | 12,498 | 17,383 | 16.50 ms (1.00x) | 14.46 ms (1.00x) | 2.36 ms (1.00x) | 1.59 ms (1.00x) |
| `upstream_128f_pristine_n256` (`21bf0670`) | 256 | 78.45 MiB | 42.81 ms | 12,906 | 17,383 | 60.97 ms (1.00x) | 54.80 ms (1.00x) | 2.45 ms (1.00x) | 1.62 ms (1.00x) |
| `v2_0wire_indep_128f` (0-wire arith. + `combine_ct`, indep.) | 64 | 19.62 MiB | 10.52 ms | 12,498 (0.0%) | 17,383 (0.0%) | 17.71 ms (0.93x) | 13.94 ms (1.03x) | 2.36 ms (0.99x) | 1.59 ms (1.00x) |
| **`v2_0wire_shared_128f` (0-wire + shared)** | **64** | **3.11 MiB** | **6.22 ms** | **12,498 (0.0%)** | **17,383 (0.0%)** | **4.59 ms (3.59x)** | **3.06 ms (4.72x)** | **2.37 ms (0.99x)** | **1.58 ms (1.00x)** |
| **`v2_0wire_shared_128f_n256` (0-wire + shared)** | **256** | **11.64 MiB** | **25.33 ms** | **12,906 (0.0%)** | **17,383 (0.0%)** | **13.19 ms (4.62x)** | **8.78 ms (6.24x)** | **2.39 ms (1.02x)** | **1.58 ms (1.02x)** |
| `128f_hardened_ov_ip2` (v1 hardened, indep.) | 64 | 20.28 MiB | 10.79 ms | 12,413 (-0.6%) | 17,179 (-1.1%) | 18.10 ms (0.91x) | 14.34 ms (1.00x) | 2.33 ms (1.01x) | 1.59 ms (1.00x) |
| `128f_hardened_ov_ip4` (v1 `ov-Ip+4`, indep.) | 64 | 20.95 MiB | 10.97 ms | 12,447 (-0.4%) | 17,213 (-0.9%) | 18.61 ms (0.88x) | 14.84 ms (0.97x) | 2.34 ms (1.00x) | 1.62 ms (0.98x) |
| `128s_baseline_ov_ip` (`em128s`, indep.) | 64 | 19.62 MiB | 10.66 ms | 8,902 (-28.7%) | 12,077 (-30.5%) | 21.47 ms (0.76x) | 17.33 ms (0.83x) | 6.66 ms (0.35x) | 5.75 ms (0.27x) |
| `128s_hardened_ov_ip2` (v1 `128s`, indep.) | 64 | 20.28 MiB | 10.93 ms | 8,847 (-29.2%) | 11,945 (-31.2%) | 21.58 ms (0.76x) | 17.64 ms (0.81x) | 6.65 ms (0.35x) | 5.79 ms (0.27x) |
| **`v2_fast_128f` (`mole-v2-fast`, proved 32B)** | **64** | **3.12 MiB** | **6.29 ms** | **10,278 (-17.7%)** | **13,344 (-23.2%)** | **6.55 ms (2.51x)** | **2.93 ms (4.94x)** | **5.38 ms (0.43x)** | **1.37 ms (1.16x)** |
| **`v2_fast_128f_n256` (`mole-v2-fast`, proved 32B)** | **256** | **11.65 MiB** | **25.04 ms** | **10,295 (-20.2%)** | **13,344 (-23.2%)** | **15.05 ms (4.05x)** | **8.69 ms (6.30x)** | **5.57 ms (0.43x)** | **1.39 ms (1.16x)** |
| **`v2_compact_128s` (`mole-v2-compact`, proved 32B)** | **64** | **3.12 MiB** | **6.38 ms** | **7,912 (-36.6%)** | **9,910 (-42.9%)** | **10.00 ms (1.65x)** | **5.77 ms (2.50x)** | **9.00 ms (0.26x)** | **4.74 ms (0.33x)** |
| `v2_mole10` (`tau = 10` v2, proved 32B) | 64 | 3.12 MiB | 6.21 ms | 7,539 (-39.6%) | 9,359 (-46.1%) | 12.38 ms (1.33x) | 8.26 ms (1.75x) | 11.82 ms (0.19x) | 7.83 ms (0.20x) |
| **`v2_ultra_tau9` (`mole-v2-ultra`, proved 32B)** | **64** | **3.12 MiB** | **6.31 ms** | **7,214 (-42.2%)** | **8,856 (-49.0%)** | **22.83 ms (0.72x)** | **18.89 ms (0.76x)** | **23.88 ms (0.09x)** | **19.98 ms (0.07x)** |
| `v2_fast_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 6.25 ms | 10,006 (-19.9%) | 13,072 (-24.8%) | 6.50 ms (2.54x) | 2.87 ms (5.03x) | 5.22 ms (0.45x) | 1.31 ms (1.21x) |
| `v2_compact_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 6.26 ms | 7,736 (-38.1%) | 9,734 (-44.0%) | 9.28 ms (1.77x) | 5.31 ms (2.72x) | 8.48 ms (0.27x) | 4.30 ms (0.36x) |

Compared against `128s_baseline_ov_ip`, proved `v2_compact_128s` cuts `VOLE-ACT` by `17.9%` and `VOLE-IHAT` by `11.1%` while accelerating `IHAT` proving (`2.14x`), `IHAT` verification (`3.00x`), and `ACT` verification (`1.21x`). Replacing the secret-indexed lookup table in `eval_row_tops` with constant-time `combine_ct` adds a small cost when evaluating 64 independent full maps (`v2_0wire_indep_128f`), which vanishes once shared-seed factoring evaluates `(P1, P2)` once. Experimental One-Tree `rvoleith` saves another `176–272 B` and trims `128s` latency modestly pending a dedicated One-Tree VSC proof.

## 4. Real WebAssembly Paired V8 Benchmarks

Raw samples live in `rust_patch/benchmarks_wasm_v8.json`. Every v2 build uses `-C target-feature=+simd128` (baseline WebAssembly SIMD supported across all current browsers and Node.js V8).

| V8 WebAssembly Variant (`.wasm` Size) | $N$ | Map Payload | `IHAT` Req (B) | `ACT` Req (B) | `IHAT` Prove (vs Up) | `IHAT` Verify (vs Up) | `ACT` Prove (vs Up) | `ACT` Verify (vs Up) |
| :--- | ---: | ---: | ---: | ---: | :--- | :--- | :--- | :--- |
| `upstream_128f_pristine` (`1,158.0 KiB`, scalar) | 64 | 19.62 MiB | 12,498 | 17,383 | 209.71 ms (1.00x) | 118.37 ms (1.00x) | 104.88 ms (1.00x) | 79.53 ms (1.00x) |
| `upstream_128f_pristine_n256` (`1,158.0 KiB`) | 256 | 78.45 MiB | 12,906 | 17,383 | 630.44 ms (1.00x) | 311.82 ms (1.00x) | 104.75 ms (1.00x) | 79.79 ms (1.00x) |
| `128f_baseline_patched_scalar` (`1,356.2 KiB`) | 64 | 19.62 MiB | 12,498 | 17,383 | 214.25 ms (0.97x) | 113.52 ms (1.04x) | 96.52 ms (1.08x) | 78.91 ms (1.00x) |
| `128f_baseline_patched_simd` (`1,017.1 KiB`, SIMD) | 64 | 19.62 MiB | 12,498 | 17,383 | 143.62 ms (1.46x) | 114.88 ms (1.03x) | 98.65 ms (1.06x) | 82.25 ms (0.96x) |
| **`v2_0wire_shared_128f_simd` (`1,017.1 KiB`, SIMD)** | **64** | **3.11 MiB** | **12,498 (0.0%)** | **17,383 (0.0%)** | **82.43 ms (2.54x)** | **67.93 ms (1.74x)** | **98.72 ms (1.06x)** | **82.43 ms (0.96x)** |
| `128f_hardened_ov_ip2` (`1,945.2 KiB`, scalar) | 64 | 20.28 MiB | 12,413 (-0.6%) | 17,179 (-1.1%) | 220.12 ms (0.95x) | 115.67 ms (1.02x) | 97.33 ms (1.07x) | 78.91 ms (1.00x) |
| `128s_baseline_ov_ip` (`1,356.7 KiB`, scalar) | 64 | 19.62 MiB | 8,902 (-28.7%) | 12,077 (-30.5%) | 646.52 ms (0.32x) | 540.28 ms (0.21x) | 672.68 ms (0.15x) | 646.61 ms (0.12x) |
| `128s_hardened_ov_ip2` (`1,945.7 KiB`, scalar) | 64 | 20.28 MiB | 8,847 (-29.2%) | 11,945 (-31.2%) | 629.28 ms (0.33x) | 522.59 ms (0.22x) | 664.07 ms (0.15x) | 646.69 ms (0.12x) |
| **`v2_fast_128f_simd` (`1,729.5 KiB`, proved 32B)** | **64** | **3.12 MiB** | **10,278 (-17.7%)** | **13,344 (-23.2%)** | **108.03 ms (1.94x)** | **55.02 ms (2.15x)** | **132.97 ms (0.78x)** | **60.50 ms (1.31x)** |
| **`v2_fast_128f_simd_n256` (`1,729.5 KiB`, proved 32B)** | **256** | **11.65 MiB** | **10,295 (-20.2%)** | **13,344 (-23.2%)** | **144.63 ms (4.35x)** | **82.29 ms (3.78x)** | **130.79 ms (0.80x)** | **60.54 ms (1.31x)** |
| **`v2_compact_128s_simd` (`1,729.9 KiB`, proved 32B)** | **64** | **3.12 MiB** | **7,912 (-36.6%)** | **9,910 (-42.9%)** | **470.13 ms (0.44x)** | **396.32 ms (0.29x)** | **600.52 ms (0.17x)** | **513.94 ms (0.15x)** |
| `v2_mole10_simd` (`1,730.0 KiB`, proved 32B) | 64 | 3.12 MiB | 7,539 (-39.6%) | 9,359 (-46.1%) | 792.51 ms (0.26x) | 709.63 ms (0.16x) | 1,039.45 ms (0.10x) | 932.76 ms (0.08x) |
| `v2_ultra_tau9_simd` (`1,728.9 KiB`, proved 32B) | 64 | 3.12 MiB | 7,214 (-42.2%) | 8,856 (-49.0%) | 2,121.35 ms (0.09x) | 2,059.67 ms (0.05x) | 2,672.41 ms (0.03x) | 2,592.16 ms (0.03x) |
| `v2_fast_rvoleith_exp_simd` (`1,730.5 KiB`, `[Exp.]`) | 64 | 3.12 MiB | 10,006 (-19.9%) | 13,072 (-24.8%) | 105.90 ms (1.98x) | 53.99 ms (2.19x) | 130.05 ms (0.80x) | 59.19 ms (1.34x) |
| `v2_compact_rvoleith_exp_simd` (`1,729.9 KiB`, `[Exp.]`) | 64 | 3.12 MiB | 7,736 (-38.1%) | 9,734 (-44.0%) | 456.24 ms (0.45x) | 384.51 ms (0.30x) | 597.73 ms (0.17x) | 504.50 ms (0.15x) |

Two WebAssembly takeaways follow from the table above. First, proved `v2_fast_128f_simd` shrinks both protocols sharply while accelerating `IHAT` proving, `IHAT` verification, and `ACT` verification via shared-seed factoring, `wasm32 +simd128`, and Karatsuba QuickSilver, adding only `28.09 ms` (`+26.8%`) to browser `ACT` proving. Second, proved `v2_compact_128s_simd` beats scalar `128s_baseline_ov_ip` across all four V8 operations (`1.37x` / `1.36x` on `IHAT`, `1.12x` / `1.25x` on `ACT`) while pushing `VOLE-ACT` below 10 KB without relying on unproved 16-byte leaves. By contrast, `v2_ultra_tau9_simd` crosses two seconds in V8 and targets native or mobile deployments.

## 5. Beullens Free UOV Compression Measurements (Single-Key / Independent-Seed)

Beullens keygen uses constant-time field arithmetic and Gaussian elimination per attempt with variable-time rejection sampling on singular matrices (`30` native keygen / `45` native expand samples; `15` V8 keygen / `30` V8 expand samples). PK reduction percentages are floored outward (`floor`); timings and timing ratios are ceiled outward (`ceil`).

| UOV Set | Standard `pkc` (B) | Beullens `pkc` (B) | Compact `sk` (B) | Native Std Keygen | Native Beullens Keygen | Native Expand | V8 WASM Scalar Keygen (Std / Beullens / Expand) | V8 WASM `+simd128` Keygen (Std / Beullens / Expand) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |
| `ov-Ip` (`V=74`) | 46,591 | **43,364** (-6.92%) | 3,362 | 0.72 ms | 0.85 ms (1.18x) | 0.15 ms | 35.50 / 37.44 (1.06x) / 1.93 ms | N/A |
| `ov-Ip+2` (`V=76`) | 46,591 | **43,278** (-7.11%) | 3,452 | 0.75 ms | 0.88 ms (1.18x) | 0.15 ms | 37.40 / 39.31 (1.06x) / 2.24 ms | **4.81 / 5.01 (1.05x) / 2.28 ms** |
| `ov-Ip+4` (`V=78`) | 46,591 | **43,192** (-7.29%) | 3,542 | 0.78 ms | 0.91 ms (1.17x) | 0.15 ms | N/A | N/A |

Enabling `wasm32 +simd128` with our register-only `u8x16_swizzle` GF(256) backend accelerates V8 WebAssembly standard UOV key generation `7.78x` and Beullens compressed key generation `7.85x`, replacing scalar bytewise multiplications across the $V \times V$ elimination loop with 16-lane vector shuffles. Combined shared-seed plus per-anchor domain-separated Beullens key generation (`H(pk_seed || anchor_id_u)`) is not yet implemented in this patch.

## 6. One-Command Reproduction

```bash
python3 rust_patch/build_and_test_rust_wasm.py --work-dir /tmp/vole_mole_rs_v2_repro --rounds 3 --iters 10 --warmup 2
```
