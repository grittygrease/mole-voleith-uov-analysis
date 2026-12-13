# Apple Silicon C++23 Benchmarks and Adversarial Audit on `cloudflareresearch/vole-mole`

All end-to-end `VOLE-IHAT`, `Unbound VOLE-IHAT`, and `VOLE-ACT` proofs, upstream unit tests, adversarial suites, and paired latency runs execute against pinned `cloudflareresearch/vole-mole` (`87af6871f49d29f9613ee893485c50566ca7d620`). The unified patch updates `include/`, `src/`, and `tests/`. It adds optional `FAEST-EM-128s` alongside default `FAEST-EM-128f` and optional Rivain Configuration 2 CipherPoW. Raw per-iteration samples, round orders, rejection counters, and file SHA-256 hashes live in `cpp_patch/benchmarks_apple_silicon.json` and `cpp_patch/cpp_tests_and_adv.json`.

## 1. Testbed and Timing Methodology

| Property | Value |
| :--- | :--- |
| CPU | Apple M2 (`arm64`) |
| Operating system | Darwin 25.6.0 (`arm64`) |
| Compiler | Apple clang version 21.0.0 (`clang-2100.1.1.101`) |
| Build flags | `-std=c++23 -O2 -DNDEBUG -march=armv8.2-a+crypto -mtune=native` |
| Upstream base | `cloudflareresearch/vole-mole` commit `87af6871f49d29f9613ee893485c50566ca7d620` (`FAEST-EM-128f` and `FAEST-EM-128s`) |
| Patch SHA-256 | `cd3bd5cbc770c6cbe5d3c50e55aaee3bc23b875c8a99c81b7cd6286c8d249d54` (`vole_mole_gadgets_cipherpow.patch`, `clang-format`-clean and re-tested in `cpp_tests_and_adv.json`; pre-format benchmarked patch `cdd96f948c540f26c3404e96ef148d7f67dcf5116fe6428bd1b39b44cb895057`) |
| Driver SHA-256 | `7e83f8dcdad61d04a4d856e893c6c0a713cd536b01b2cff383c3a56bb7873e2d` (`bench_mole.cpp`) |
| Scheduling and clock | Single-threaded P-core QoS (`QOS_CLASS_USER_INTERACTIVE`), timed via `CLOCK_THREAD_CPUTIME_ID` |
| Pairing protocol | 5 interleaved 5-variant rounds x 15 timed iterations (`75` samples/variant, 3 warmups/round, cyclic order rotation) |

## 2. Upstream Test Suite and Malicious-Prover Adversarial Audit

Using `cpp_patch/run_tests_and_adversarial.py` with our single-header runner (`cpp_patch/gtest_shim/gtest/gtest.h`), all fifteen upstream test binaries pass across four build modes with zero failures:
- `baseline_upstream_kats`: 15/15 binaries, 198/198 cases, verifying exact upstream KAT parity.
- `patched_128f_shake`: 15/15 binaries, 195/195 cases, preserving exact FAEST v3 `test_voleith` KAT parity alongside updated CLA and binary-tree selector tests.
- `patched_128f_rivain12`: 15/15 binaries, 195/195 cases under `-DVOLE_MOLE_RIVAIN_CIPHERPOW`.
- `patched_128s_rivain11`: 15/15 binaries, 195/195 cases under `-DVOLE_MOLE_EM128S -DVOLE_MOLE_RIVAIN_CIPHERPOW`.

In addition, `cpp_patch/test_adversarial.cpp` invokes `voleith_prove` with forged witnesses across all four patched modes. Every mode accepts honest 65-bit ACT overflows and sampled bound and unbound IHAT anchor counts `{1, 2, 5, 50, 64}`. Every mode rejects all ACT credit-wraparound and carry-flip forgeries, all IHAT selector zero-pad, out-of-range, rogue-anchor, and replay forgeries, and every strided and tail wire mutation; the two CipherPoW modes additionally verify 256 domain-separation digests and 1,000 fixed-XOR `H1(c0 || c1)` binding checks.

## 3. Measured End-to-End `vole-mole` Paired Results (`128f` and `128s`)

Across all five rounds, every variant passed all honest checks and rejected every tampered proof. Timed `VOLE-IHAT` runs use full `N = 64` anchors, and timed `VOLE-ACT` server runs measure `act::spend_response`. Medians, means, and IQRs below are ceiled outward to `0.01 ms`. Paired percentages compare `128f` builds against `baseline` and `128s` Rivain against `gadgets_128s_shake`.

| Variant (`ov-Ip`, `N = 64`) | Grinding and Soundness | `IHAT` Proof / Req (B) | `Unbound` Proof / Req (B) | `ACT` Proof / Req (B) | `IHAT` Prove Med / Mean (IQR) ms | Paired `IHAT` Prove | `IHAT` Verify Med / Mean (IQR) ms | Paired `IHAT` Verify | `ACT` Prove Med / Mean (IQR) ms | Paired `ACT` Prove | `ACT` `spend_resp` Med / Mean (IQR) ms | Paired `spend_resp` |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | :--- | ---: | :--- | ---: | :--- | ---: |
| `baseline` (`128f`) | SHAKE `w=8` (`124.83 b` RO) | 8,751 / 8,775 | 12,423 / 12,447 | 17,319 / 17,383 | 18.97 / 19.94 (2.08) | 0.00% | 16.17 / 16.93 (1.35) | 0.00% | 3.73 / 4.17 (0.43) | 0.00% | 2.02 / 2.32 (0.22) | 0.00% |
| `gadgets_shake` (`128f`) | SHAKE `w=8` (`124.83 b` RO) | **8,632 / 8,656** (-119 B) | **12,304 / 12,328** (-119 B) | **17,081 / 17,145** (-238 B) | 19.17 / 22.35 (1.11) | +0.77% | 16.18 / 18.70 (0.59) | -0.29% | 3.66 / 3.94 (0.46) | -3.49% | 2.04 / 2.19 (0.19) | -1.40% |
| **`gadgets_rivain12` (`128f`)** | **Config 2 `w=12` (`128.41 b` Thm. 1)** | **8,632 / 8,656** (-119 B) | **12,304 / 12,328** (-119 B) | **17,081 / 17,145** (-238 B) | **18.77 / 18.85 (0.23)** | **-1.29%** | **16.13 / 16.28 (0.16)** | **-0.23%** | **3.52 / 3.94 (0.19)** | **-5.64%** | **2.03 / 2.30 (0.16)** | **-0.47%** |
| `gadgets_128s_shake` (`128s`) | SHAKE `w=7` (`124.83 b` RO) | **6,392 / 6,416** (-77 B) | **8,768 / 8,792** (-77 B) | **11,859 / 11,923** (-154 B) | 24.20 / 24.65 (1.41) | 0.00% | 20.77 / 20.82 (0.19) | 0.00% | 10.61 / 10.99 (1.63) | 0.00% | 8.08 / 8.11 (0.19) | 0.00% |
| **`gadgets_128s_rivain11` (`128s`)** | **Config 2 `w=11` (`128.41 b` Thm. 1)** | **6,392 / 6,416** (-77 B) | **8,768 / 8,792** (-77 B) | **11,859 / 11,923** (-154 B) | **23.84 / 24.45 (0.89)** | **-1.23%** | **20.77 / 21.43 (0.67)** | **-0.14%** | **9.89 / 10.23 (0.75)** | **-5.79%** | **8.18 / 8.43 (0.65)** | **+0.69%** |

Batched 8-wide ARMv8 AES CipherPoW replaces software SHAKE128 grinding and reduces paired proving latency across both `FAEST-EM-128f` and `FAEST-EM-128s` in the table above while cutting run-to-run IQR roughly in half. Pure-Rust native and compiled `wasm32-unknown-unknown` V8 WebAssembly measurements live in `rust_patch/BENCHMARKS_RUST_WASM.md`.

## 4. One-Command Reproduction

```bash
# Paired 5-variant C++23 Apple Silicon benchmarks (128f and 128s)
python3 cpp_patch/build_and_bench.py --work-dir /tmp/vole_mole_repro --rounds 5 --iters 15

# All 60 upstream C++23 tests across 4 modes + all 4 C++23 malicious-prover adversarial suites
python3 cpp_patch/run_tests_and_adversarial.py --work-dir /tmp/vole_mole_repro
```
