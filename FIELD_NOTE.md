# Halving Proof Sizes and Hardening VOLEitH Credentials in MOLE

*Field Note (December 2026) for Cloudflare Research and the MOLE working drafts.*

## Summary

Cloudflare's `vole-mole` stack `[ZPW+26]` builds post-quantum anonymous credentials, `VOLE-IHAT` and `VOLE-ACT` `[SJM26]`, from binary-field UOV signatures and QuickSilver `[YSWW21]` proofs over `FAEST-EM-128`. Three practical bottlenecks govern deployment. Independent anchor keys grow `VOLE-IHAT` proving time and expanded map payload linearly in anchor count, reaching `19.62 MiB` for 64 anchors and `78.45 MiB` for 256. Two-state Keccak witnesses inflate `VOLE-ACT` proofs to `17,383` bytes on `128f`. Inheriting unmodified `FAEST-EM-128` grinding at degree nine drops classical random-oracle soundness to `124.83` bits while late-2026 multivariate attacks narrow `ov-Ip`'s security margin.

We resolve all three in compiled, adversarially verified Rust and Node.js V8 WebAssembly without new cryptographic assumptions, keeping FAEST v3's proved 32-byte One-Tree BAVC leaves. With zero wire changes, factoring a shared $(P_1, P_2)$ block across anchors plus constant-time `Combination::combine_ct` and `wasm32 +simd128` arithmetic speeds up 64-anchor `VOLE-IHAT` `3.59x` prove and `4.72x` verify natively, `2.54x` and `1.74x` in V8 WebAssembly, and cuts expanded map payload `6.31x`. Layering single-state degree-32 `Keccak-p[800, 12]`, Karatsuba QuickSilver, mandatory Rivain Configuration 2 CipherPoW at `128.58` bits Theorem 1 soundness, `ov-Ip+2`, and MOLE-tuned $\tau \in \{11, 10, 9\}$ cuts `VOLE-ACT` proofs by 23.2% to 49.0% and `VOLE-IHAT` by 17.7% to 42.2%. Verification gets faster across all `128f` and `128s` v2 profiles. Separately compiled Beullens compression cuts single-key `ov-Ip+2` public keys by 7.11%, and `wasm32 +simd128` accelerates V8 keygen `7.85x`.

---

## 1. Drop-In Speedups and Shared-Seed `AnchorSet` (Zero Wire Changes)

### 1.1 Constant-Time `combine_ct`, `wasm32 +simd128`, and Lazy $\mathbb{F}_{2^{128}}$ Reduction

Profiling `vole-mole-rs` shows that per-monomial GF(128) modular reductions in UOV evaluation and scalar bytewise GF(256) loops dominate runtime. Keeping proofs byte-for-byte identical to pinned upstream `21bf0670`, we replace schoolbook GF(128) multiplication with 3-mul Karatsuba `Wide::mul` and 12-shift/12-XOR `Wide::reduce` in `src/voleith/gf128.rs`, and accumulate each UOV row lazily in `Wide` for `60x` fewer reductions. Prover top coordinates evaluate via GF(256) SIMD `eval_row_tops` paired with constant-time `Combination::combine_ct` in `src/circuit/uov.rs`. Because `eval_row_tops` operates on secret preimage combinations, `combine_ct` traverses `self.l[0..M]` linearly via branchless `subtle::Choice` masking with zero secret-dependent table lookups. The 180 KiB lookup table stays restricted to public `pk` bytes in `eval_row_macs`. We also add a register-only `wasm32 +simd128` `u8x16_swizzle` GF(256) backend in `src/uov/backend/wasm.rs` computing nibble tables via `xtime`, shrinking the `.wasm` module from `1,158.0 KiB` to `1,017.1 KiB`; Table 2b reports the resulting V8 speedups.

### 1.2 Factoring Shared $(P_1, P_2)$ Across `VOLE-IHAT` Anchors

An expanded UOV `ov-Ip` public key occupies `321,300` bytes: `274,725` bytes, or `85.5%`, for $(P_1, P_2)$ expanded from a 16-byte public seed, plus `46,575` bytes of secret-dependent $P^{(3)}_u$. When all $N$ anchors in an epoch share one CRS/epoch `pk_seed`, `AnchorSet::from_shared_seed_p3s` stores one expanded $(P_1, P_2)$ block plus $N$ per-anchor $P^{(3)}_u$ blocks. Expanded map payload, defined as `P12 + N * P3` excluding `32N` digests, container overhead, and benchmark-retained secret keys, shrinks `6.31x` at $N = 64$ and `6.74x` at $N = 256$ in Table 2b. For `ov-Ip+2`, the reduction is `6.29x` against the unhardened `ov-Ip` baseline or `6.50x` against matched `ov-Ip+2`, while cold-start anchor expansion runs `1.69x–1.73x` faster natively.

Inside QuickSilver, linearity factors the shared block out of the anchor sum:

$$\sum_{u=0}^{N-1} \chi_u(X)\bigl(L(P_{12}(s)) + L(P_{3,u}(s))\bigr) = \Bigl(\sum_{u=0}^{N-1} \chi_u(X)\Bigr)\cdot L(P_{12}(s)) + \sum_{u=0}^{N-1} \chi_u(X)\cdot L(P_{3,u}(s)).$$

Evaluating $L(P_{12}(s))$ once instead of $N$ times produces byte-for-byte identical proofs across $N \in \{1, 3, 63, 64, 65, 128, 129\}$ under both one-hot and degree-nine tree selectors. Table 2b reports the resulting native and V8 speedups.

Sharing $(P_1, P_2)$ introduces no new assumption in the honest-seed multi-user game. First, a standard XOF/PRG hybrid step replaces oil matrices derived from independent 256-bit `sk_seed` values with independent uniform $v \times o$ matrices $O_u$, incurring the standard SHAKE-PRG distinguishing terms. Next, a zero-total-variation-distance reduction embeds one single-key UOV challenge $(P_1, P_2, P_3^*)$ at a random anchor index $u^*$. For the remaining $N - 1$ anchors, the reduction samples independent uniform $v \times o$ matrices $O_u$ directly from public $(P_1, P_2)$ and computes canonical upper-triangular $P^{(3)}_u$ by XORing paired off-diagonal entries of $-O_u^\top P_1 O_u - O_u^\top P_2$. Up to the XOF/PRG hybrid term, no cross-key attack beats single-key UOV by more than a factor of $N$. Combining shared-seed anchors with Beullens compression `[Beu26]` would require deriving each anchor's prescribed $P^{(3)}_u$ bytes from `H(pk_seed || anchor_id_u)` rather than bare `pk_seed`, and remains `[Modeled]`.

---

## 2. Cutting Proof Sizes Up to 49.0% Without New Assumptions

Each witness byte in `vole-mole` expands to $\tau$ wire bytes: `17` on `128f` and `11` on `128s`. Two-state `Keccak-p[800, 12]` commitments account for 54.4% of multishow `VOLE-IHAT`, 54.6% of C++ single-show unbound `VOLE-IHAT`, and 58.7% of `VOLE-ACT` on upstream `128f`. Stacking three proved wire-level upgrades removes much of that overhead using only the existing UOV, `Keccak-p[800, 12]`, and FAEST v3 primitives with unchanged 32-byte One-Tree BAVC leaves.

### 2.1 Degree-Nine Inner Gadgets (`VOLE-IHAT` Tree Selector and `VOLE-ACT` 8-Bit CLA)

Upstream `VOLE-IHAT` `[ZP26]` commits an eight-byte one-hot selector at degree three, and `VOLE-ACT` `[ZPS26]` commits 16 bytes of ripple carries across two 64-bit adders at degree two. Inside the existing degree-nine budget, a general binary-tree anchor selector uses `0 B` for $N = 1$, `1 B` for $2 \le N \le 128$, and a degree-9 two-layer hybrid for $N > 128$, saving `7 B` at $N = 64$ and `30 B` at $N = 256$. An eight-bit carry-lookahead adder cuts carries from `16` to `2` bytes with full 65-bit overflow checking. Together, these gadgets remove 119 bytes on `128f` `VOLE-IHAT` at $N = 64$, 510 bytes at $N = 256$, and 238 bytes on `128f` `VOLE-ACT`. C++23 compiles the 6-bit selector for $N \le 64$ and the 8-bit CLA, Rust compiles both the arbitrary-$N$ selector and 8-bit CLA, and both gadgets are machine-checked in pure-stdlib Lean 4.

### 2.2 Compiled Single-State Degree-32 `Keccak-p[800, 12]` and Karatsuba QuickSilver

Splitting `Keccak-p[800, 12]` `[BDH+26]` into `{{5, 3}}` plus four final rounds commits only state `s8`, using `100 B` instead of `200 B` per call. That removes 300 witness bytes on `VOLE-ACT` and 200 bytes on `VOLE-IHAT` at QuickSilver degree $\max(2^5, 3^3, 2^4) = 32$. Supporting 35 CRT masks widens `gate_hashes` to `u64` and generalizes KOS hashing and mask PRG expansion in `src/voleith/{vole,kos}.rs`. In the benchmarked `rust_patch/` snapshot, `Cargo.toml` enforces `keccak-1state-d32 = ["cipherpow"]` so degree-32 builds always enable `w + 6` grinding, while the staged PR series encodes these rules in additive `Suite` types. By our Lean 4 conservation theorem `mole_1state_keccak_crossover_p1`, single-state Keccak reduces proof bytes whenever $100 \cdot k_{\text{Keccak}} \cdot \tau > 1{,}265$, saving `3,835 B` on `128f` `VOLE-ACT` and `2,135 B` on `128f` `VOLE-IHAT`. Single-Keccak `issue_request` falls below that crossover at $\tau \le 11$. A deployment splitting QuickSilver degree per message type can therefore apply `d = 32` selectively to multi-Keccak `spend` and `redeem` while keeping `d = 9` on `issue`.

Naive schoolbook multiplication at degree 32 expands Keccak work `6.80x` to `1.58M` GF(128) multiplications and overflows L1 cache with zero-initialized scratch arrays. Two optimizations in `src/voleith/qs.rs` remove most of that cost:
1. **Specialized zero-intermediate-reduction Karatsuba (`2x2` through `16x16`):** Cuts `16x16` polynomial multiplication from `256` to `81` field multiplications with fixed-size stack accumulation and one final reduction per coefficient.
2. **Public-structure flush skipping (`Hashers::flush`):** Tracks statically active polynomial degrees so degree-2 bit constraints skip flushing 30 of 32 streams, or `93.75%`.

In Node.js V8 WebAssembly SIMD128, these optimizations keep compiled degree-32 `mole-v2-fast` within `+26.8%` of upstream `VOLE-ACT` proving while accelerating verification and `VOLE-IHAT` proving; see Table 2b.

### 2.3 MOLE-Tuned $\tau \in \{10, 9\}$, Wire Versioning, and Experimental `rVOLEitH`

Alongside `128f` at $\tau = 17$ and `128s` at $\tau = 11$, we generated MOLE-tuned CRT-VOLE parameter sets `em128mole10` with $\tau = 10, \Delta = 120, k = 12, T_{\text{open}} = 104$ and `em128mole9` with $\tau = 9, \Delta = 122, 5 \times 14 + 4 \times 13, T_{\text{open}} = 108$ using FAEST v3's exhaustive basis-pair generator. In the benchmarked `rust_patch/` snapshot, `wire_profile_version()` in `src/lib.rs` assigns non-default profiles unique `VERSION` bytes in `100..=242` while keeping upstream defaults at `0` and `1`. The staged PR series replaces Cargo feature multiplexing with additive `Suite` types using frozen version constants and omits experimental `rvoleith`. Table 2b details the resulting proved 32-byte-leaf proof sizes across all four schedules.

Separately, an opt-in experimental feature `rvoleith`, excluded from all proved `mole-v2-*` release presets, implements 16-byte leaf semi-commitments with per-leaf domain-separated tweaks `leaf_pos(vec, leaf) >= first_leaf` and a 32-byte root commitment, inspired by Kim, Lee, and Son `[KLS26]`. Because `[KLS26]` (§§4.3–4.5) proves `rVOLEitH` for a GGM forest and explicitly leaves combining Vector Semi-Commitments with One-Tree BAVC as future work, `rvoleith` is reported strictly as an unproved experimental comparison trimming another `176` to `272 B`.

---

## 3. Restoring Grinding Security with Rivain CipherPoW

Compressing the inner circuits preserves the `FAEST-EM-128` proof envelope and parameter structure while modifying witness wire layouts; however, inheriting `FAEST-EM-128`'s grinding at degree nine creates a security gap. One-Tree BAVC `[BBM+24]` acceptance $p_2$ collapses toward one once three challenge indices are fixed, with empirical $p_2(3) = 0.9987$ on `128f` and `1.0000` on `128s`. Grinding therefore credits zero entropy to $p_2$ and leaves $\Delta_{\text{bits}} + w = 128$. Planting nine clustered Vieta roots lowers classical random-oracle soundness to 124.83 bits, leaving only 0.83 bits of AES-equivalent margin with SHAKE128 `[BBB+25, BBB+26]`, zero margin at degree 16, and negative margin at degree 32.

Moving grinding to AES-128 `[Riv26]` avoids three traps when implemented carefully. First, `faest-arch-opt` couples `delta_bits_v = 128 - W_GRIND`, so raising `W_GRIND` alone shrinks tree entropy without adding security. Second, raw invertible `AES_k(ctr || 0^96)` admits a known-key `AES^{-1}` attack costing $2^{96.00}$ `AES^{-1}` calls, or $2^{97.47}$ AES-equivalent operations. Third, Rivain's Theorem 1, Section 5.2 Configuration 2 of `[Riv26]`, demands strict domain separation from proof-side AES calls, distinct key-selector bits on both keys, and hashing **both ciphertexts** `c0 || c1` into $H_1$.

Our C++23 patch in `src/voleith.hpp` and Rust port in `src/voleith/mod.rs` implement Configuration 2 cleanly with zero changes to `faest-arch-opt`:

1. **Disjoint plaintext domain bit:** In `faest-arch-opt`, every VOLEitH PRG, BAVC tree, and AES-CTR leaf-hash call builds plaintexts via `iv.add32(set_low_high32(cnt, twk))`, which performs four 32-bit lane additions and never modifies lane 1 in `bytes 4..7`. Clearing bit 0 of byte 4 of `iv` in `voleith_vole_gen` and `voleith_vole_reconstruct` guarantees plaintext selector bit `0` on every proof-side PRG AES call, while CipherPoW sets byte 4 bit 0 to `1` on both grinding branches.
2. **Key-selector bits and plaintext prefixes:** Domain-separated $H_0$ tagged `"MOLE-Rivain-CipherPoW-H0"` over `h2_digest` derives $(k_0, k_1, p_0, p_1)$ with $\kappa = 127, \theta = 95, \ell = 32$. It sets `k0[0] &= 0xFE`, `k1[0] |= 0x01`, `p0[4] |= 0x01`, and `p1[4] |= 0x01`, placing the 32-bit little-endian counter `ctr` in bytes `0..3`.
3. **Two-call check and full ciphertext binding:** Each counter evaluates $c_0 = \mathrm{AES}_{k_0}(p_0)$ and $c_1 = \mathrm{AES}_{k_1}(p_1)$, testing the lowest $w - 1$ bits of $c_0 \oplus c_1$: `11` zero bits on `128f` and `10` on `128s` at `d = 9`, or `13` and `12` at `d = 32`. Winning counters derive `chall3` via `SHAKE128` $H_1$ tagged `"MOLE-Rivain-CipherPoW-H1"` over `h2_digest || ctr_le || c0 || c1`, mask to `DELTA_BITS`, and abort without wrapping if `ctr` exhausts $2^{32}$.

Evaluating Rivain's full Theorem 1 at balanced query budgets $(Q_E, Q_{H_0}, Q_{H_1}) = (2^{127}, 2^{124}, 2^{127})$ shows that collision terms and $p_{\mu+1}$ add under $10^{-4}$ bits. The leading `4/3` factor, costing `0.415` bits, therefore governs every CipherPoW row in Table 1 and forces `w + 6` rather than `w + 5` at degree 32.

| MOLE Profile | $\Delta + w$ | $d$ | Grinding | Classical RO / Thm. 1 | Grover Queries | Grover AES | Wire Delta & Mean Calls |
| :--- | ---: | ---: | :--- | ---: | ---: | ---: | :--- |
| Current `vole-mole` (`128f/s`) | 128 | 9 | SHAKE128 | 124.83 RO / 128.83 AES-eq | 62.06 b | N/A | Baseline (`639`/`3.7K` SHK) |
| Patch `0002` / `d=32` (SHAKE) | 128 | 16–32 | SHAKE128 | 123.00–124.00 RO | 61.15–61.65 b | N/A | Zero or negative Cat 1 margin |
| Naive single-AES (`ctr \|\| 0^96`) | 128 | 9 | Single AES | 96.00 (`AES^-1`) / 97.47 AES-eq | 46.06 b | 49.23 b | Known-key inversion break |
| **Default repair (`w+4`, fixed `T`)** | **132** | **9** | **CipherPoW+SHK** | **128.41 b (Rivain Thm. 1)** | **63.56 b** | **64.56 b** | **`0 B` delta; `10.3K` / `57.9K` AES** |
| Optional tight `T` (`99` / `101`, HW) | 132 | 9 | CipherPoW+SHK | 128.41 b (Rivain Thm. 1) | 63.56 b | 64.56 b | `-96` / `-32 B` (`46K` / `125K`, not WASM) |
| Optional `d=32` (`w+5`, fixed `T`) | 133 | 32 | CipherPoW+SHK | 127.58 b (Rivain Thm. 1) | 63.15 b | 64.15 b | Below 128 b under `4/3` factor |
| **Compiled `d=32` (`w+6`, fixed `T`)** | **134** | **32** | **CipherPoW+SHK** | **128.58 b (Rivain Thm. 1)** | **63.65 b** | **64.65 b** | **Clears 128 b (`40.9K` / `232K` AES, `T=105/103`)** |
| Optional `d=32` (`w+6`, tight `T=99`/`101`) | 134 | 32 | CipherPoW+SHK | 128.58 b (Rivain Thm. 1) | 63.65 b | 64.65 b | HW only (`184K` / `497K` AES) |

*Table 1. Planted-root grinding audit, with lower bounds floored outward to 2 decimals and CipherPoW evaluated via Rivain Theorem 1. Compiled `mole-v2-*` builds keep unchanged $T_{\text{open}} \in \{105, 103, 104, 108\}$. Grover columns are heuristic work estimates rather than a QROM proof; naive single-AES reports inversion search over `h2`.*

---

## 4. Compiled Native Rust, C++23, and V8 WebAssembly Benchmarks

We benchmarked C++23 `vole-mole` at commit `87af6871` alongside pure-Rust `vole-mole-rs` at commit `21bf0670` on Apple M2, targeting native `aarch64` and compiled `wasm32-unknown-unknown` in Node.js `v24.18.0` V8. All 16 native Rust variants ran interleaved against pristine upstream `21bf0670`; full runner flags, clock configuration, and power-state provenance live in `cpp_patch/BENCHMARKS.md` and `rust_patch/BENCHMARKS_RUST_WASM.md`.

| C++23 Build (`87af6871`, `ov-Ip`, `N = 64`) | `IHAT` Req (B) | `Unbound` Proof (B) | `ACT` Req (B) | `IHAT` Prove Med (IQR) | Paired `IHAT` | `IHAT` Verify Med | `ACT` Prove Med (IQR) | Paired `ACT` | `ACT` `spend_resp` Med |
| :--- | ---: | ---: | ---: | :--- | ---: | ---: | :--- | ---: | ---: |
| `baseline` (`128f`, SHAKE `w=8`) | 8,775 | 12,423 | 17,383 | 18.97 ms (2.08) | 0.00% | 16.17 ms | 3.73 ms (0.43) | 0.00% | 2.02 ms |
| `gadgets_shake` (`128f`, SHAKE `w=8`) | **8,656** (-119) | **12,304** (-119) | **17,145** (-238) | 19.17 ms (1.11) | +0.77% | 16.18 ms | 3.66 ms (0.46) | -3.49% | 2.04 ms |
| **`gadgets_rivain12` (`128f`, Config 2 `w=12`)** | **8,656** (-119) | **12,304** (-119) | **17,145** (-238) | **18.77 ms** (0.23) | **-1.29%** | **16.13 ms** | **3.52 ms** (0.19) | **-5.64%** | **2.03 ms** |
| `gadgets_128s_shake` (`128s`, SHAKE `w=7`) | **6,416** (-77) | **8,768** (-77) | **11,923** (-154) | 24.20 ms (1.41) | 0.00% | 20.77 ms | 10.61 ms (1.63) | 0.00% | 8.08 ms |
| **`gadgets_128s_rivain11` (`128s`, Config 2 `w=11`)** | **6,416** (-77) | **8,768** (-77) | **11,923** (-154) | **23.84 ms** (0.89) | **-1.23%** | **20.77 ms** | **9.89 ms** (0.75) | **-5.79%** | **8.18 ms** |

*Table 2a. Measured C++23 benchmarks across 75 samples per variant, ceiled outward to 0.01 ms; `128s` paired percentages compare against `gadgets_128s_shake`. All 60 upstream test binaries and four C++23 malicious-prover suites passed.*

| Rust / V8 WASM Build (`21bf0670`, multishow `IHAT`) | $N$ | Map Payload | `IHAT` / `ACT` Req (B) | Native `IHAT` P / V (vs Up) | Native `ACT` P / V (vs Up) | V8 WASM `IHAT` P / V (vs Up) | V8 WASM `ACT` P / V (vs Up) |
| :--- | ---: | ---: | ---: | :--- | :--- | :--- | :--- |
| `upstream_128f_pristine` (unpatched) | 64 | 19.62 MiB | 12,498 / 17,383 | 16.50 / 14.46 ms (1.00x) | 2.36 / 1.59 ms (1.00x) | 209.71 / 118.37 ms (1.00x) | 104.88 / 79.53 ms (1.00x) |
| `upstream_128f_pristine_n256` (unpatched) | 256 | 78.45 MiB | 12,906 / 17,383 | 60.97 / 54.80 ms (1.00x) | 2.45 / 1.62 ms (1.00x) | 630.44 / 311.82 ms (1.00x) | 104.75 / 79.79 ms (1.00x) |
| `v2_0wire_indep_128f` (0-wire arith. + `combine_ct`) | 64 | 19.62 MiB | 12,498 / 17,383 | 17.71 / 13.94 ms (0.93/1.03x) | 2.36 / 1.59 ms (0.99/1.00x) | 143.62 / 114.88 ms (1.46/1.03x) | 98.65 / 82.25 ms (1.06/0.96x) |
| **`v2_0wire_shared_128f` (0-wire + shared)** | **64** | **3.11 MiB** | **12,498 / 17,383** | **4.59 / 3.06 ms (3.59/4.72x)** | **2.37 / 1.58 ms (0.99/1.00x)** | **82.43 / 67.93 ms (2.54/1.74x)** | **98.72 / 82.43 ms (1.06/0.96x)** |
| `128s_baseline_ov_ip` (`em128s`, indep.) | 64 | 19.62 MiB | 8,902 / 12,077 | 21.47 / 17.33 ms (0.76/0.83x) | 6.66 / 5.75 ms (0.35/0.27x) | 646.52 / 540.28 ms (0.32/0.21x) | 672.68 / 646.61 ms (0.15/0.12x) |
| **`v2_fast_128f` (`mole-v2-fast`, proved 32B)** | **64** | **3.12 MiB** | **10,278 / 13,344** | **6.55 / 2.93 ms (2.51/4.94x)** | **5.38 / 1.37 ms (0.43/1.16x)** | **108.03 / 55.02 ms (1.94/2.15x)** | **132.97 / 60.50 ms (0.78/1.31x)** |
| **`v2_fast_128f_n256` (`mole-v2-fast`, proved 32B)** | **256** | **11.65 MiB** | **10,295 / 13,344** | **15.05 / 8.69 ms (4.05/6.30x)** | **5.57 / 1.39 ms (0.43/1.16x)** | **144.63 / 82.29 ms (4.35/3.78x)** | **130.79 / 60.54 ms (0.80/1.31x)** |
| **`v2_compact_128s` (`mole-v2-compact`, proved 32B)** | **64** | **3.12 MiB** | **7,912 / 9,910** | **10.00 / 5.77 ms (1.65/2.50x)** | **9.00 / 4.74 ms (0.26/0.33x)** | **470.13 / 396.32 ms (0.44/0.29x)** | **600.52 / 513.94 ms (0.17/0.15x)** |
| `v2_mole10` (`tau = 10` v2, proved 32B) | 64 | 3.12 MiB | 7,539 / 9,359 | 12.38 / 8.26 ms (1.33/1.75x) | 11.82 / 7.83 ms (0.19/0.20x) | 792.51 / 709.63 ms (0.26/0.16x) | 1,039.45 / 932.76 ms (0.10/0.08x) |
| **`v2_ultra_tau9` (`mole-v2-ultra`, proved 32B)** | **64** | **3.12 MiB** | **7,214 / 8,856** | **22.83 / 18.89 ms (0.72/0.76x)** | **23.88 / 19.98 ms (0.09/0.07x)** | **2,121.35 / 2,059.67 ms (0.09/0.05x)** | **2,672.41 / 2,592.16 ms (0.03/0.03x)** |
| `v2_fast_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 10,006 / 13,072 | 6.50 / 2.87 ms (2.54/5.03x) | 5.22 / 1.31 ms (0.45/1.21x) | 105.90 / 53.99 ms (1.98/2.19x) | 130.05 / 59.19 ms (0.80/1.34x) |
| `v2_compact_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 7,736 / 9,734 | 9.28 / 5.31 ms (1.77/2.72x) | 8.48 / 4.30 ms (0.27/0.36x) | 456.24 / 384.51 ms (0.45/0.30x) | 597.73 / 504.50 ms (0.17/0.15x) |

*Table 2b. Measured native Rust `rustc 1.99.0` LTO and V8 `wasm32` benchmarks with `+simd128` on v2 rows; timings and payloads ceil outward to 0.01 and speedups floor outward to 0.01x. All 13 Rust feature matrices and four compiled V8 adversarial modules passed with zero AES domain violations.*

Table 2b separates three deployment points: zero-wire `v2_0wire_shared_128f` for byte-identical compatibility, browser-ready `mole-v2-fast` and `mole-v2-compact` where compact beats scalar `128s` across all four V8 operations, and native-only `mole-v2-ultra`.

---

## 5. Binary UOV Margins, Beullens Compression, and Scope

Turning from the proof system to the underlying UOV signature, late-2026 multivariate cryptanalysis after NIST Round 3 `[Ala+26, BCD+26, BCC+26]` separates binary UOV from MAYO. Ostuzzi's polar-form forgery `[Ost26]` trims `MAYO1` by six bits and pushes `MAYO2` below Category 1 while leaving single-block UOV untouched. Applying Merz and Ran's Schur-Macaulay estimator `[MR26, Ran26]` to Round 3 `ov-Ip` at $v = 74, o = m = 45$ places `SM+Int` at 143.9 bit-ops, leaving a thin margin before divided-power refinements `[LT26a, LT26b]`.

Adding two or four vinegar variables, `ov-Ip+2` at $v = 76$ or `ov-Ip+4` at $v = 78$, raises conditional Schur-Macaulay estimates without growing standard compressed `pkc`, adding 34 bytes per two vinegar variables on `128f` and 22 bytes on `128s`. Independently, Beullens' November 2026 compression `[Beu26]` prescribes $m + (o - 2)v$ bytes of $P^{(3)}$ from the public seed at zero signing or verification slowdown. Our separately compiled single-key SIMD implementation in `src/uov/beullens.rs` uses constant-time field arithmetic and Gaussian elimination per attempt with variable-time rejection sampling on singular matrices. It trims `pkc` by at least 6.92% on `ov-Ip`, 7.11% on `ov-Ip+2`, and 7.29% on `ov-Ip+4`, costing `1.17x–1.18x` standard keygen natively and `1.05x` in V8 WebAssembly SIMD128; exact sizes and timings appear in `rust_patch/BENCHMARKS_RUST_WASM.md`.

| MOLE Architecture | Standard `pkc` (`[Beu26]` single-key) | Cond. `SM` / `SM+Int` (b) | `VOLE-IHAT` (`128f/s/tau=9`) | `VOLE-ACT` (`128f/s/tau=9`) | Verdict |
| :--- | ---: | :--- | ---: | ---: | :--- |
| Baseline `vole-mole-rs` (multishow `ov-Ip`, `d=9`) | 46,591 (43,364) B | 153.0 / 143.9* | 12,498 / 8,902 / N/A B | 17,383 / 12,077 / N/A B | Thin R3 margin; `124.83 b` RO; `19.62 MiB` payload |
| **Compiled v2 drop-in (0-wire + shared-seed)** | **46,591 B** (std) | **153.0 / 143.9*** | **12,498 / 8,902 / N/A B** | **17,383 / 12,077 / N/A B** | **Byte-identical; `3.59x` nat / `2.54x` V8; `6.31x` payload** |
| **Compiled v2 proved `fast`/`compact`/`ultra` (`ov-Ip+2`)** | **46,591 B** (std) | **159.6 / 180.7** | **10,278 / 7,912 / 7,214 B** | **13,344 / 9,910 / 8,856 B** | **`-23.2%` to `-49.0%` ACT; `128.58 b` Thm. 1; `3.12 MiB`** |
| Experimental `rvoleith` (`128f`/`128s`, 16B leaves) | 46,591 B (std) | 159.6 / 180.7 | 10,006 / 7,736 / N/A B | 13,072 / 9,734 / N/A B | `[Exp.]` unproved on One-Tree BAVC (pending VSC proof) |
| Portable `d=9` bound `IHAT` (`ov-Ip+2`, Config 2) | 46,591 (43,278) B | 159.6 / 180.7 | 8,690 / 6,438 / N/A B `[Modeled]` | 17,179 / 11,945 / N/A B | Minimal wire diff; `128.41 b` Thm. 1 |
| UOV R3 `ov-Is` ($\mathbb{F}_{16}$) + `d=9` | 66,576 (63,568) B | 181.1 / 158.1 | 7,993 / 5,987 / N/A B | 16,482 / 11,494 / N/A B | `[Modeled]` `+20 KB` `pkc`; larger than v2 `ov-Ip+2` |
| `MAYO2-hard` (synth., `230 B`) + `d=9` | 3,586 (N/A) B | 163.4 / N/A | 10,543 / 7,637 / N/A B | 19,032 / 13,144 / N/A B | `[Modeled]` exceeds Lemma 4.6 threshold; `[Ost26]` uncomputed |

*Table 3. MOLE presentation-proof Pareto frontier comparing compiled multishow `vole-mole-rs` v2 builds at $N = 64$ with proved 32-byte leaves and standard `46,591 B` `pkc` alongside experimental `rvoleith`, single-show bound `d=9`, and `[Modeled]` alternatives; `v2_mole10` sits at `7,539 B` IHAT and `9,359 B` ACT. Beullens `43,278 B` applies to separately compiled single-key UOV. Note `*` applies `[MR26]`'s estimator to R3 `ov-Ip`, floored outward; full cryptanalytic verification of `ov-Ip+2/+4` across divided-power Hilbert series, full-partition SM, MinRank, XL, and one-more-UOV remains needed before locking UOV parameters.*

### Scope, Security Boundaries, and Artifacts

- **Compiled vs. modeled scope:** C++23 in `cpp_patch/` compiles `ov-Ip` on `128f` and `128s` with degree-nine gadgets and Configuration 2. Pure Rust in `rust_patch/` compiles the full proved v2 stack, single-key Beullens compression, and experimental `rvoleith` across native `aarch64` and V8 WebAssembly. Single-show bound-IHAT with `ov-Ip+2` or `ov-Ip+4`, `128s` `ov-Ip+4`, combined shared-seed plus per-anchor Beullens compression, tight-$T$, AG-CRT, `ov-Is`, MAYO, QR-UOV, and Merkle accumulators remain `[Modeled]`.
- **Security model boundaries:** The grinding audit isolates the planted-root event and excludes `chal2` UOV folding from upstream `PR #26`. Under FAEST v3 Lemma 4.6 `[BBB+26]`, the stated sufficient condition $\ell' \le 4{,}096$ bits covers `511` whole witness bytes at degree nine, while the general factor $1 + (\ell' - 1)^5 / 2^{64}$ stays at most two through $\ell' \le 7{,}132$ bits. Single-state `d=32` `VOLE-ACT` shrinks the `ov-Ip+2` witness to `535 B`, keeping $\ell' = 4{,}311$ bits and factor `1.081`.
- **Public repository and artifacts:** Published at [grittygrease/mole-voleith-uov-analysis](https://github.com/grittygrease/mole-voleith-uov-analysis) with frozen benchmark snapshots in `rust_patch/` and `cpp_patch/`, `python/run_all.py`, and Lean `4.28.0` proofs in `lean/MoleAnalysis.lean`. Hardened staged GitHub PR previews for [vole-mole-rs](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/compare/21bf06705c68421987b7180bbfcd6e8ddb9d69bb...grittygrease:vole-mole-rs:pr-r6-d32-keccak-research) and [vole-mole](https://github.com/cloudflareresearch/vole-mole/compare/87af6871f49d29f9613ee893485c50566ca7d620...grittygrease:vole-mole:pr-c3-rivain-cipherpow) add `zeroize`, `vinegar_seed` separation, additive `Suite` types, ABI-safe C++ configuration, and bit-exact `0x0b` CipherPoW interop tests.

## References

- `[Ala+26]` G. Alagic et al. *Status Report on the Second Round of the Additional Digital Signature Schemes*. NIST IR 8610, May 14, 2026.
- `[BBB+25]` C. Baum et al. *Shorter, Tighter, FAESTer* (FAEST v2). CRYPTO 2025, pp. 124–156, 2025. IACR ePrint 2026/164, February 4, 2026.
- `[BBB+26]` C. Baum et al. *FAEST v3: Algorithm Specifications (Version 3.0)* and `faest-arch-opt`. NIST R3 Submission, September 1, 2026.
- `[BBM+24]` C. Baum et al. *One Tree to Rule Them All: Optimizing GGM Trees and OWFs for Post-Quantum Signatures*. ASIACRYPT 2024, pp. 463–493, 2024. IACR ePrint 2024/490.
- `[BCC+26]` W. Beullens, F. Campos, S. Celi, B. Hess, and M. J. Kannwischer. *MAYO: Practical Post-Quantum Signatures from Oil-and-Vinegar Maps*. NIST R3 Submission, August 31, 2026.
- `[BCD+26]` W. Beullens et al. *UOV: Unbalanced Oil and Vinegar (Version 3.0)*. NIST R3 Submission, August 30, 2026.
- `[BDH+26]` G. Bertoni, J. Daemen, S. Hoffert, S. Mella, M. Peeters, G. Van Assche, and R. Van Keer. *MiniSHAKE*. IACR ePrint 2026/2363, October 7, 2026.
- `[Beu26]` W. Beullens. *Compressing UOV/MAYO Public Keys for Free*. IACR ePrint 2026/3081, November 27, 2026.
- `[KLS26]` S. Kim, B. Lee, and M. Son. *Shorter VOLE-in-the-Head-based Signatures from Vector Semi-Commitment* (`rVOLEitH`). ACM CCS 2026, pp. 4372–4386, DOI `10.1145/3830454.3846805`, IACR ePrint 2025/1077.
- `[LT26a]` P. Li and S. Tao. *Attacking UOV-based Signatures over Divided Power Algebras*. IACR ePrint 2026/2272, revised November 14, 2026.
- `[LT26b]` P. Li and S. Tao. *Extending the Schur-Macaulay Framework for UOV Attacks via Truncated Polynomial Algebras*. IACR ePrint 2026/2444, revised November 17, 2026.
- `[MR26]` S.-P. Merz and L. Ran. *Attacking UOV-based Signatures with Schur-Macaulay Matrices*. IACR ePrint 2026/2181, September 26, 2026.
- `[Ost26]` M. Ostuzzi. *Geometric Forgeries: Structural Cryptanalysis of MAYO*. IACR ePrint 2026/2247, September 30, 2026.
- `[Ran26]` L. Ran. *Wedges, Oil, and Vinegar: An Analysis of UOV in the Exterior Algebra*. EUROCRYPT 2026, pp. 363–388, 2026. IACR ePrint 2025/1143.
- `[Riv26]` M. Rivain. *AES-Based Grinding for MPC-in-the-Head Signatures*. IACR ePrint 2026/1625, August 7, 2026.
- `[SJM26]` S. Schlesinger, D. Jackson, and T. Meunier. *MOLE Architecture / Protocols / HTTP Transport* (`draft-jms-mole-*-01`). November 2, 2026.
- `[YSWW21]` K. Yang, P. Sarkar, C. Weng, and X. Wang. *QuickSilver: Efficient and Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any Field*. ACM CCS 2021, pp. 2986–3001, 2021. IACR ePrint 2021/076.
- `[ZP26]` T. Zhang and C. Patton. *VOLE-IHAT*. Editor's Internet-Draft, `Moderation-of-unLinkable-Endorsements/internet-drafts` (`df3f48e8`), December 10, 2026.
- `[ZPS26]` T. Zhang, C. Patton, and S. Schlesinger. *VOLE-ACT*. Editor's Internet-Draft, `Moderation-of-unLinkable-Endorsements/internet-drafts` (`df3f48e8`), December 10, 2026.
- `[ZPW+26]` Cloudflare Research (T. Zhang, C. Patton, B. Westerbaan, and T. Meunier), `cloudflareresearch/vole-mole` (`87af6871`; merged `PRs #8, #26, #56`; open `PRs #30, #67, #70`); S. Schlesinger, C. Patton, and T. Meunier, `Moderation-of-unLinkable-Endorsements/vole-mole-rs` (`21bf0670`; merged `PR #22`; open `PRs #4, #34`).
