# Halving Proof Sizes and Hardening VOLEitH Credentials in MOLE

*Field Note (December 2026) for Cloudflare Research and the MOLE working drafts.*

## Summary

Cloudflare's `vole-mole` stack builds post-quantum anonymous credentials (`VOLE-IHAT` and `VOLE-ACT`) from binary-field UOV signatures and QuickSilver proofs over `FAEST-EM-128`. Three practical bottlenecks govern deployment. Independent anchor keys grow `VOLE-IHAT` proving time and expanded map payload linearly in the anchor count, reaching `19.62 MiB` for 64 anchors and `78.45 MiB` for 256. Two-state Keccak witnesses inflate `VOLE-ACT` proofs to `17,383` bytes on `128f`. Inheriting unmodified `FAEST-EM-128` grinding at degree nine drops classical random-oracle soundness to `124.83` bits while late-2026 multivariate attacks narrow `ov-Ip`'s security margin.

We resolve all three in compiled, adversarially verified Rust and Node.js V8 WebAssembly without adding new cryptographic assumptions, keeping FAEST v3's proved 32-byte One-Tree BAVC leaves. With zero wire changes, factoring a shared $(P_1, P_2)$ block across anchors plus constant-time `Combination::combine_ct` and `wasm32 +simd128` arithmetic speeds up 64-anchor `VOLE-IHAT` `3.59x` prove / `4.72x` verify natively, `2.54x` / `1.74x` in V8 WebAssembly, and cuts expanded map payload `6.31x`. Layering compiled single-state degree-32 `Keccak-p[800, 12]`, specialized Karatsuba QuickSilver, mandatory Rivain Configuration 2 CipherPoW at `128.58` bits Theorem 1 soundness, `ov-Ip+2`, and MOLE-tuned $\tau \in \{11, 10, 9\}$ cuts `VOLE-ACT` proofs by 23.2% to 49.0% and `VOLE-IHAT` by 17.7% to 42.2%. Verification gets faster across all `128f` and `128s` v2 profiles, and separately compiled Beullens compression cuts single-key `ov-Ip+2` public keys by 7.11% while `wasm32 +simd128` accelerates V8 keygen `7.85x`.

---

## 1. Drop-In Speedups and Shared-Seed `AnchorSet` (Zero Wire Changes)

Before touching proof wire formats, two engineering and algebraic fixes eliminate most of the CPU and memory overhead in `vole-mole-rs` `[ZPW+26]`. Both keep proofs byte-for-byte identical to pinned upstream `21bf0670`.

### 1.1 Constant-Time `combine_ct`, `wasm32 +simd128`, and Lazy $\mathbb{F}_{2^{128}}$ Reduction

Profiling `vole-mole-rs` shows that per-monomial GF(128) modular reductions in UOV evaluation and scalar bytewise GF(256) loops dominate runtime. We replace portable schoolbook GF(128) multiplication with a 3-mul Karatsuba `Wide::mul` and 12-shift/12-XOR `Wide::reduce` (`src/voleith/gf128.rs`), accumulate each UOV row lazily in `Wide` (`60x` fewer reductions), and evaluate prover top coordinates via GF(256) SIMD `eval_row_tops` paired with constant-time `Combination::combine_ct` (`src/circuit/uov.rs`). Because `eval_row_tops` operates on secret preimage combinations, `combine_ct` traverses `self.l[0..M]` linearly via branchless `subtle::Choice` masking with zero secret-dependent table lookups, reserving the 180 KiB lookup table strictly for public `pk` bytes in `eval_row_macs`. We also add a register-only `wasm32 +simd128` `u8x16_swizzle` GF(256) backend (`src/uov/backend/wasm.rs`) computing nibble tables via `xtime`. On independent anchor keys in Node.js V8 WebAssembly, this speeds up `VOLE-IHAT` proving `1.46x` (`209.71 ms` to `143.62 ms`) and UOV key generation `7.78x` (`37.40 ms` to `4.81 ms`; Beullens keygen `7.85x`, `39.31 ms` to `5.01 ms`) while shrinking the `.wasm` module from `1,158.0 KiB` to `1,017.1 KiB`.

### 1.2 Factoring Shared $(P_1, P_2)$ Across `VOLE-IHAT` Anchors

An expanded UOV `ov-Ip` public key occupies `321,300` bytes: `274,725` bytes (`85.5%`) of $(P_1, P_2)$ expanded from a 16-byte public seed, plus `46,575` bytes of secret-dependent $P^{(3)}_u$. When all $N$ anchors in an epoch generate keys under one shared CRS/epoch `pk_seed`, `AnchorSet::from_shared_seed_p3s` stores a single expanded $(P_1, P_2)$ block plus $N$ per-anchor $P^{(3)}_u$ blocks. Expanded map payload (`P12 + N * P3`, excluding `32N` digests, container overhead, and benchmark-retained secret keys) drops `6.31x` at $N = 64$ (`19.62 MiB` to `3.11 MiB`; `6.29x` for `ov-Ip+2` against the unhardened `ov-Ip` baseline, or `6.50x` against matched `ov-Ip+2`) and `6.74x` at $N = 256$ (`78.45 MiB` to `11.64 MiB`), while cold-start anchor expansion runs `1.69x–1.73x` faster natively.

Inside QuickSilver, linearity factors the shared block out of the anchor sum:

$$\sum_{u=0}^{N-1} \chi_u(X)\bigl(L(P_{12}(s)) + L(P_{3,u}(s))\bigr) = \Bigl(\sum_{u=0}^{N-1} \chi_u(X)\Bigr)\cdot L(P_{12}(s)) + \sum_{u=0}^{N-1} \chi_u(X)\cdot L(P_{3,u}(s)).$$

Evaluating $L(P_{12}(s))$ once instead of $N$ times produces byte-for-byte identical proofs across $N \in \{1, 3, 63, 64, 65, 128, 129\}$ under both one-hot and degree-nine tree selectors. On Apple M2, 64-anchor `VOLE-IHAT` speeds up `3.59x` to prove and `4.72x` to verify natively (`4.62x` / `6.24x` at $N = 256$), and `2.54x` / `1.74x` in V8 WebAssembly SIMD128.

Sharing $(P_1, P_2)$ introduces no new assumption in the honest-seed multi-user game. After a standard XOF/PRG hybrid step (incurring the standard SHAKE-PRG distinguishing terms across independent 256-bit `sk_seed`s to replace derived $v \times o$ oil matrices with independent uniform $v \times o$ matrices $O_u$), a zero-total-variation-distance reduction embeds one single-key UOV challenge $(P_1, P_2, P_3^*)$ at a random anchor index $u^*$ and samples independent uniform $v \times o$ matrices $O_u$ for the other $N - 1$ anchors directly from public $(P_1, P_2)$, computing canonical upper-triangular $P^{(3)}_u$ by XORing paired off-diagonal entries of $-O_u^\top P_1 O_u - O_u^\top P_2$. Up to the XOF/PRG hybrid term, no cross-key attack in the honest-seed multi-user game beats single-key UOV by more than a factor of $N$. Combining shared-seed anchors with Beullens compression `[Beu26]` would require deriving each anchor's prescribed $P^{(3)}_u$ bytes from `H(pk_seed || anchor_id_u)` rather than bare `pk_seed` and remains `[Modeled]`.

---

## 2. Cutting Proof Sizes Up to 49.0% Without New Assumptions

Each witness byte in `vole-mole` expands to $\tau$ wire bytes (`17` on `128f`, `11` on `128s`), and two-state `Keccak-p[800, 12]` commitments account for 54.4% (`6,800 / 12,498 B` on multishow `VOLE-IHAT`; `54.6%` on C++ single-show unbound `12,447 B`) to 58.7% (`VOLE-ACT`) of upstream `128f` proof length. Stacking three proved wire-level upgrades cuts proofs by 17.7% to 49.0% using only the existing UOV, `Keccak-p[800, 12]`, and FAEST v3 primitives with unchanged 32-byte One-Tree BAVC leaves.

### 2.1 Degree-Nine Inner Gadgets (`VOLE-IHAT` Tree Selector and `VOLE-ACT` 8-Bit CLA)

Upstream `VOLE-IHAT` `[ZP26]` commits an eight-byte one-hot selector at degree three, and `VOLE-ACT` `[ZPS26]` commits 16 bytes of ripple carries across two 64-bit adders at degree two. Inside the existing degree-nine budget, a general binary-tree anchor selector (`0 B` for $N = 1$, `1 B` for $2 \le N \le 128$, and a degree-9 two-layer hybrid for $N > 128$, saving `7 B` at $N = 64$ and `30 B` at $N = 256$) and an eight-bit carry-lookahead adder (`16 -> 2` carry bytes with full 65-bit overflow checking) remove 119 bytes on `128f` `VOLE-IHAT` (`N = 64`) and 238 bytes on `128f` `VOLE-ACT` (and `510 B` on `N = 256` `VOLE-IHAT`). Both are compiled in C++23 and Rust and machine-checked in pure-stdlib Lean 4.

### 2.2 Compiled Single-State Degree-32 `Keccak-p[800, 12]` and Karatsuba QuickSilver

Splitting `Keccak-p[800, 12]` `[BDH+26]` into `{{5, 3}}` plus four final rounds commits only state `s8` (`100 B` instead of `200 B` per call), removing 300 witness bytes on `VOLE-ACT` and 200 bytes on `VOLE-IHAT` at QuickSilver degree $\max(2^5, 3^3, 2^4) = 32$. Supporting 35 CRT masks widens `gate_hashes` to `u64` and generalizes KOS hashing and mask PRG expansion in `src/voleith/{vole,kos}.rs`, while `Cargo.toml` enforces `keccak-1state-d32 = ["cipherpow"]` so degree-32 builds always enable `w + 6` grinding. By our Lean 4 conservation theorem (`mole_1state_keccak_crossover_p1`), single-state Keccak reduces proof bytes whenever $100 \cdot k_{\text{Keccak}} \cdot \tau > 1{,}265$ (`-3,835 B` on `128f` `VOLE-ACT`, `-2,135 B` on `128f` `VOLE-IHAT`); single-Keccak `issue_request` falls below that crossover at $\tau \le 11$, so deployments should apply `d = 32` selectively to multi-Keccak `spend`/`redeem` and keep `d = 9` on `issue`.

Naive schoolbook multiplication at degree 32 expands Keccak work `6.80x` (`1.58M` GF(128) muls) and overflows L1 cache with zero-initialized scratch arrays. Two optimizations in `src/voleith/qs.rs` remove most of that cost:
1. **Specialized zero-intermediate-reduction Karatsuba (`2x2` through `16x16`):** Cuts `16x16` polynomial multiplication from `256` to `81` field multiplications with fixed-size stack accumulation and one final reduction per coefficient.
2. **Public-structure flush skipping (`Hashers::flush`):** Tracks statically active polynomial degrees so degree-2 bit constraints skip flushing 30 of 32 streams (`93.75%`).

In Node.js V8 WebAssembly SIMD128, compiled degree-32 `mole-v2-fast` adds `28.09 ms` (`+26.8%`) to `VOLE-ACT` proving (`132.97 ms` vs `104.88 ms`) while making `VOLE-ACT` verification `1.31x` faster (`60.50 ms` vs `79.53 ms`) and `VOLE-IHAT` proving `1.94x` faster (`108.03 ms` vs `209.71 ms`).

### 2.3 MOLE-Tuned $\tau \in \{10, 9\}$, Wire Versioning, and Experimental `rVOLEitH`

On top of `128f` ($\tau = 17$) and `128s` ($\tau = 11$), we generated MOLE-tuned CRT-VOLE parameter sets `em128mole10` ($\tau = 10, \Delta = 120, k = 12, T_{\text{open}} = 104$) and `em128mole9` ($\tau = 9, \Delta = 122, 5 \times 14 + 4 \times 13, T_{\text{open}} = 108$) using FAEST v3's exhaustive basis-pair generator, and added `wire_profile_version()` in `src/lib.rs` so every non-default wire profile receives a unique `VERSION` byte (`100..=242`) while keeping upstream defaults at `0`/`1`. Retaining proved 32-byte One-Tree BAVC leaves, the proved v2 stack trims `VOLE-ACT` from `17,383 B` down to **`13,344 B`** (`-23.2%`, `mole-v2-fast`), **`9,910 B`** (`-42.9%`, `mole-v2-compact`), **`9,359 B`** (`-46.1%`, `tau = 10`), and **`8,856 B`** (`-49.0%`, `mole-v2-ultra`), and trims `VOLE-IHAT` (`N = 64`) from `12,498 B` down to **`10,278 B`** (`-17.7%`), **`7,912 B`** (`-36.6%`), **`7,539 B`** (`-39.6%`), and **`7,214 B`** (`-42.2%`).

Separately, an opt-in experimental feature (`rvoleith`, excluded from all proved `mole-v2-*` release presets) implements 16-byte leaf semi-commitments with per-leaf domain-separated tweaks (`leaf_pos(vec, leaf) >= first_leaf`) and a 32-byte root commitment, inspired by Kim, Lee, and Son (`ePrint 2025/1077`, ACM CCS 2026 `[KLS26]`). Because `[KLS26]` (§§4.3–4.5) proves `rVOLEitH` for a GGM forest and explicitly leaves combining Vector Semi-Commitments with One-Tree BAVC as future work, `rvoleith` is reported strictly as an unproved experimental comparison (`-176` to `-272 B` extra savings: `13,072 B` fast and `9,734 B` compact `VOLE-ACT`).

---

## 3. Restoring Grinding Security with Rivain CipherPoW

Compressing the inner circuits preserves the `FAEST-EM-128` proof envelope and parameter structure while modifying witness wire layouts; however, inheriting `FAEST-EM-128`'s grinding at degree nine creates a security gap. One-Tree BAVC `[BBM+24]` acceptance $p_2$ collapses toward one once three challenge indices are fixed, with empirical $p_2(3) = 0.9987$ on `128f` and `1.0000` on `128s`. Grinding therefore credits zero entropy to $p_2$ and leaves $\Delta_{\text{bits}} + w = 128$. Planting nine clustered Vieta roots lowers classical random-oracle soundness to 124.83 bits, leaving only 0.83 bits of AES-equivalent margin with SHAKE128 `[BBB+25, BBB+26]` (and zero margin at degree 16 or negative margin at degree 32).

Moving grinding to AES-128 `[Riv26]` avoids three traps when implemented carefully. First, `faest-arch-opt` couples `delta_bits_v = 128 - W_GRIND`, so raising `W_GRIND` alone shrinks tree entropy without adding security. Second, raw invertible `AES_k(ctr || 0^96)` admits a known-key `AES^{-1}` attack costing $2^{96.00}$ `AES^{-1}` calls ($2^{97.47}$ AES-eq). Third, Rivain's Theorem 1 (`ePrint 2026/1625`, Section 5.2, Figure 2, Configuration 2) demands strict domain separation from surrounding proof-side AES calls. It also requires distinct key-selector bits on the two grinding keys and hashing **both ciphertexts** `c0 || c1` into $H_1$.

Our C++23 patch in `src/voleith.hpp` (and Rust port in `src/voleith/mod.rs`) implements Configuration 2 cleanly with zero changes to `faest-arch-opt`:

1. **Disjoint plaintext domain bit:** In `faest-arch-opt`, every VOLEitH PRG, BAVC tree, and AES-CTR leaf-hash call builds plaintexts via `iv.add32(set_low_high32(cnt, twk))`, which performs four independent 32-bit lane additions and never modifies lane 1 (`bytes 4..7`). Clearing bit 0 of byte 4 of `iv` in `voleith_vole_gen` and `voleith_vole_reconstruct` guarantees plaintext selector bit `0` on every proof-side PRG AES call, while CipherPoW sets byte 4 bit 0 to `1` on both grinding branches.
2. **Key-selector bits ($\kappa = 127$) and plaintext prefixes ($\theta = 95, \ell = 32$):** $H_0(\text{dom}_0 \| h_2)$ derives $(k_0, k_1, p_0, p_1)$, setting `k0[0] &= 0xFE`, `k1[0] |= 0x01`, `p0[4] |= 0x01`, `p1[4] |= 0x01`, and placing the 32-bit little-endian counter `ctr` in bytes `0..3`.
3. **Two-call check and full ciphertext binding:** Each counter evaluates $c_0 = \mathrm{AES}_{k_0}(p_0)$, $c_1 = \mathrm{AES}_{k_1}(p_1)$, and tests the lowest $w - 1$ bits of $c_0 \oplus c_1$ (`11` zero bits for `128f` at `w = 12`, `10` for `128s` at `w = 11`, `13`/`12` at `d = 32`). Winning counters derive `chall3` via $H_1(\text{dom}_1 \| h_2 \| \text{ctr}_{\text{le}} \| c_0 \| c_1)$ (`SHAKE128`), mask to `DELTA_BITS`, and abort without wrapping if `ctr` exhausts $2^{32}$.

```c
// Schematic pseudocode of src/voleith.hpp (Rivain ePrint 2026/1625, Fig. 2 & Sec. 5.2 Config 2).
// Precondition: VOLEitH iv clears bit 0 of byte 4 (iv[4] &= 0xFE) in vole_gen and vole_reconstruct.
static void rivain_derive_keys_prefixes(const uint8_t h2_digest[32],
                                        uint8_t k0[16], uint8_t k1[16],
                                        uint8_t p0[16], uint8_t p1[16]) {
  uint8_t buf[64];
  shake128_dom(buf, sizeof(buf), "MOLE-Rivain-CipherPoW-H0", h2_digest, 32);
  buf[0]  &= 0xFE; buf[16] |= 0x01;                   // key-selector bits (kappa = 127): k0||0, k1||1
  memcpy(k0, buf, 16);      memcpy(k1, buf + 16, 16);
  memcpy(p0, buf + 32, 16); memcpy(p1, buf + 48, 16);
  memset(p0, 0, 4); p0[4] |= 0x01;                    // ctr in bytes 0..3; plaintext selector bit 1
  memset(p1, 0, 4); p1[4] |= 0x01;                    // disjoint from VOLEitH PRG/BAVC iv (bit 0 = 0)
}

static int rivain_grind_or_verify_step(const aes_rk* rk0, const aes_rk* rk1,
                                       uint8_t p0[16], uint8_t p1[16],
                                       uint32_t ctr, uint32_t zmask,
                                       const uint8_t h2_digest[32], uint8_t delta_out[16],
                                       uint8_t top_byte_mask) {
  store_le32(p0, ctr); store_le32(p1, ctr);
  uint8_t c0[16], c1[16];
  aes128_ecb_block(rk0, c0, p0); aes128_ecb_block(rk1, c1, p1);
  if ((((uint32_t)(c0[0] ^ c1[0]) | ((uint32_t)(c0[1] ^ c1[1]) << 8)) & zmask) != 0) return 0;
  shake128_h1_delta(delta_out, "MOLE-Rivain-CipherPoW-H1", h2_digest, ctr, c0, c1); // hashes c0 || c1
  delta_out[15] &= top_byte_mask;                     // truncate to active DELTA_BITS
  return 1;
}
```

Evaluating Rivain's full Theorem 1 at $\kappa = 127, \theta = 95, \ell = 32$ and balanced query budgets $(Q_E, Q_{H_0}, Q_{H_1}) = (2^{127}, 2^{124}, 2^{127})$ gives 128.41 bits (floored outward) at `d = 9, w + 4` with zero wire overhead. Collision terms and $p_{\mu+1}$ add under $10^{-4}$ bits, so the leading `4/3` factor (`-0.415` bits) governs the bound; at degree 32, `w + 5` reaches only 127.58 bits and `w + 6` is needed for 128.58 bits.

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

*Table 1. Planted-root grinding audit (all lower bounds floored outward to 2 decimals; `CipherPoW` evaluates Rivain Theorem 1 at $\kappa = 127, \theta = 95, \ell = 32$). Compiled `mole-v2-*` builds keep unchanged `T_open` (`105`/`103`/`104`/`108`). Grover columns are heuristic query/call estimates, not a QROM proof; for naive single-AES, they report inversion search over `h2`.*

---

## 4. Compiled Native Rust, C++23, and V8 WebAssembly Benchmarks

We benchmarked the full stack across C++23 (`cloudflareresearch/vole-mole` `87af6871`, v1 degree-9 baseline on `ov-Ip`) and pure Rust (`vole-mole-rs` `21bf0670`, v2 full stack targeting native `aarch64` and compiled `wasm32-unknown-unknown` in Node.js `v24.18.0` V8). All 16 native Rust variants ran interleaved against pristine unpatched `21bf0670` (`QOS_CLASS_USER_INTERACTIVE` + `CLOCK_THREAD_CPUTIME_ID`, with `macos_lowpowermode = 1` recorded in JSON).

| C++23 Build (`87af6871`, `ov-Ip`, `N = 64`) | `IHAT` Req (B) | `Unbound` Proof (B) | `ACT` Req (B) | `IHAT` Prove Med (IQR) | Paired `IHAT` | `IHAT` Verify Med | `ACT` Prove Med (IQR) | Paired `ACT` | `ACT` `spend_resp` Med |
| :--- | ---: | ---: | ---: | :--- | ---: | ---: | :--- | ---: | ---: |
| `baseline` (`128f`, SHAKE `w=8`) | 8,775 | 12,423 | 17,383 | 18.97 ms (2.08) | 0.00% | 16.17 ms | 3.73 ms (0.43) | 0.00% | 2.02 ms |
| `gadgets_shake` (`128f`, SHAKE `w=8`) | **8,656** (-119) | **12,304** (-119) | **17,145** (-238) | 19.17 ms (1.11) | +0.77% | 16.18 ms | 3.66 ms (0.46) | -3.49% | 2.04 ms |
| **`gadgets_rivain12` (`128f`, Config 2 `w=12`)** | **8,656** (-119) | **12,304** (-119) | **17,145** (-238) | **18.77 ms** (0.23) | **-1.29%** | **16.13 ms** | **3.52 ms** (0.19) | **-5.64%** | **2.03 ms** |
| `gadgets_128s_shake` (`128s`, SHAKE `w=7`) | **6,416** (-77) | **8,768** (-77) | **11,923** (-154) | 24.20 ms (1.41) | 0.00% | 20.77 ms | 10.61 ms (1.63) | 0.00% | 8.08 ms |
| **`gadgets_128s_rivain11` (`128s`, Config 2 `w=11`)** | **6,416** (-77) | **8,768** (-77) | **11,923** (-154) | **23.84 ms** (0.89) | **-1.23%** | **20.77 ms** | **9.89 ms** (0.75) | **-5.79%** | **8.18 ms** |

*Table 2a. Measured C++23 Apple M2 benchmarks on `vole-mole` (`87af6871`, 75 samples/variant, rounded outward to 0.01 ms; `128s` paired `%` compares against `gadgets_128s_shake`). All 60 upstream test binaries across four build modes (783 cases) and all four C++23 malicious-prover adversarial suites (`cpp_patch/test_adversarial.cpp`) passed with zero failures.*

| Rust / V8 WASM Build (`21bf0670`, multishow `IHAT`) | $N$ | Map Payload | `IHAT` / `ACT` Req (B) | Native `IHAT` P / V (vs Up) | Native `ACT` P / V (vs Up) | V8 WASM `IHAT` P / V (vs Up) | V8 WASM `ACT` P / V (vs Up) |
| :--- | ---: | ---: | ---: | :--- | :--- | :--- | :--- |
| `upstream_128f_pristine` (unpatched) | 64 | 19.62 MiB | 12,498 / 17,383 | 16.50 / 14.46 ms (1.00x) | 2.36 / 1.59 ms (1.00x) | 209.71 / 118.37 ms (1.00x) | 104.88 / 79.53 ms (1.00x) |
| `upstream_128f_pristine_n256` (unpatched) | 256 | 78.45 MiB | 12,906 / 17,383 | 60.97 / 54.80 ms (1.00x) | 2.45 / 1.62 ms (1.00x) | 630.44 / 311.82 ms (1.00x) | 104.75 / 79.79 ms (1.00x) |
| `v2_0wire_indep_128f` (Win #1 + `combine_ct`) | 64 | 19.62 MiB | 12,498 / 17,383 | 17.71 / 13.94 ms (0.93/1.03x) | 2.36 / 1.59 ms (0.99/1.00x) | 143.62 / 114.88 ms (1.46/1.03x) | 98.65 / 82.25 ms (1.06/0.96x) |
| **`v2_0wire_shared_128f` (0-wire + shared)** | **64** | **3.11 MiB** | **12,498 / 17,383** | **4.59 / 3.06 ms (3.59/4.72x)** | **2.37 / 1.58 ms (0.99/1.00x)** | **82.43 / 67.93 ms (2.54/1.74x)** | **98.72 / 82.43 ms (1.06/0.96x)** |
| `128s_baseline_ov_ip` (`em128s`, indep.) | 64 | 19.62 MiB | 8,902 / 12,077 | 21.47 / 17.33 ms (0.76/0.83x) | 6.66 / 5.75 ms (0.35/0.27x) | 646.52 / 540.28 ms (0.32/0.21x) | 672.68 / 646.61 ms (0.15/0.12x) |
| **`v2_fast_128f` (`mole-v2-fast`, proved 32B)** | **64** | **3.12 MiB** | **10,278 / 13,344** | **6.55 / 2.93 ms (2.51/4.94x)** | **5.38 / 1.37 ms (0.43/1.16x)** | **108.03 / 55.02 ms (1.94/2.15x)** | **132.97 / 60.50 ms (0.78/1.31x)** |
| **`v2_fast_128f_n256` (`mole-v2-fast`, proved 32B)** | **256** | **11.65 MiB** | **10,295 / 13,344** | **15.05 / 8.69 ms (4.05/6.30x)** | **5.57 / 1.39 ms (0.43/1.16x)** | **144.63 / 82.29 ms (4.35/3.78x)** | **130.79 / 60.54 ms (0.80/1.31x)** |
| **`v2_compact_128s` (`mole-v2-compact`, proved 32B)** | **64** | **3.12 MiB** | **7,912 / 9,910** | **10.00 / 5.77 ms (1.65/2.50x)** | **9.00 / 4.74 ms (0.26/0.33x)** | **470.13 / 396.32 ms (0.44/0.29x)** | **600.52 / 513.94 ms (0.17/0.15x)** |
| `v2_mole10` (`tau = 10` v2, proved 32B) | 64 | 3.12 MiB | 7,539 / 9,359 | 12.38 / 8.26 ms (1.33/1.75x) | 11.82 / 7.83 ms (0.19/0.20x) | 792.51 / 709.63 ms (0.26/0.16x) | 1,039.45 / 932.76 ms (0.10/0.08x) |
| **`v2_ultra_tau9` (`mole-v2-ultra`, proved 32B)** | **64** | **3.12 MiB** | **7,214 / 8,856** | **22.83 / 18.89 ms (0.72/0.76x)** | **23.88 / 19.98 ms (0.09/0.07x)** | **2,121.35 / 2,059.67 ms (0.09/0.05x)** | **2,672.41 / 2,592.16 ms (0.03/0.03x)** |
| `v2_fast_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 10,006 / 13,072 | 6.50 / 2.87 ms (2.54/5.03x) | 5.22 / 1.31 ms (0.45/1.21x) | 105.90 / 53.99 ms (1.98/2.19x) | 130.05 / 59.19 ms (0.80/1.34x) |
| `v2_compact_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 7,736 / 9,734 | 9.28 / 5.31 ms (1.77/2.72x) | 8.48 / 4.30 ms (0.27/0.36x) | 456.24 / 384.51 ms (0.45/0.30x) | 597.73 / 504.50 ms (0.17/0.15x) |

*Table 2b. Measured native Rust (`rustc 1.99.0` LTO, `macos_lowpowermode = 1` logged) and real `wasm32-unknown-unknown` V8 (`Node v24.18.0`, `+simd128` on v2 rows) benchmarks against pristine upstream `21bf0670` (timings and payloads ceiled outward to 0.01, speedups floored outward to 0.01x). Thirteen native Rust feature matrices (`-D warnings`, `964` passed, `0` failed, `13` ignored `uov_bench`, zero warnings, `rust_tests_and_adv.json`) and four compiled V8 WASM adversarial modules (`default_128f`, `hardened_128f`, proved 32B `mole_v2_fast_simd`, experimental 16B `mole_v2_compact_rvoleith_exp_simd`) passed 100% of attacks, auditing `1,190,104` live PRG/BAVC AES calls and `904,129` CipherPoW calls with zero domain-separation violations.*

Three practical deployment profiles follow directly from Table 2b:
1. **Zero-wire drop-in (`v2_0wire_shared_128f`):** Preserves byte-identical wire proofs while capturing the full shared-seed anchor speedup and `6.31x` map-payload reduction across native and V8 WebAssembly.
2. **Browser-ready proved v2 (`mole-v2-fast` and `mole-v2-compact`):** `mole-v2-fast` delivers sub-133 ms V8 proving at 64 anchors (`145 ms` at 256 anchors) alongside faster verification at both anchor counts. `mole-v2-compact` drops `VOLE-ACT` below 10 KB while beating scalar `128s` across all four V8 WebAssembly operations (`1.37x` / `1.36x` on `IHAT`, `1.12x` / `1.25x` on `ACT`) even with proved 32-byte One-Tree leaves.
3. **Native and mobile ultra-compact (`mole-v2-ultra`, $\tau = 9$):** Cuts `VOLE-ACT` by 49.0% natively in ~23–24 ms, whereas its multi-second V8 WebAssembly latency reserves it for native or mobile clients.

---

## 5. Binary UOV Margins, Beullens Compression, and Scope

Turning from the proof system to the underlying UOV signature, late-2026 multivariate cryptanalysis after NIST Round 3 `[Ala+26, BCD+26, BCC+26]` separates binary UOV from MAYO. Ostuzzi's polar-form forgery `[Ost26]` trims `MAYO1` by six bits and pushes `MAYO2` below Category 1 while leaving single-block UOV untouched. Applying Merz and Ran's Schur-Macaulay estimator `[MR26, Ran26]` to Round 3 `ov-Ip` ($v = 74, o = m = 45$) places `SM+Int` at 143.9 bit-ops, leaving a thin margin before divided-power refinements `[LT26a, LT26b]`.

Adding two or four vinegar variables (`ov-Ip+2` at $v = 76$ or `ov-Ip+4` at $v = 78$) raises conditional Schur-Macaulay estimates substantially without growing the standard compressed public key (`46,591 B`), adding only 34 bytes per +2 vinegar on `128f` (22 bytes on `128s`). Independently, Beullens' November 2026 compression `[Beu26]` prescribes $m + (o - 2)v$ bytes of $P^{(3)}$ from the public seed at zero signing or verification slowdown. Our separately compiled single-key SIMD implementation (`src/uov/beullens.rs`, constant-time field arithmetic and Gaussian elimination per attempt with variable-time rejection sampling on singular matrices) cuts `pkc` by at least 6.92% on `ov-Ip` (`43,364 B`), 7.11% on `ov-Ip+2` (`43,278 B`), and 7.29% on `ov-Ip+4` (`43,192 B`), costing `1.17x–1.18x` standard keygen natively (`0.85–0.91 ms`, expand `0.15 ms`) and `1.05x` in V8 WebAssembly SIMD128 (`5.01 ms` keygen, `2.28 ms` expand).

| MOLE Architecture | Standard `pkc` (`[Beu26]` single-key) | Cond. `SM` / `SM+Int` (b) | `VOLE-IHAT` (`128f/s/tau=9`) | `VOLE-ACT` (`128f/s/tau=9`) | Verdict |
| :--- | ---: | :--- | ---: | ---: | :--- |
| Baseline `vole-mole-rs` (multishow `ov-Ip`, `d=9`) | 46,591 (43,364) B | 153.0 / 143.9* | 12,498 / 8,902 / N/A B | 17,383 / 12,077 / N/A B | Thin R3 margin; `124.83 b` RO; `19.62 MiB` payload |
| **Compiled v2 drop-in (0-wire + shared-seed)** | **46,591 B** (std) | **153.0 / 143.9*** | **12,498 / 8,902 / N/A B** | **17,383 / 12,077 / N/A B** | **Byte-identical; `3.59x` nat / `2.54x` V8; `6.31x` payload** |
| **Compiled v2 proved `fast`/`compact`/`ultra` (`ov-Ip+2`)** | **46,591 B** (std) | **159.6 / 180.7** | **10,278 / 7,912 / 7,214 B** | **13,344 / 9,910 / 8,856 B** | **`-23.2%` to `-49.0%` ACT; `128.58 b` Thm. 1; `3.12 MiB`** |
| Experimental `rvoleith` (`128f`/`128s`, 16B leaves) | 46,591 B (std) | 159.6 / 180.7 | 10,006 / 7,736 / N/A B | 13,072 / 9,734 / N/A B | `[Exp.]` unproved on One-Tree BAVC (pending VSC proof) |
| Portable `d=9` bound `IHAT` (`ov-Ip+2`, Config 2) | 46,591 (43,278) B | 159.6 / 180.7 | 8,690 / 6,438 / N/A B `[Modeled]` | 17,179 / 11,945 / N/A B | Minimal wire diff; `128.41 b` Thm. 1 |
| UOV R3 `ov-Is` ($\mathbb{F}_{16}$) + `d=9` | 66,576 (63,568) B | 181.1 / 158.1 | 7,993 / 5,987 / N/A B | 16,482 / 11,494 / N/A B | `[Modeled]` `+20 KB` `pkc`; larger than v2 `ov-Ip+2` |
| `MAYO2-hard` (synth., `230 B`) + `d=9` | 3,586 (N/A) B | 163.4 / N/A | 10,543 / 7,637 / N/A B | 19,032 / 13,144 / N/A B | `[Modeled]` exceeds Lemma 4.6 threshold; `[Ost26]` uncomputed |

*Table 3. MOLE presentation-proof Pareto frontier comparing compiled multishow `vole-mole-rs` v2 builds (`rust_patch/`, `N = 64`, proved 32-byte One-Tree leaves, ordinary `46,591 B` `pkc` on shared-seed anchors; `v2_mole10` sits at `7,539 B` IHAT / `9,359 B` ACT) alongside experimental `rvoleith`, single-show bound `d=9`, and `[Modeled]` alternatives. Beullens `43,278 B` applies to separately compiled single-key / independent-seed UOV keys (combined shared-seed plus per-anchor Beullens remains `[Modeled]`). Note `*`: applies `[MR26]`'s estimator to R3 `ov-Ip` (floored outward); full cryptanalytic verification of `ov-Ip+2/+4` across divided-power Hilbert series, full-partition SM, MinRank, XL, and one-more-UOV remains needed before locking UOV parameters.*

### Scope, Security Boundaries, and Artifacts

- **Compiled vs. modeled scope:** C++23 (`cpp_patch/` against `87af6871`) compiles `ov-Ip` on `128f/s` with degree-9 gadgets and Configuration 2 (60 upstream test binaries + 4 adversarial suites passed). Pure Rust (`rust_patch/` against `21bf0670`, patch SHA-256 `68eff869...`) compiles the full proved v2 stack (`ov-Ip/+2/+4`, `128f/128s/tau=10/tau=9`, zero-wire arithmetic + `combine_ct` + `wasm32 +simd128`, shared-seed `AnchorSet`, single-state `d=32` Keccak + Karatsuba QS, mandatory Configuration 2 `w+6`, domain-separated profile versions, and single-key Beullens compression) plus experimental `rvoleith` across 13 native Cargo matrices (`964` passed, `0` failed, `13` ignored `uov_bench`, 0 warnings under `-D warnings`) and 4 compiled Node.js V8 WebAssembly adversarial audit modules. Single-show bound-IHAT with `ov-Ip+2/+4`, `128s` `ov-Ip+4`, combined shared-seed plus per-anchor Beullens compression, tight-$T$, AG-CRT, `ov-Is`, MAYO, QR-UOV, and Merkle accumulators remain `[Modeled]`.
- **Security model boundaries:** The grinding audit isolates the planted-root event (`chal2` UOV folding in upstream `PR #26` is excluded). Live AES instrumentation verified zero plaintext or key-selector violations across `1,190,104` PRG/BAVC AES calls and `904,129` CipherPoW calls in V8 WebAssembly. Under FAEST v3 Lemma 4.6 `[BBB+26]`, the stated sufficient condition $\ell' \le 4{,}096$ bits corresponds to `511` whole witness bytes at degree nine, and the general factor $1 + (\ell' - 1)^5 / 2^{64}$ stays at most two through $\ell' \le 7{,}132$ bits; single-state `d=32` `VOLE-ACT` shrinks the witness to `535 B` (`ov-Ip+2`), keeping $\ell' = 4{,}311$ bits (factor `1.081`, well below error-doubling).
- **Public repository and artifacts:** Published at [grittygrease/mole-voleith-uov-analysis](https://github.com/grittygrease/mole-voleith-uov-analysis) with compare-only GitHub PR previews for [vole-mole-rs](https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs/compare/21bf06705c68421987b7180bbfcd6e8ddb9d69bb...grittygrease:vole-mole-rs:mole-v2-full) and [vole-mole](https://github.com/cloudflareresearch/vole-mole/compare/87af6871f49d29f9613ee893485c50566ca7d620...grittygrease:vole-mole:mole-gadgets-cipherpow), alongside `rust_patch/`, `cpp_patch/`, `python/run_all.py`, and pure-stdlib Lean `4.28.0` proofs in `lean/MoleAnalysis.lean`.

## References

- `[Ala+26]` G. Alagic et al. *Status Report on the Second Round of the Additional Digital Signature Schemes*. NIST IR 8610, May 14, 2026.
- `[BBB+25]` C. Baum et al. *Shorter, Tighter, FAESTer* (FAEST v2). CRYPTO 2025, pp. 124–156, 2025. IACR ePrint 2026/164, February 4, 2026.
- `[BBB+26]` C. Baum et al. *FAEST v3: Algorithm Specifications (Version 3.0)* and `faest-arch-opt`. NIST R3 Submission, September 1, 2026.
- `[BBM+24]` C. Baum et al. *One Tree to Rule Them All: Optimizing GGM Trees and OWFs for Post-Quantum Signatures*. ASIACRYPT 2024, pp. 463–493, 2024. IACR ePrint 2024/490.
- `[BBM+26]` C. Baum, M. Beckmann, W. Beullens, S. Mukherjee, and C. Rechberger. *Concretely Efficient Blind Signatures Based on VOLE-in-the-Head Proofs and the MAYO Trapdoor* (PoMFRIT). IACR ePrint 2026/109, January 25, 2026.
- `[BCC+26]` W. Beullens, F. Campos, S. Celi, B. Hess, and M. J. Kannwischer. *MAYO: Practical Post-Quantum Signatures from Oil-and-Vinegar Maps*. NIST R3 Submission, August 31, 2026.
- `[BCD+26]` W. Beullens et al. *UOV: Unbalanced Oil and Vinegar (Version 3.0)*. NIST R3 Submission, August 30, 2026.
- `[BDH+26]` G. Bertoni, J. Daemen, S. Hoffert, S. Mella, M. Peeters, G. Van Assche, and R. Van Keer. *MiniSHAKE*. IACR ePrint 2026/2363, October 7, 2026.
- `[Beu26]` W. Beullens. *Compressing UOV/MAYO Public Keys for Free*. IACR ePrint 2026/3081, November 27, 2026.
- `[CC88]` D. V. Chudnovsky and G. V. Chudnovsky. *Algebraic complexities and algebraic curves over finite fields*. Journal of Complexity, 4(4):285–316, 1988.
- `[KLS26]` S. Kim, B. Lee, and M. Son. *Shorter VOLE-in-the-Head-based Signatures from Vector Semi-Commitment* (`rVOLEitH`). ACM CCS 2026, pp. 4372–4386, DOI `10.1145/3830454.3846805`, IACR ePrint 2025/1077.
- `[LT26a]` P. Li and S. Tao. *Attacking UOV-based Signatures over Divided Power Algebras*. IACR ePrint 2026/2272, revised November 14, 2026.
- `[LT26b]` P. Li and S. Tao. *Extending the Schur-Macaulay Framework for UOV Attacks via Truncated Polynomial Algebras*. IACR ePrint 2026/2444, revised November 17, 2026.
- `[MR26]` S.-P. Merz and L. Ran. *Attacking UOV-based Signatures with Schur-Macaulay Matrices*. IACR ePrint 2026/2181, September 26, 2026.
- `[Ost26]` M. Ostuzzi. *Geometric Forgeries: Structural Cryptanalysis of MAYO*. IACR ePrint 2026/2247, September 30, 2026.
- `[Ran12]` H. Randriambololona. *Bilinear complexity of algebras and the Chudnovsky–Chudnovsky interpolation method*. Journal of Complexity, 28(4):489–517, August 2012.
- `[Ran26]` L. Ran. *Wedges, Oil, and Vinegar: An Analysis of UOV in the Exterior Algebra*. EUROCRYPT 2026, pp. 363–388, 2026. IACR ePrint 2025/1143.
- `[Riv26]` M. Rivain. *AES-Based Grinding for MPC-in-the-Head Signatures*. IACR ePrint 2026/1625, August 7, 2026.
- `[SJM26]` S. Schlesinger, D. Jackson, and T. Meunier. *MOLE Architecture / Protocols / HTTP Transport* (`draft-jms-mole-*-01`). November 2, 2026.
- `[SLM+26]` S. Schlesinger, W. Ladd, and D. I. Mohan, *EC-IHAT* (`draft-ladd-mole-ec-ihat-00`); S. Schlesinger, J. Katz, and A. Faz-Hernandez, *EC-ACT* (`draft-schlesinger-mole-ec-act-00`), November 2, 2026.
- `[YSWW21]` K. Yang, P. Sarkar, C. Weng, and X. Wang. *QuickSilver: Efficient and Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any Field*. ACM CCS 2021, pp. 2986–3001, 2021. IACR ePrint 2021/076.
- `[ZP26]` T. Zhang and C. Patton. *VOLE-IHAT*. Editor's Internet-Draft, `Moderation-of-unLinkable-Endorsements/internet-drafts` (`df3f48e8`), December 10, 2026.
- `[ZPS26]` T. Zhang, C. Patton, and S. Schlesinger. *VOLE-ACT*. Editor's Internet-Draft, `Moderation-of-unLinkable-Endorsements/internet-drafts` (`df3f48e8`), December 10, 2026.
- `[ZPW+26]` Cloudflare Research (T. Zhang, C. Patton, B. Westerbaan, and T. Meunier), `cloudflareresearch/vole-mole` (`87af6871`; merged `PRs #8, #26, #56`; open `PRs #30, #67, #70`); S. Schlesinger, C. Patton, and T. Meunier, `Moderation-of-unLinkable-Endorsements/vole-mole-rs` (`21bf0670`; merged `PR #22`; open `PRs #4, #34`).
