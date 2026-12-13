# VOLE-in-the-Head Proofs and Multivariate Trapdoors in MOLE

## Abstract

Post-quantum anonymous credentials in IETF MOLE pair binary-field UOV signatures with QuickSilver proofs over FAEST v3. Auditing `vole-mole` at `87af6871`, `vole-mole-rs` at `21bf0670`, and the December 2026 `VOLE-IHAT` and `VOLE-ACT` drafts at `df3f48e8` reproduces twelve published wire sizes plus two derived `128s` unbound totals to the byte. Three bottlenecks limit the baseline. Unmodified `FAEST-EM-128` grinding drops classical random-oracle soundness to 124.83 bits at degree nine. Independent anchor keys force `O(N)` UOV map evaluations and expanded payloads reaching `19.62 MiB` at $N = 64$ and `78.45 MiB` at $N = 256$. Two-state Keccak commitments dominate wire size, inflating `VOLE-ACT` to `17,383 B`.

We resolve all three in compiled, adversarially verified Rust and Node.js V8 WebAssembly without new cryptographic assumptions, keeping FAEST v3's proved 32-byte One-Tree BAVC leaves. With zero wire changes, factoring a shared $(P_1, P_2)$ across anchors plus constant-time `Combination::combine_ct` and `wasm32 +simd128` arithmetic speeds up 64-anchor `VOLE-IHAT` `3.59x` prove and `4.72x` verify natively, `2.54x` and `1.74x` in V8 WASM, and cuts expanded map payload `6.31x`. Combining single-state degree-32 `Keccak-p[800, 12]`, Karatsuba QuickSilver, mandatory Rivain Configuration 2 CipherPoW at `128.58` bits Theorem 1 soundness, `ov-Ip+2`, and MOLE-tuned $\tau \in \{11, 10, 9\}$ cuts `VOLE-ACT` proofs by 23.2% to 49.0% and `VOLE-IHAT` by 17.7% to 42.2%. Verification accelerates across all `128f` and `128s` v2 profiles, while $\tau = 9$ trades latency for minimum size. Separately compiled Beullens compression cuts single-key `ov-Ip+2` `pkc` by 7.11% to 43,278 bytes, with `wasm32 +simd128` accelerating V8 keygen `7.85x`.

---

## 1. Audit of `vole-mole` and the December 2026 MOLE Drafts

Moderation of unLinkable Endorsements (MOLE) separates client vouching by an Anchor from rate-limiting by a Moderator. The architecture spans five November 2026 IETF drafts [3] and two post-quantum Editor's Drafts, `VOLE-IHAT` [1] and `VOLE-ACT` [2], pinned at commit `df3f48e8`. The C++23 reference repository `cloudflareresearch/vole-mole` (`87af6871`) [4] implements PoMFRIT blind signatures [6], bound and unbound `VOLE-IHAT`, and stateful `VOLE-ACT` tokens. Open, unmerged pull requests (`PR #70`, `PR #67`, `PR #30`) target WASM arithmetic, aarch64 GGM caching, and PRG-based witness compression. The Rust port `vole-mole-rs` (`21bf0670`) [4] merged separate CRT labels, multishow `VOLE-IHAT`, per-spend `ChallengeDigest` binding, and removed the fixed 64-anchor cap, while `PRs #4` and `#34` remain open.

Every protocol in `vole-mole` combines three pinned components verified in source headers and build manifests:

1. **Issuer signature (`UOV` R3 `ov-Ip-pkc`):** Instantiated from `pqov/pqov` (`fac2ec1f`, UOV v3.0 [8]) over $\mathbb{F}_{256}$ with $v = 74$ vinegar variables and $o = m = 45$ oil equations. The compressed public key (`pkc`) occupies $16 + m \cdot o(o+1)/2 = 46{,}591$ bytes, whereas the expanded map occupies $321{,}300$ bytes. The issuer sends a salt-free 119-byte preimage $s$ satisfying $P(s) = t$. This design relies on one-more-UOV security as documented in Section 6 (Security Considerations) of `draft-authors-mole-vole-ihat` [1].
2. **Commitment primitive (`Keccak-p[800, 12]` / MiniSHAKE):** Following MiniSHAKE [7], every `Com()`, `Tag()`, and `Derive()` evaluation invokes one 100-byte permutation with at least 128 fixed domain and padding bits. Inside QuickSilver [16], `src/keccak/segmented.hpp` splits the twelve rounds into `{{3, 2}, {2, 2}}` plus three final rounds, committing two intermediate states per permutation. Forward $\chi$ and inverse $\chi^{-1}$ reach meet-in-the-middle degree nine and output degree eight.
3. **Proof system (`FAEST v3.0` VOLEitH with CRT-VOLE):** Instantiated from `faest-arch-opt` (`v3.0.0`, `1d833097`) [5] using One-Tree BAVC [17] and five Cloudflare patches. Default builds select `FAEST-EM-128f` ($\tau = 17, w = 8, \Delta_{\text{bits}} = 120, T_{\text{open}} = 105, n_{\text{mult}} = 312$), whereas compact builds select `FAEST-EM-128s` ($\tau = 11, w = 7, \Delta_{\text{bits}} = 121, T_{\text{open}} = 103$). Patch `0002` widens CRT mask hashes to `uint32_t` for up to 32 masks. Patch `0005` defaults to separate 16-byte CRT label rows on PoMFRIT, while `VOLE-IHAT` and `VOLE-ACT` set `REUSE_CRT_WITNESS = true` because their witnesses start with uniform commitment openings.

Table 1 checks our wire-size model against the twelve sizes directly published in `docs/perf.md` and `include/vole_mole/{pomfrit,ihat,act}.hpp` plus two derived `128s` unbound totals inferred from header formulas.

| Protocol Message | Witness (B) | QS Deg $d$ | CRT Masks | `128f` Total (B) | `128s` Total (B) | Keccak Share (`128f`) | UOV Share (`128f`) | Mask+QS+Chk Share (`128f`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PoMFRIT `finalize_issue` | 164 | 2 | 5 | 5,643 | 4,339 | 0.0% | 35.8% | 4.9% |
| VOLE-IHAT `issue_request` | 256 | 9 | 12 | 7,317 | 5,557 | 46.5% | 0.0% | 9.0% |
| VOLE-IHAT `redeem_request` | 343 | 9 | 12 | 8,775 | 6,493 | 38.7% | 23.1% | 7.5% |
| VOLE-IHAT `unbound_issue` | 232 | 9 | 12 | 6,909 | 5,293* | 49.2% | 0.0% | 9.6% |
| VOLE-IHAT `unbound_redeem` | 559 | 9 | 12 | 12,447 | 8,869* | 54.6% | 16.3% | 5.3% |
| VOLE-ACT `issue_request` | 240 | 9 | 12 | 7,032 | 5,368 | 48.4% | 0.0% | 9.4% |
| VOLE-ACT `spend_request` | 847 | 9 | 12 | 17,383 | 12,077 | 58.7% | 11.6% | 3.8% |

*Table 1. Byte decomposition of `cloudflareresearch/vole-mole` (`87af6871`) verified by `python/run_all.py` (`*` = derived `128s` unbound totals).*

In addition, FAEST v3 Lemma 4.6 [5] proves $\epsilon_v \le (1 + 2^{-4}) 2^{-4\lambda}$ only under the sufficient condition $\ell' = \ell + d - 1 \le 4{,}096$ bits. At degree nine, that covers 511 whole witness bytes because $8 \cdot 511 + 8 = 4{,}096$. Its proof gives the general factor $1 + (\ell' - 1)^5 / 2^{64}$, where error doubling occurs at $\ell' \le 7{,}132$ bits, or 890 whole witness bytes at degree nine. Baseline `VOLE-ACT spend` sits at 847 witness bytes, giving $\ell' = 6{,}784$ and factor 1.77838. That witness exceeds the stated 511-byte hypothesis yet stays 43 bytes below error doubling. Exceeding a sufficient lemma hypothesis is not an attack, though larger witnesses such as synthetic `MAYO2-hard` at 944 bytes cross even the error-doubling threshold.

---

## 2. VOLEitH Protocol, Grinding, and Circuit Tradeoffs

Applying algebraic-geometry CRT-VOLE, Rivain's CipherPoW analysis, and degree-nine circuit compressions separates portable improvements from hardware-only or high-compute options.

### 2.1 Algebraic-Geometry CRT-VOLE

FAEST v3 computes $N_{\text{mask}} = d + 3$ whole-field masks via CRT interpolation on $\mathbb{P}^1/\mathbb{F}_2$ using 312, 504, and 696 or 704 `H5` gates per mask across Categories 1, 3, and 5. Replacing $\mathbb{P}^1/\mathbb{F}_2$ with smooth projective curves uses Chudnovsky-Chudnovsky interpolation [18] and Randriambololona's non-special divisor bound [14]. That substitution lowers bilinear rank to 306 gates on $y^2 + y = x^5$ at L1 and to 480 or 666 gates on $y^8 + y = x^3$ at L3 and L5. This bundle supplies only those gate-count constants; bilinear tables are not materialized here.

| VOLEitH Profile | QS Deg $d$ | $N_{\text{mask}}$ | Bit-by-Bit Masks (B) | $\mathbb{P}^1$ CRT (B) | AG-CRT Aligned (B) | AG-CRT Bit-Packed (B) | Net $\Delta$B vs. $\mathbb{P}^1$ (Align / Pack) | Saved `H5` Gates |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `FAEST-EM-128f` | 2 | 5 | 562 | 259 | 259 | 256 | $0$ / $-3$ | $-30$ |
| `FAEST-EM-128f` | 9 | 12 | 2,354 | 532 | 532 | 523 | $0$ / $-9$ | $-72$ |
| `FAEST-EM-128f` | 16 | 19 | 4,146 | 805 | 805 | 791 | $0$ / $-14$ | $-114$ |
| `FAEST-EM-128f` | 32 | 35 | 8,242 | 1,429 | 1,429 | 1,403 | $0$ / $-26$ | $-210$ |
| `FAEST-EM-128s` | 9 | 12 | 1,478 | 532 | 532 | 523 | $0$ / $-9$ | $-72$ |
| `FAEST-EM-192f/s` | 9 | 12 | 5,258 / 3,296 | 852 | 816 | 816 | **$-36$** / **$-36$** | **$-288$** |
| `FAEST-EM-192f` | 32 | 35 | 18,506 | 2,301 | 2,196 | 2,196 | **$-105$** / **$-105$** | **$-840$** |
| `FAEST-EM-256f` | 9 | 12 | 9,314 | 1,184 | 1,136 | 1,127 | **$-48$** / **$-57$** | **$-456$** |
| `FAEST-EM-256f` | 32 | 35 | 32,866 | 3,208 | 3,068 | 3,042 | **$-140$** / **$-166$** | **$-1{,}330$** |
| `FAEST-EM-256s` | 9 | 12 | 6,124 | 1,172 | 1,136 | 1,127 | **$-36$** / **$-45$** | **$-360$** |

*Table 2. Mask overhead (`c_mult` plus `vole_check_proof` versus classic bit-by-bit masks) across NIST Categories 1, 3, and 5 using $n_{\text{mult}} = 306, 480, 666$ AG-CRT gates per mask.*

At Category 1, 306 bits still pads to 39 bytes per mask, saving zero bytes unless `c_mult` is bit-packed across masks. Cross-mask bit-packing complicates `transpose_16Nx16` and `transpose_16Nx32`, so we advise skipping AG-CRT at Category 1.

### 2.2 One-Tree BAVC Clustering and Rivain CipherPoW Grinding

Two properties govern One-Tree BAVC [17] inside MOLE. Fixing three or four challenge indices at a shallow leaf block drives the opening acceptance rate $p_2$ toward one, preventing any challenge-entropy credit for $-\log_2 p_2$. Simulating the verbatim FAEST v3 `pos_in_tree` map over 20,000 unconditional samples and 3,000 conditional samples confirms that collapse empirically:

- `FAEST-EM-128f` ($w = 8, T_{\text{open}} = 105$): $p_2 = 0.4007$ (639 mean trials), $p_2(t=3) = 0.9987$, and $p_2(t=4) = 1.0000$.
- `FAEST-EM-128s` ($w = 7, T_{\text{open}} = 103$): $p_2 = 0.0354$ (3,616 mean trials), and $p_2(t=3) = p_2(t=4) = 1.0000$.

Running QuickSilver at degree $d$ exposes a root-planting boundary that addresses `TODO(cjpatton)` in Patch `0002`. After observing `chal2`, a cheating prover can plant $d$ distinct roots via clustered tuples $(j, \dots, j)$ for $j < d$. Those tuples open in ten to thirteen nodes on `128f` and twelve to seventeen nodes on `128s`, incurring zero $p_2$ penalty. This audit isolates only the planted-root grinding event and excludes other protocol soundness errors such as `chal2` UOV folding from upstream `PR #26`.

Moving grinding from SHAKE128 to AES-128 exposes three implementation traps. First, `faest-arch-opt` couples `delta_bits_v` to `128 - W_GRIND`, so raising `W_GRIND` alone shrinks active tree bits and adds zero security. Second, raw invertible `AES_k(ctr || 0^96)` cannot emit `chall3` directly. On nine planted roots, inverting `AES_k^{-1}` tests all nine roots per `h2` digest, costing $2^{96.00}$ `AES^{-1}` calls, or $2^{97.47}$ AES-equivalent operations counting `h2` at sixteen AES calls plus nine inversions. Third, decoupling `delta_bits` from `w` requires 132 to 134 combined bits, exceeding one 128-bit block.

To avoid inversion while decoupling `W_GRIND` from `delta_bits`, we adopt Rivain's Configuration 2 two-call CipherPoW construction [13], Section 5.2 Figure 2, inside the existing four-byte `grinding_ctr` field. Every VOLEitH PRG, BAVC tree, and AES-CTR leaf-hash call in `faest-arch-opt` builds plaintexts via `iv.add32(set_low_high32(cnt, twk))`, leaving lane 1 in `bytes 4..7` untouched. Clearing bit 0 of byte 4 of `iv` in `voleith_vole_gen` and `voleith_vole_reconstruct` enforces plaintext selector bit `0` on every proof-side PRG AES call. CipherPoW sets byte 4 bit 0 to `1` on both grinding branches, while `pqov` calls AES only on public `pk_seed` during public-map expansion. Let `h2_digest` be the upstream transcript hash binding `chal2`, `qs_check`, and `qs_proof`. Domain-separated $H_0(\text{dom}_0 \| h_2)$ derives two key-selector-separated keys $(k_0 \| 0, k_1 \| 1)$ with $\kappa = 127$ and two 95-bit plaintext prefixes $(g_0, g_1)$ with $\theta = 95$, reserving $\ell = 32$ counter bits in bytes `0..3` and setting byte 4 bit 0 to `1`. Each loop step evaluates $c_0 = \text{AES}_{k_0 \| 0}(g_0 \| \text{ctr} \| 1)$ and $c_1 = \text{AES}_{k_1 \| 1}(g_1 \| \text{ctr} \| 1)$, checking the lowest $w - 1$ zero bits of $c_0 \oplus c_1$. Winning counters alone invoke domain-separated `SHAKE128` $H_1(\text{dom}_1 \| h_2 \| \text{ctr}_{\text{le}} \| c_0 \| c_1)$ over both ciphertexts to expand `delta_bits` and check `bavc_open_size(chall3) <= T_open`. Exhausting all $2^{32}$ counter values occurs with probability below $2^{-214{,}000}$ on `128s` and below $2^{-10^6}$ on `128f`. If triggered, both compiled patches abort without wrapping `ctr` so callers may retry with fresh proof randomness. The verifier recomputes `h2_digest`, re-derives $(k_0, k_1, g_0, g_1)$, evaluates $c_0, c_1$ at the transmitted `ctr`, checks the $w - 1$ zero bits of $c_0 \oplus c_1$, expands `chall3` via $H_1$ over `c_0 || c_1`, and checks `bavc_open_size(chall3) <= T_open`.

Rivain's Theorem 1 [13] bounds the classical ICM+ROM grinding advantage for a base soundness error $\epsilon$ by
$$\epsilon' \le \epsilon\left[\frac{4Q_E}{3 \cdot 2^w} + \frac{\mu 2^\ell Q_E}{2^\lambda} + \mu 2^\ell \alpha + \frac{\mu Q_E Q_{H_0}^3}{2^{2(\kappa+\theta)}} + \frac{Q_{H_0} Q_E^2}{2^{2(\kappa+\theta)+2}} + \frac{5(1+\alpha) Q_{H_1}}{2^\lambda}\right] + p_{\mu+1},$$
with $\alpha = Q_E / (2^\lambda - Q_E)$ and $p_{\mu+1} \le \binom{2Q_{H_0}}{\mu+1} / 2^{\mu\kappa}$. This theorem is a grinding-security reduction rather than generic PRP-to-PRF indifferentiability. Our Python evaluator minimizes over $\mu$ across all terms including $p_{\mu+1}$. Under the balanced query budget in Table 3, collision terms and $p_{\mu+1}$ add under $10^{-4}$ bits, so the leading $\frac{4}{3}$ factor governs the bound at `0.415` bits below raw AES calls. Unbalanced regimes with $Q_{H_1} \gg Q_E$ inflate the $Q_{H_1}$ term.

| MOLE Configuration | $\Delta + w$ | $d$ | Grinding Primitive | Classical RO / Thm. 1 | AES-Eq (b) | Grover Queries | Grover AES | Notes & Mean Calls |
| :--- | ---: | ---: | :--- | ---: | ---: | ---: | ---: | :--- |
| PoMFRIT (`128f/s`) | 128 | 2 | SHAKE128 | 127.00 b (RO) | 131.00 | 63.15 b | N/A | Safe baseline |
| FAEST v3 ref (`128s/f`) | 128 | 7 | SHAKE128 | 125.19 b (RO) | 129.19 | 62.24 b | N/A | Relies on SHAKE > AES |
| **Current `vole-mole` (`128f/s`)** | **128** | **9** | **SHAKE128** | **124.83 b (RO)** | **128.83** | **62.06 b** | **N/A** | **Thin margin (`639`/`3.7K` SHK)** |
| Patch `0002` target | 128 | 16 | SHAKE128 | 124.00 b (RO) | 128.00 | 61.65 b | N/A | Zero AES-eq headroom |
| 1-state Keccak (unpatched $w$) | 128 | 32 | SHAKE128 | 123.00 b (RO) | 127.00 | 61.15 b | N/A | Below Cat 1 AES-eq |
| Naive single-AES (`ctr \|\| 0^96`) | 128 | 9 | Single AES | 96.00 b (`AES^-1`) | 97.47 | 46.06 b (`AES^-1`) | 49.23 b (`AES^-1`) | Known-key inversion break (fwd-only `62.06 b`) |
| **Portable repair `128f` ($w=12, T=105$)** | **132** | **9** | **CipherPoW + SHK** | **128.41 b (Thm. 1)** | **128.41** | **63.56 b** | **64.56 b** | **`0 B` delta; `10,223` AES calls** |
| **Portable repair `128s` ($w=11, T=103$)** | **132** | **9** | **CipherPoW + SHK** | **128.41 b (Thm. 1)** | **128.41** | **63.56 b** | **64.56 b** | **`0 B` delta; `57,854` AES calls** |
| Optional tight `128f` ($w=12, T=99$) | 132 | 9 | CipherPoW + SHK | 128.41 b (Thm. 1) | 128.41 | 63.56 b | 64.56 b | `-96 B` HW only (`45,766` AES) |
| Optional tight `128s` ($w=11, T=101$) | 132 | 9 | CipherPoW + SHK | 128.41 b (Thm. 1) | 128.41 | 63.56 b | 64.56 b | `-32 B` HW only (`124,122` AES) |
| Optional `d=32` ($w+5$: `13`/`12`) | 133 | 32 | CipherPoW + SHK | 127.58 b (Thm. 1) | 127.58 | 63.15 b | 64.15 b | Below 128 b under `4/3` factor |
| **Compiled `d=32` ($w+6$, fixed $T$=105/103)** | **134** | **32** | **CipherPoW + SHK** | **128.58 b (Thm. 1)** | **128.58** | **63.65 b** | **64.65 b** | **Clears 128 b (`40.9K`/`232K` AES)** |
| Optional `d=32` ($w+6$, tight $T$=99/101) | 134 | 32 | CipherPoW + SHK | 128.58 b (Thm. 1) | 128.58 | 63.65 b | 64.65 b | HW only (`184K`/`497K` AES) |

*Table 3. Planted-root grinding bounds, with lower bounds floored outward to 2 decimals and mean calls ceiled outward. SHAKE AES-Eq credits SHAKE128 at 16x AES-128 gates. CipherPoW rows evaluate Rivain's Theorem 1 at $(Q_E, Q_{H_0}, Q_{H_1}) = (2^{127}, 2^{124}, 2^{127})$ with $\kappa = 127, \theta = 95, \ell = 32$; candidate trials test $w - 1$ zero bits, giving `127.83` b at $d = 9$ and `128.00` b at $d = 32, w + 6$. Grover columns report heuristic query and AES-call work estimates, $\frac{\pi}{4}\sqrt{\text{candidates}}$ at two AES calls per CipherPoW query, not a QROM proof; naive single-AES reports inversion search over `h2` using nine `AES^-1` calls per query.*

On a 3.0 GHz Xeon AES-NI core at 36 cycles per sequential AES call, `45,766` and `124,122` mean calls for tight-$T$ translate to `[Modeled]` 0.56 ms mean on `128f` and 1.49 ms on `128s`. That runs `[Modeled]` ~2.6x slower than baseline SHAKE grinding with a geometric 99th-percentile tail $\lceil\ln(0.01)/\ln(1-p)\rceil \approx 4.6\times$ mean, making tight-$T$ unsuitable for browser WASM clients. On an Apple M4 Pro at ~3 cycles per 8-wide batched AES, the same calls cost `[Modeled]` 0.06 to 0.12 ms.

### 2.3 Compiled Circuit, Shared-Seed, Degree-32, and CRT-VOLE Improvements

Our patches extend pinned `87af6871` (C++23, degree 9) in `cpp_patch/` and `21bf0670` (Rust/WASM, v2) in `rust_patch/vole_mole_rs_full.patch`. C++23 compiles `FAEST-EM-128f` and `128s` with `ov-Ip`, degree-nine gadgets, and Configuration 2 CipherPoW at `w = 12` and `w = 11`. Native Rust on `aarch64` and compiled `wasm32-unknown-unknown` in Node.js `v24.18.0` V8 compile the full proved v2 stack across `ov-Ip/+2/+4`, `128f`/`128s`/`tau = 10`/`tau = 9`, domain-separated `VERSION` bytes `100..=242`, single-key Beullens compression, and opt-in experimental `rvoleith`. Single-show bound-IHAT with `ov-Ip+2/+4`, `128s` `ov-Ip+4`, combined shared-seed plus per-anchor Beullens compression, tight-$T$, AG-CRT, `ov-Is`, MAYO, QR-UOV, and Merkle accumulators remain `[Modeled]` in `python/run_all.py` and `lean/MoleAnalysis.lean`.

**1. Degree-Nine Inner Gadgets (C++23, Native Rust, and V8 WASM).**
In `src/ihat/circuit.hpp`, `vole-mole` commits an eight-byte one-hot vector $b \in \mathbb{F}_2^{64}$ checked by 128 constraints at degree three. Committing a six-bit binary index $x \in \mathbb{F}_2^6$ inside one witness byte removes seven witness bytes, saving `119 B` on `128f` and `77 B` on `128s`, while pinning bits six and seven to zero at degree one. Expanding all 64 degree-six Lagrange indicators via `node * (1 + x_j) = node * Delta + node * x_j` collapses 128 constraints into nine at degree eight. In `rust_patch/`, this selector generalizes across every $N \ge 1$ inside degree nine: `0 B` for $N = 1$, `1 B` for $2 \le N \le 128$, and a two-layer hybrid using a 6-bit inner tree plus one-hot outer chunks for $N > 128$, costing `2 B` up to $N = 512$. On `VOLE-ACT`, partitioning each 64-bit ripple-carry adder into eight byte-wide carry-lookahead blocks removes fourteen carry witness bytes, saving `238 B` on `128f` and `154 B` on `128s`, with syntactic degree bound nine and full 65-bit overflow checking `k_{64} = k'_{64}`. Lean 4 proves `selectorRangeXor_eq_true_iff`, `selector_zero_padding_canonical`, `cla_matches_nat_add`, and both syntactic degree upper bounds.

**2. Zero-Wire-Change Arithmetic and Constant-Time `wasm32 +simd128` UOV Backend.**
Profiling `vole-mole-rs` shows that portable $\mathbb{F}_{2^{128}}$ multiplication, per-monomial UOV modular reduction, and scalar bytewise GF(256) loops dominate runtime. Without changing any proof byte, we add 3-mul Karatsuba `Wide::mul` and 12-shift/12-XOR `Wide::reduce` on non-PMULL targets in `src/voleith/gf128.rs`, and accumulate each UOV row lazily in `Wide` for `60x` fewer reductions. Prover top coordinates evaluate via GF(256) SIMD `eval_row_tops` paired with constant-time `Combination::combine_ct`, which scans `self.l[0..M]` linearly via branchless `subtle::Choice` masking with zero secret-dependent lookups and reserves the 180 KiB table for public `pk` bytes in `eval_row_macs`. A register-only `wasm32 +simd128` `u8x16_swizzle` GF(256) backend in `src/uov/backend/wasm.rs` shrinks the `.wasm` binary from `1,158.0 KiB` to `1,017.1 KiB`; Table 4 and `rust_patch/BENCHMARKS_RUST_WASM.md` report the resulting V8 speedups.

**3. Shared-Seed `AnchorSet` for `VOLE-IHAT` (Byte-Identical Wire Format, 6.31x–6.74x Smaller Map Payload).**
Each `VOLE-IHAT` anchor public key expands to `321,300 B` on `ov-Ip`: `274,725 B` of $(P_1, P_2)$ generated from a public 16-byte `pk_seed`, plus `46,575 B` of secret-dependent $P^{(3)}_u$. When all $N$ anchors in an epoch share one CRS/epoch `pk_seed`, `AnchorSet::from_shared_seed_p3s` stores one $(P_1, P_2)$ block plus $N$ per-anchor $P^{(3)}_u$ blocks. Expanded map payload, defined as `P12 + N * P3` excluding `32N` digests, container overhead, and benchmark-retained secret keys, drops `6.31x` at $N = 64$ and `6.74x` at $N = 256$ in Table 4. For `ov-Ip+2`, the reduction is `6.29x` against unhardened `ov-Ip` or `6.50x` against matched `ov-Ip+2`, while cold-start anchor expansion runs `1.69x–1.73x` faster natively. Inside QuickSilver, linear distribution gives the exact identity:

$$\sum_{u=0}^{N-1} \chi_u(X)\bigl(L(P_{12}(s)) + L(P_{3,u}(s))\bigr) = \Bigl(\sum_{u=0}^{N-1} \chi_u(X)\Bigr)\cdot L(P_{12}(s)) + \sum_{u=0}^{N-1} \chi_u(X)\cdot L(P_{3,u}(s)).$$

This identity evaluates $(P_1, P_2)$, which accounts for `85.5%` of the quadratic map, once instead of $N$ times. Unit tests confirm byte-for-byte identical proofs across $N \in \{1, 3, 63, 64, 65, 128, 129\}$ under both one-hot and degree-9 tree selectors. For security in the honest-seed multi-user game, a standard XOF/PRG hybrid step first replaces oil matrices derived from independent 256-bit `sk_seed` values with independent uniform $v \times o$ matrices $O_u$, incurring standard SHAKE-PRG distinguishing terms. A zero-total-variation-distance reduction then embeds one single-key UOV challenge $(P_1, P_2, P_3^*)$ at a random index $u^*$. For the other $N - 1$ anchors, it samples independent uniform $O_u$ from public $(P_1, P_2)$ and computes canonical upper-triangular $P_3^{(u)}$ by XORing paired off-diagonal entries of $-O_u^\top P_1 O_u - O_u^\top P_2$. Up to that hybrid term, no cross-key attack beats single-key UOV by more than a factor of $N$, matching independent-seed `VOLE-IHAT`.

**4. Compiled Single-State Degree-32 `Keccak-p[800, 12]`, Karatsuba QuickSilver, MOLE-Tuned $\tau = 10 / 9$, and Experimental `rVOLEitH`.**
Committing only intermediate state `s8` via `{{5, 3}}` plus four final rounds removes 100 witness bytes per permutation, cutting `300 B` on `VOLE-ACT` and `200 B` on `VOLE-IHAT` at degree $\max(2^5, 3^3, 2^4) = 32$ with 35 CRT masks and `u64` gate hashes. In `Cargo.toml`, `keccak-1state-d32` implies `cipherpow` so degree-32 builds enforce Rivain Configuration 2 `w + 6` at `128.58` bits Theorem 1 soundness. By our Lean 4 conservation law `mole_1state_keccak_crossover_p1`, single-state Keccak saves bytes whenever $100 \cdot k_{\text{Keccak}} \cdot \tau > 1{,}265$ on byte-aligned $\mathbb{P}^1$ CRT. Single-Keccak `issue_request` falls below that crossover at $\tau \le 11$, so splitting `QS_DEGREE` per message type, currently a crate-wide `const` in Rust, lets deployments apply `d = 32` selectively to multi-Keccak `spend` and `redeem` while keeping `d = 9` on `issue`. Earlier naive schoolbook estimates predicted `6.80x` more Keccak multiplications and `6x–10x` WASM slowdowns. Specialized zero-intermediate-reduction Karatsuba from `2x2` through `16x16`, cutting `16x16` from 256 to 81 field multiplications, plus public-structure skipping in `Hashers::flush` across `93.75%` of degree-2 streams removes most of that penalty.

Adding MOLE-tuned CRT-VOLE parameter sets `em128mole10` with $\tau = 10, \Delta = 120, k = 12, T_{\text{open}} = 104$ and `em128mole9` with $\tau = 9, \Delta = 122, 5 \times 14 + 4 \times 13, T_{\text{open}} = 108$ via FAEST v3's exhaustive basis-pair generator extends the proved 32-byte-leaf frontier in Table 4 down to `8,856 B` on `VOLE-ACT` and `7,214 B` on `VOLE-IHAT` with zero new assumptions. By contrast, open `PR #30`'s `MqPrg` and `LocalPrg<1>` introduce new MQ or local-PRG assumptions. Separately, our opt-in experimental feature `rvoleith` tests 16-byte leaf semi-commitments with per-leaf domain-separated tweaks `leaf_pos(vec, leaf) >= first_leaf` and a 32-byte root commitment, inspired by Kim, Lee, and Son [21]. Because [21] (§§4.3–4.5) proves `rVOLEitH` for a GGM forest and leaves combining Vector Semi-Commitments with One-Tree BAVC as future work, `rvoleith` is excluded from all proved presets and reported separately as an unproved heuristic saving `176` to `272 B`.

**Measured C++23 Apple M2 Results (`FAEST-EM-128f` and `FAEST-EM-128s`, `ov-Ip`, `N = 64`, v1 Degree-9 Baseline).**
C++23 paired metrics appear in Table 3b; test flags and raw logs live in `cpp_patch/BENCHMARKS.md`.

| C++23 Variant (`87af6871`, `ov-Ip`, `N = 64`) | `IHAT` Req (B) | `Unbound` Proof (B) | `ACT` Req (B) | `IHAT` Prove Med (IQR) | Paired `IHAT` | `IHAT` Verify Med (IQR) | `ACT` Prove Med (IQR) | Paired `ACT` | `ACT` `spend_resp` Med (IQR) |
| :--- | ---: | ---: | ---: | :--- | ---: | :--- | :--- | ---: | :--- |
| `baseline` (`128f`, SHAKE `w=8`) | 8,775 | 12,423 | 17,383 | 18.97 ms (2.08) | 0.00% | 16.17 ms (1.35) | 3.73 ms (0.43) | 0.00% | 2.02 ms (0.22) |
| `gadgets_shake` (`128f`, SHAKE `w=8`) | **8,656** (-119) | **12,304** (-119) | **17,145** (-238) | 19.17 ms (1.11) | +0.77% | 16.18 ms (0.59) | 3.66 ms (0.46) | -3.49% | 2.04 ms (0.19) |
| **`gadgets_rivain12` (`128f`, Config 2 `w=12`)** | **8,656** (-119) | **12,304** (-119) | **17,145** (-238) | **18.77 ms** (0.23) | **-1.29%** | **16.13 ms** (0.16) | **3.52 ms** (0.19) | **-5.64%** | **2.03 ms** (0.16) |
| `gadgets_128s_shake` (`128s`, SHAKE `w=7`) | **6,416** (-77) | **8,768** (-77) | **11,923** (-154) | 24.20 ms (1.41) | 0.00% | 20.77 ms (0.19) | 10.61 ms (1.63) | 0.00% | 8.08 ms (0.19) |
| **`gadgets_128s_rivain11` (`128s`, Config 2 `w=11`)** | **6,416** (-77) | **8,768** (-77) | **11,923** (-154) | **23.84 ms** (0.89) | **-1.23%** | **20.77 ms** (0.67) | **9.89 ms** (0.75) | **-5.79%** | **8.18 ms** (0.65) |

*Table 3b. Measured C++23 Apple M2 paired benchmarks on `vole-mole` `87af6871` across 75 samples per variant, ceiled outward to 0.01 ms.*

**Measured Native Rust and Real V8 WebAssembly v2 Results (`vole-mole-rs` `21bf0670`, Pristine Upstream vs. v1 and v2).**
Table 4 pairs 16 native and V8 variants against pristine `21bf0670`; provenance and audit logs live in `rust_patch/BENCHMARKS_RUST_WASM.md`.

| Rust / V8 WASM Variant (`21bf0670`, multishow `IHAT`) | $N$ | Map Payload | `IHAT` / `ACT` Req (B) | Native `IHAT` P / V (vs Up) | Native `ACT` P / V (vs Up) | V8 WASM `IHAT` P / V (vs Up) | V8 WASM `ACT` P / V (vs Up) |
| :--- | ---: | ---: | ---: | :--- | :--- | :--- | :--- |
| `upstream_128f_pristine` (unpatched `21bf0670`) | 64 | 19.62 MiB | 12,498 / 17,383 | 16.50 / 14.46 ms (1.00x) | 2.36 / 1.59 ms (1.00x) | 209.71 / 118.37 ms (1.00x) | 104.88 / 79.53 ms (1.00x) |
| `upstream_128f_pristine_n256` (unpatched) | 256 | 78.45 MiB | 12,906 / 17,383 | 60.97 / 54.80 ms (1.00x) | 2.45 / 1.62 ms (1.00x) | 630.44 / 311.82 ms (1.00x) | 104.75 / 79.79 ms (1.00x) |
| `v2_0wire_indep_128f` (0-wire arith. + `combine_ct`, SIMD) | 64 | 19.62 MiB | 12,498 / 17,383 | 17.71 / 13.94 ms (0.93/1.03x) | 2.36 / 1.59 ms (0.99/1.00x) | 143.62 / 114.88 ms (1.46/1.03x) | 98.65 / 82.25 ms (1.06/0.96x) |
| **`v2_0wire_shared_128f` (0-wire + shared)** | **64** | **3.11 MiB** | **12,498 / 17,383** | **4.59 / 3.06 ms (3.59/4.72x)** | **2.37 / 1.58 ms (0.99/1.00x)** | **82.43 / 67.93 ms (2.54/1.74x)** | **98.72 / 82.43 ms (1.06/0.96x)** |
| `v2_0wire_shared_128f_n256` (0-wire + shared) | 256 | 11.64 MiB | 12,906 / 17,383 | 13.19 / 8.78 ms (4.62/6.24x) | 2.39 / 1.58 ms (1.02/1.02x) | N/A | N/A |
| `128s_baseline_ov_ip` (`em128s`, indep.) | 64 | 19.62 MiB | 8,902 / 12,077 | 21.47 / 17.33 ms (0.76/0.83x) | 6.66 / 5.75 ms (0.35/0.27x) | 646.52 / 540.28 ms (0.32/0.21x) | 672.68 / 646.61 ms (0.15/0.12x) |
| **`v2_fast_128f` (`mole-v2-fast`, proved 32B)** | **64** | **3.12 MiB** | **10,278 / 13,344** | **6.55 / 2.93 ms (2.51/4.94x)** | **5.38 / 1.37 ms (0.43/1.16x)** | **108.03 / 55.02 ms (1.94/2.15x)** | **132.97 / 60.50 ms (0.78/1.31x)** |
| **`v2_fast_128f_n256` (`mole-v2-fast`, proved 32B)** | **256** | **11.65 MiB** | **10,295 / 13,344** | **15.05 / 8.69 ms (4.05/6.30x)** | **5.57 / 1.39 ms (0.43/1.16x)** | **144.63 / 82.29 ms (4.35/3.78x)** | **130.79 / 60.54 ms (0.80/1.31x)** |
| **`v2_compact_128s` (`mole-v2-compact`, proved 32B)** | **64** | **3.12 MiB** | **7,912 / 9,910** | **10.00 / 5.77 ms (1.65/2.50x)** | **9.00 / 4.74 ms (0.26/0.33x)** | **470.13 / 396.32 ms (0.44/0.29x)** | **600.52 / 513.94 ms (0.17/0.15x)** |
| `v2_mole10` (`tau = 10` v2, proved 32B) | 64 | 3.12 MiB | 7,539 / 9,359 | 12.38 / 8.26 ms (1.33/1.75x) | 11.82 / 7.83 ms (0.19/0.20x) | 792.51 / 709.63 ms (0.26/0.16x) | 1,039.45 / 932.76 ms (0.10/0.08x) |
| **`v2_ultra_tau9` (`mole-v2-ultra`, proved 32B)** | **64** | **3.12 MiB** | **7,214 / 8,856** | **22.83 / 18.89 ms (0.72/0.76x)** | **23.88 / 19.98 ms (0.09/0.07x)** | **2,121.35 / 2,059.67 ms (0.09/0.05x)** | **2,672.41 / 2,592.16 ms (0.03/0.03x)** |
| `v2_fast_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 10,006 / 13,072 | 6.50 / 2.87 ms (2.54/5.03x) | 5.22 / 1.31 ms (0.45/1.21x) | 105.90 / 53.99 ms (1.98/2.19x) | 130.05 / 59.19 ms (0.80/1.34x) |
| `v2_compact_rvoleith_exp` (`[Exp.]` 16B leaves) | 64 | 3.12 MiB | 7,736 / 9,734 | 9.28 / 5.31 ms (1.77/2.72x) | 8.48 / 4.30 ms (0.27/0.36x) | 456.24 / 384.51 ms (0.45/0.30x) | 597.73 / 504.50 ms (0.17/0.15x) |

*Table 4. Measured native Rust `rustc 1.99.0` LTO and Node.js V8 WebAssembly benchmarks, with `+simd128` on v2 rows, against pristine upstream `21bf0670`; timings and payloads ceil outward to 0.01 and speedups floor outward to 0.01x. Proved `v2_compact_128s` beats scalar `128s_baseline_ov_ip` across all four V8 operations at `1.37x`/`1.36x` on `IHAT` and `1.12x`/`1.25x` on `ACT`, whereas `mole-v2-ultra` targets native and mobile clients.*

---

## 3. Late-2026 UOV and MAYO Cryptanalysis in MOLE

Following NIST R3 advancement of UOV, MAYO, MQOM, SDitH, and FAEST [15], four papers refined attacks on characteristic-two multivariate trapdoors. These comprise Ran's exterior-algebra wedge attack [9], Merz and Ran's Schur-Macaulay attack [10], Ostuzzi's geometric forgery on MAYO [11], and Li and Tao's divided-power and truncated-polynomial extensions [12].

### 3.1 The Trapdoor vs. Trapdoorless Algebraic Boundary

Every UOV-family public key $P = (P_1, \dots, P_m): \mathbb{F}_q^n \to \mathbb{F}_q^m$ hides an $o$-dimensional oil subspace $O$. Both $P_k|_O \equiv 0$ and the bilinear polar forms $B_k(x, y) = P_k(x + y) - P_k(x) - P_k(y)$ vanish identically on $O$. In characteristic two, each polar form is alternating ($B_k(x, x) = 0$) and lifts to divided-power exterior relations [9, 10, 12] that still vanish on $O$.

Separately, Ostuzzi [11] exploits MAYO's $k$-block whipping map $P^*(x_1, \dots, x_k) = \sum_{a \le b} E_{ab} P'(x_a, x_b)$. Correlated diagonal inputs annihilate cross-terms via $B_P(u, u) = 0$ even outside $O$. That geometry trims MAYO R2 by eighteen bits at Category 1, and trims MAYO R3 by six bits on `MAYO1` and four bits on `MAYO2`, pushing `MAYO2` below NIST Category 1. Plain UOV has $k = 1$ with no whipping, so Ostuzzi's forgery does not apply.

These structural attacks do not transfer to trapdoorless NIST R3 VOLEitH/TCitH signatures:

1. **MQOM v3 (Unstructured MQ):** For a fixed $o$-dimensional subspace $W \subseteq \mathbb{F}_q^n$, $m$ independent uniform homogeneous quadratic forms vanish identically on $W$ ($P_k|_W \equiv 0$) with probability $q^{-m\binom{o+1}{2}}$. By contrast, polar isotropy $B_k|_{W \times W} \equiv 0$ imposes only $\binom{o}{2}$ conditions per form because every line is polar-isotropic in characteristic two. A union bound over the Grassmannian $\begin{bmatrix} n \\ o \end{bmatrix}_q$ bounds the existence probability of any common vanishing subspace by $\begin{bmatrix} n \\ o \end{bmatrix}_q q^{-m\binom{o+1}{2}}$. For $n = m = 64, o = 4, q = 16$, that upper bound lies below $2^{-1599.9}$. For the specific non-degenerate hyperbolic form $Q_m(x) = \sum_{i=0}^{m-1} x_{2i} x_{2i+1}$ over $\mathbb{F}_2^{2m}$, Lean 4 proves trivial radical and the Witt bound $|W| \le 2^m$, which characterizes $Q_m$ rather than arbitrary random MQ systems.
2. **SDitH v3 (Regular Binary Syndrome Decoding):** Secrets obey linear parity checks $He = s$ with unit-weight block regularity, lacking quadratic polar structure.
3. **FAEST v3 (AES / EM-Rijndael OWF):** Evaluated as a high-degree block cipher rather than a low-degree quadratic map, AES does not share UOV's hidden quadratic oil subspace.

### 3.2 Candidate Parameter Sensitivity on UOV, MAYO, and QR-UOV

Table 5 evaluates our restricted Python port of the Merz-Ran Schur-Macaulay estimator [10] across UOV R2, UOV R3, candidate vinegar increments `ov-Ip+2` and `ov-Ip+4`, and MAYO R2, R3, and synthetic sets. Our estimator searches standard shapes up to four columns plus general two-column shapes when $o \le 25$, whereas the reference script searches general partitions up to twelve columns. It does not compute the complete minimum across Kipnis-Shamir, reconciliation, rectangular MinRank, direct or hybrid XL, divided-power Hilbert series, or one-more-UOV attacks. Published drops from Li-Tao [12] and Ostuzzi [11] appear only where evaluated in those papers; uncomputed candidates are marked `N/A`.

| Scheme & Parameter Set | $(v, o, m, k, q)$ | `pkc` (B) | Preimage $s$ (B) | Merz-Ran `SM` (b) | Merz-Ran `SM+Int` (b) | `[LT26a]` Drop (b) | `[Ost26]` Drop (b) | NIST Floor |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| UOV R2 `ov-Ip` | $(68, 44, 44, 1, 256)$ | 43,576 | 112 | 143.7 | **132.7** | $-2.0$ | N/A ($k=1$) | 143 |
| **UOV R3 `ov-Ip` (current MOLE)** | **$(74, 45, 45, 1, 256)$** | **46,591** | **119** | **153.0** | **143.9*** | **$-2.0$** | **N/A ($k=1$)** | **143** |
| **UOV `ov-Ip+2` (candidate)** | **$(76, 45, 45, 1, 256)$** | **46,591** | **121** | **159.6** | **180.7** | **N/A** | **N/A ($k=1$)** | **143** |
| UOV `ov-Ip+4` (candidate) | $(78, 45, 45, 1, 256)$ | 46,591 | 123 | 166.1 | 224.5 | N/A | N/A ($k=1$) | 143 |
| UOV R3 `ov-Is` ($\mathbb{F}_{16}$) | $(96, 64, 64, 1, 16)$ | 66,576 | 80 | 181.1 | 158.1 | $-3.0$ | N/A ($k=1$) | 143 |
| UOV R2 `ov-III` | $(112, 72, 72, 1, 256)$ | 189,232 | 184 | 209.5 | **189.4** | $-2.0$ | N/A ($k=1$) | 207 |
| UOV R3 `ov-III` | $(121, 72, 72, 1, 256)$ | 189,232 | 193 | 232.6 | 216.6 | $-2.0$ | N/A ($k=1$) | 207 |
| UOV R2 `ov-V` | $(148, 96, 96, 1, 256)$ | 446,992 | 244 | 266.1 | **233.7** | $-2.0$ | N/A ($k=1$) | 272 |
| UOV R3 `ov-V` | $(163, 96, 96, 1, 256)$ | 446,992 | 259 | 298.2 | 280.7 | $-2.0$ | N/A ($k=1$) | 272 |
| `MAYO1` R2 | $(78, 8, 78, 10, 16)$ | 1,420 | 430 | 231.5 | N/A | N/A (excl.) | **$-18.0$** | 143 |
| `MAYO1` R3 | $(80, 8, 80, 10, 16)$ | 1,456 | 440 | 233.2 | N/A | N/A (excl.) | **$-6.0$** | 143 |
| `MAYO1-hard` (synthetic) | $(86, 8, 84, 11, 16)$ | 1,528 | 517 | 271.5 | N/A | N/A | N/A | 143 |
| `MAYO2` R2 | $(64, 17, 64, 4, 16)$ | 4,912 | 162 | **111.4** | N/A | N/A (excl.) | **$-18.0$** | 143 |
| `MAYO2` R3 | $(73, 13, 64, 5, 16)$ | 2,928 | 215 | 162.6 | N/A | N/A (excl.) | **$-4.0$** | 143 |
| `MAYO2-hard` (synthetic) | $(78, 14, 68, 5, 16)$ | 3,586 | 230 | 163.4 | N/A | N/A | N/A | 143 |
| `MAYO2-hard-k6` (synthetic) | $(79, 13, 72, 6, 16)$ | 3,292 | 276 | 174.5 | N/A | N/A | N/A | 143 |

*Table 5. Conditional Schur-Macaulay estimates in `bit-ops` from `python/mole_voleith_uov_model.py`. Note `*`: Merz-Ran [10] evaluated UOV R2, while `143.9` applies their estimator to R3 `ov-Ip`. `[LT26a]` Table 3 gives `ov-Is` `158 -> 155` (`-3.0` b) and excludes main MAYO sets.*

Three engineering takeaways follow from Table 5:

1. **Vinegar increments keep standard `pkc` fixed while raising conditional `SM` estimates.** Applying the Merz-Ran estimator to current R3 `ov-Ip` gives a thin `SM+Int` margin before divided-power refinements. Raising $v$ by two variables on `ov-Ip+2` shrinks $o_{\text{int}} = 2o - v$ from sixteen to fourteen, triggering a discrete `(14,) -> (14, 3)` partition jump. Standard `pkc` stays fixed at `46,591 B`, while proofs grow by 34 bytes on `128f` and 22 bytes on `128s`, and expanded maps grow 3.4% on `ov-Ip+2` and 6.9% on `ov-Ip+4`. Because single-column `(107, 14, 133)` sits 1.5% short of saturation on `ov-Ip+2`, `ov-Ip+4` provides a low-cost buffer at `+34 B` on `128f`. Locking either candidate still requires the full multi-attack audit listed above. Independently, Beullens' Algorithm 2 compression [20] prescribes $N = \sum_{j=2}^{o}\min((j-1)m, v) = m + (o - 2)v$ bytes of $P^{(3)}$ from the public seed at zero signing or verification slowdown, while storing $O$ grows compact `sk` from `32 B` to `3,362–3,542 B` unless $O$ is recomputed. Our separately compiled single-key SIMD implementation in `src/uov/beullens.rs` uses constant-time field arithmetic and Gaussian elimination per attempt with variable-time rejection sampling on singular matrices. It trims `pkc` to **43,364 B** (`-6.92%`) on `ov-Ip`, **43,278 B** (`-7.11%`) on `ov-Ip+2`, and **43,192 B** (`-7.29%`) on `ov-Ip+4`, costing `1.17x–1.18x` standard keygen natively and `1.05x–1.06x` in V8 WebAssembly; `rust_patch/BENCHMARKS_RUST_WASM.md` reports full timings. Combining shared-seed anchors with per-anchor Beullens requires deriving each anchor's prescribed $P^{(3)}_u$ from `H(pk_seed || anchor_id_u)` rather than bare `pk_seed`, and remains `[Modeled]`.
2. **R3 `ov-Is` ($\mathbb{F}_{16}$) trades compressed PK size for smaller proofs.** Its 80-byte preimage embeds natively in $\mathbb{F}_{2^{128}}$ and cuts `128f` proofs by 663 bytes over `ov-Ip`. That gain costs a 43% larger `pkc` and 29% more expanded-map payload per anchor.
3. **Odd-characteristic `QR-UOV` ($q = 127$) [19] mismatches binary-field VOLEitH.** Although characteristic-two polar drops do not apply, odd-characteristic Schur-Macaulay [10] and truncated-polynomial attacks [12] remain relevant. Inside binary VOLEitH, encoding 210 elements of $\mathbb{F}_{127}$ plus range checks and modular reductions lifts the signature witness to an architecture-specific estimate of 488 bytes, not a universal lower bound. Moving VOLEitH to $\mathbb{F}_{127^{19}}$ restores degree-two QR-UOV checks, yet makes binary-XOR `Keccak-p[800, 12]` quadratic per XOR. That overhead pressures deployments to replace MiniSHAKE with a prime-field hash and forfeit FAEST v3's binary hardware engine.

### 3.3 The Architectural Pivot Question: Presentation-Proof Frontier

Within the analyzed one-move VOLEitH/TCitH and Merkle-accumulator architectures, replacing trapdoor multivariate maps with trapdoorless NIST R3 finalists, MQOM v3, SDitH v3, or FAEST v3 [15], is impractical for issuer-hiding blind issuance. Verifying a Fiat-Shamir VOLEitH or TCitH signature inside QuickSilver requires arithmetizing over one hundred BAVC leaf hashes, GGM tree PRGs, and transcript hashes, inflating proofs past one megabyte. Replacing the issuer signature with a private depth-twenty `Keccak-p[800, 12]` Merkle accumulator removes the trapdoor at steep witness cost. Each proof commits twenty permutations at 4,000 bytes, twenty 32-byte sibling hashes at 640 bytes, twenty direction bits at three bytes, and nineteen 32-byte parent digests at 608 bytes. That totals 5,251 witness bytes to stay within degree nine, plus epoch batching delay.

Table 6 compares the resulting presentation-proof frontier under a unified portable WASM-safe default (`byte-aligned` $\mathbb{P}^1$ CRT, unchanged $T_{\text{open}} = 105 / 103$, `0 B` CipherPoW repair) while isolating optional native-AES modes explicitly.

| MOLE Architecture | `pkc` (B) | `VOLE-IHAT` Redeem (`128f` / `128s` / `tau=9`) | `VOLE-ACT` Spend (`128f` / `128s` / `tau=9`) | Soundness & Deployment Verdict |
| :--- | ---: | ---: | ---: | :--- |
| Baseline `vole-mole-rs` (multishow, `ov-Ip`, $d=9$) | 46,591 | 12,498 / 8,902 / N/A B | 17,383 / 12,077 / N/A B | R3 `ov-Ip` near floor; `124.83 b` RO; `19.62 MiB` payload |
| **Compiled v2 drop-in (0-wire + shared-seed)** | **46,591** | **12,498 / 8,902 / N/A B** | **17,383 / 12,077 / N/A B** | **Byte-identical; `3.59x` nat / `2.54x` V8; `6.31x` payload** |
| **Compiled v2 `mole-v2-fast` (`ov-Ip+2`, $d=32$, 32B)** | **46,591** | **10,278 B** (`-17.7%`) | **13,344 B** (`-23.2%`) | **Browser-ready (`109/133 ms` V8); `128.58 b` Thm. 1** |
| **Compiled v2 `mole-v2-compact` (`128s` v2, 32B)** | **46,591** | **7,912 B** (`-36.6%`) | **9,910 B** (`-42.9%`) | **Faster than `128s` in V8 (`471/601 ms`); `128.58 b`** |
| **Compiled v2 `mole-v2-ultra` ($\tau = 9$ v2, 32B)** | **46,591** | **7,214 B** (`-42.2%`) | **8,856 B** (`-49.0%`) | **Native/mobile (`22.9/23.9 ms` nat, `2.2–2.7 s` V8)** |
| Experimental opt-in `rvoleith` (`128f` / `128s`, 16B) | 46,591 | 10,006 / 7,736 / N/A B | 13,072 / 9,734 / N/A B | `[Exp.]` unproved on One-Tree BAVC (pending VSC proof) |
| Baseline `vole-mole` C++ (bound `IHAT`, `ov-Ip`, $d=9$) | 46,591 | 8,775 / 6,493 B | 17,383 / 12,077 B | C++23 single-show bound baseline (`124.83 b` RO) |
| Portable $d=9$ (`ov-Ip+2`, Config 2 `w+4`) | 46,591* | 8,690 / 6,438 B `[Modeled]` | 17,179 / 11,945 B | Minimal wire diff; `128.41 b` Thm. 1 (`*43,278 B` Beullens single-key) |
| UOV R3 `ov-Is` ($\mathbb{F}_{16}$) + portable $d=9$ | 66,576 | 7,993 / 5,987 B | 16,482 / 11,494 B | `[Modeled]` `+20 KB` `pkc`; larger than v2 `ov-Ip+2` |
| `MAYO2-hard` (synth., `230 B`) + portable $d=9$ | 3,586 | 10,543 / 7,637 B | 19,032 / 13,144 B | `[Modeled]` `+1.9 KB` vs $d=9$; `[Ost26]`/`[LT26a]` uncomputed |
| `QR-UOV` ($q=127$, `488 B` est.) + portable $d=9$ | 24,200 | 14,929 / 10,475 B | 23,418 / 15,982 B | `[Modeled]` mod-127 breaks binary VOLEitH |
| Merkle-KP800 (depth 20, $d=9$ full path) | 32 | 95,883 / 62,857 B | 104,389 / 68,375 B | `[Modeled]` zero trapdoor; `63–104 KB` + epoch delay |

*Table 6. MOLE presentation-proof Pareto frontier comparing compiled multishow `vole-mole-rs` v2 builds with proved 32-byte One-Tree leaves and standard `46,591 B` `pkc` alongside experimental `rvoleith`, single-show bound C++23, and `[Modeled]` alternatives from `python/run_all.py`; `v2_mole10` sits at `7,539 B` `IHAT` and `9,359 B` `ACT`.*

**Open Boundaries:** Standardization still requires a full multi-attack audit of `ov-Ip+2`/`+4`, a One-Tree VSC proof for 16-byte leaves, and shared-seed per-anchor Beullens keygen.

---

## 4. Formal Verification and Reproducibility

All Python-generated model tables, Rivain Theorem 1 evaluations, 216 algebraic unit checks, and the $\mathbb{F}_{2^{128}}$ QuickSilver protocol harness in `python/quicksilver_protocol_harness.py` run single-threaded via `python3 -I -B python/run_all.py` using only the Python 3 standard library. Measured benchmark tables reproduce directly from the raw JSON logs. Compiled C++23 benchmarks, upstream tests, and malicious-prover suites reproduce via `python3 cpp_patch/build_and_bench.py --work-dir /tmp/vole_mole_repro --rounds 5 --iters 15` and `python3 cpp_patch/run_tests_and_adversarial.py --work-dir /tmp/vole_mole_repro`. Native Rust feature matrices, paired benchmarks, and V8 WebAssembly audits reproduce via `python3 rust_patch/build_and_test_rust_wasm.py --work-dir /tmp/vole_mole_rs_v2_repro --rounds 3 --iters 10 --warmup 2`.

Machine-checked algebraic, inductive, and byte-conservation theorems live in pure-stdlib Lean `v4.28.0` in [lean/MoleAnalysis.lean](lean/MoleAnalysis.lean):

- **Quadratic polar and symplectic structure:** `Char2Ring.polar_self_zero`, `uov_oil_eval_zero`, `uov_oil_polar_zero`, `mayo_whipping_diagonal_cancellation`, `symplecticPolar_nondegenerate`, `symplectic_radical_trivial`, and `symplectic_isotropic_card_le` (Section 3.1).
- **Binary-tree anchor selector:** `lagrangeChi_eq_true_iff`, `selectorRangeXor_eq_true_iff`, `selector_zero_padding_canonical`, `lagrangeChiExpr_eval_eq`, `lagrangeChiExpr_deg_eq`, `selectorRangeExpr_eval_eq`, `selectorRangeExpr_deg_le`, and `selectorCombineExpr_deg_le` (syntactic degree upper bound $\le b + d_P$, Section 2.3).
- **Carry-lookahead adder:** `cla_matches_nat_add`, `claCarryExpr_eval_eq_claCarry`, `claCarryExpr_deg_eq`, and `claCarryExprPublic_eval_and_deg` (exact integer addition plus syntactic AST degree upper bounds $B + 1$ and $B$, Section 2.3).
- **Wire-byte conservation:** `mole_witness_scaling_conservation`, `mole_witness_scaling_conservation_bitpack`, `mole_1state_keccak_crossover_bitpack`, and `mole_1state_keccak_crossover_p1` (exact $\tau \cdot \Delta W$ scaling and 1,248 / 1,265 B crossovers, Section 2.3).

---

## 5. Primary References

1. T. Zhang and C. Patton, *VOLE-IHAT*, Editor's Internet-Draft, `Moderation-of-unLinkable-Endorsements/internet-drafts` (`df3f48e8`, Dec 10, 2026).
2. T. Zhang, C. Patton, and S. Schlesinger, *VOLE-ACT*, Editor's Internet-Draft, `Moderation-of-unLinkable-Endorsements/internet-drafts` (`df3f48e8`, Dec 10, 2026).
3. S. Schlesinger, D. Jackson, and T. Meunier, *MOLE Architecture / Protocols / HTTP Transport* (`draft-jms-mole-*-01`, Nov 2, 2026); S. Schlesinger, W. Ladd, and D. I. Mohan, *EC-IHAT* (`draft-ladd-mole-ec-ihat-00`); S. Schlesinger, J. Katz, and A. Faz-Hernandez, *EC-ACT* (`draft-schlesinger-mole-ec-act-00`).
4. Cloudflare Research, `cloudflareresearch/vole-mole` (`87af6871`, `PRs #8, #26, #30, #56, #67, #70`); S. Schlesinger, C. Patton, and T. Meunier, `Moderation-of-unLinkable-Endorsements/vole-mole-rs` (`21bf0670`, `PRs #4, #22, #34`).
5. C. Baum et al., *FAEST v3: Algorithm Specifications (Version 3.0)* (`faest-spec-v3.0.pdf`, Sep 1, 2026) and `faest-sign/faest-arch-opt` (`v3.0.0`, `1d833097`); C. Baum et al., *Shorter, Tighter, FAESTer*, CRYPTO 2025 / ePrint 2026/164.
6. C. Baum, M. Beckmann, W. Beullens, S. Mukherjee, and C. Rechberger, *PoMFRIT: Concretely Efficient Blind Signatures Based on VOLE-in-the-Head Proofs and the MAYO Trapdoor*, ePrint 2026/109 (2026).
7. G. Bertoni, J. Daemen, S. Hoffert, S. Mella, M. Peeters, G. Van Assche, and R. Van Keer, *MiniSHAKE*, ePrint 2026/2363 (2026).
8. W. Beullens et al., *UOV: Unbalanced Oil and Vinegar (Version 3.0)* (`pqov/pqov`, `fac2ec1f`, Aug 30, 2026); W. Beullens et al., *MAYO* (NIST R3 Submission, Aug 31, 2026).
9. L. Ran, *Wedges, Oil, and Vinegar: An Analysis of UOV in the Exterior Algebra*, EUROCRYPT 2026 / ePrint 2025/1143.
10. S.-P. Merz and L. Ran, *Attacking UOV-based Signatures with Schur-Macaulay Matrices*, ePrint 2026/2181 (Sep 26, 2026; code `LarsMath/Schur--Macaulay-attack`).
11. M. Ostuzzi, *Geometric Forgeries: Structural Cryptanalysis of MAYO*, ePrint 2026/2247 (Sep 30, 2026).
12. P. Li and S. Tao, *Attacking UOV-based Signatures over Divided Power Algebras*, ePrint 2026/2272 (rev. Nov 14, 2026); P. Li and S. Tao, *Extending the Schur-Macaulay Framework for UOV Attacks via Truncated Polynomial Algebras*, ePrint 2026/2444 (rev. Nov 17, 2026).
13. M. Rivain, *AES-Based Grinding for MPC-in-the-Head Signatures*, ePrint 2026/1625 (Aug 7, 2026).
14. H. Randriambololona, *Bilinear Complexity of Algebras and the Chudnovsky-Chudnovsky Interpolation Method*, Journal of Complexity 28(4), 489–517 (2012).
15. G. Alagic et al., *NIST IR 8610: Status Report on the Second Round of the Additional Digital Signature Schemes* (May 14, 2026); *SDitH v3.0* and *MQOM v3.0* (NIST R3 Submissions, Aug 31, 2026).
16. K. Yang, P. Sarkar, C. Weng, and X. Wang, *QuickSilver: Efficient and Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any Field*, ACM CCS 2021 / ePrint 2021/076.
17. C. Baum et al., *One Tree to Rule Them All: Optimizing GGM Trees and OWFs for Post-Quantum Signatures*, ASIACRYPT 2024 / ePrint 2024/490.
18. D. V. Chudnovsky and G. V. Chudnovsky, *Algebraic Complexities and Algebraic Curves over Finite Fields*, Journal of Complexity 4(4), 285–316 (1988).
19. H. Furue, Y. Ikematsu, Y. Kiyomura, and T. Takagi, *A New Variant of Unbalanced Oil and Vinegar Using Quotient Ring: QR-UOV*, Advances in Cryptology - ASIACRYPT 2021, Part IV, LNCS 13093, pp. 187–217, DOI `10.1007/978-3-030-92068-5_7`, ePrint 2020/1243.
20. W. Beullens, *Compressing UOV/MAYO Public Keys for Free*, ePrint 2026/3081 (Nov 27, 2026).
21. S. Kim, B. Lee, and M. Son, *Shorter VOLE-in-the-Head-based Signatures from Vector Semi-Commitment* (`rVOLEitH`), ACM CCS 2026, pp. 4372–4386, DOI `10.1145/3830454.3846805`, IACR ePrint 2025/1077.
