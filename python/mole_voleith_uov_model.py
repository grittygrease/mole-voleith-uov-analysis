#!/usr/bin/env python3
"""
MOLE (vole-mole) VOLE-in-the-Head, AG-CRT-VOLE, Circuit Compression,
and UOV/MAYO/QR-UOV Structural Cryptanalysis Model.

Zero external dependencies (Python 3 standard library only).
Reproduces 12 directly published cloudflareresearch/vole-mole (87af6871) message
sizes plus 2 derived 128s unbound totals (14/14, 0-byte discrepancy).
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from functools import lru_cache
from itertools import combinations
from typing import Dict, List, Optional, Sequence, Tuple


# =============================================================================
# 1. Exact FAEST v3 / vole-mole VOLEitH Wire-Size Model
# =============================================================================

@dataclass(frozen=True)
class VoleithProfile:
    name: str
    lam: int               # security parameter in bits (128, 192, 256)
    tau: int               # number of BAVC repetitions
    w_grind: int           # Fiat-Shamir grinding bits
    t_open: int            # One-Tree BAVC opening seed threshold
    n_mult_p1: int         # P^1/F_2 CRT-VOLE bilinear gate count (FAEST v3.0.4)
    n_mult_ag: int         # AG-CRT-VOLE gate count (306 / 480 / 666)
    leaf_hash_mult: int = 2  # 2*secpar_bytes for FAEST-EM (leaf_hash::aes_ctr)
    grinding_ctr_bytes: int = 4

    @property
    def secpar_bytes(self) -> int:
        return self.lam // 8

    @property
    def delta_bits(self) -> int:
        return self.lam - self.w_grind

    @property
    def active_tree_leaves(self) -> int:
        max_k = self.delta_bits // self.tau + 1
        min_k = max_k - 1
        n_max = self.delta_bits % self.tau
        n_min = self.tau - n_max
        return (n_max << max_k) + (n_min << min_k)


FAEST_EM_128F = VoleithProfile("FAEST-EM-128f", 128, 17, 8, 105, 312, 306)
FAEST_EM_128S = VoleithProfile("FAEST-EM-128s", 128, 11, 7, 103, 312, 306)
FAEST_EM_192F = VoleithProfile("FAEST-EM-192f", 192, 25, 8, 171, 504, 480)
FAEST_EM_192S = VoleithProfile("FAEST-EM-192s", 192, 16, 8, 162, 504, 480)
FAEST_EM_256F = VoleithProfile("FAEST-EM-256f", 256, 33, 8, 229, 704, 666)
FAEST_EM_256S = VoleithProfile("FAEST-EM-256s", 256, 22, 6, 218, 696, 666)


@dataclass(frozen=True)
class MoleProtocolSpec:
    name: str
    witness_bytes: int
    qs_degree: int
    reuse_crt_witness: bool
    outer_header_bytes: int
    uov_preimage_bytes: int
    keccak_evals: int
    selector_bytes: int
    carry_bytes: int
    other_secret_bytes: int
    expected_128f_msg_bytes: Optional[int] = None
    expected_128s_msg_bytes: Optional[int] = None
    published_128s: bool = True


# Pinned against cloudflareresearch/vole-mole (87af6871: include/vole_mole/{pomfrit,ihat,act}.hpp & docs/perf.md).
# 12 entries are directly published in docs/perf.md / headers; the 2 unbound 128s entries (5293, 8869) are derived
# from the exact FAEST-EM-128s wire formulas and witness lengths.
MOLE_PROTOCOLS: List[MoleProtocolSpec] = [
    MoleProtocolSpec(
        name="PoMFRIT finalize (blind sig)",
        witness_bytes=164,          # r(45) + s(119)
        qs_degree=2,
        reuse_crt_witness=False,    # Patch 0005: separate 16-byte CRT label rows
        outer_header_bytes=64,      # refresher_com(32) + refresher(32)
        uov_preimage_bytes=119,
        keccak_evals=0,
        selector_bytes=0,
        carry_bytes=0,
        other_secret_bytes=45,      # target mask r
        expected_128f_msg_bytes=5643,
        expected_128s_msg_bytes=4339,
    ),
    MoleProtocolSpec(
        name="VOLE-IHAT issue_request",
        witness_bytes=256,          # r(16) + ctx_red(16) + nf(24) + s5,s9(200)
        qs_degree=9,
        reuse_crt_witness=True,
        outer_header_bytes=45,      # commitment t (uov::M = 45)
        uov_preimage_bytes=0,
        keccak_evals=1,
        selector_bytes=0,
        carry_bytes=0,
        other_secret_bytes=56,
        expected_128f_msg_bytes=7317,
        expected_128s_msg_bytes=5557,
    ),
    MoleProtocolSpec(
        name="VOLE-IHAT redeem_request",
        witness_bytes=343,          # r(16) + s(119) + s5,s9(200) + b(8)
        qs_degree=9,
        reuse_crt_witness=True,
        outer_header_bytes=24,      # nullifier nf(24)
        uov_preimage_bytes=119,
        keccak_evals=1,
        selector_bytes=8,
        carry_bytes=0,
        other_secret_bytes=16,
        expected_128f_msg_bytes=8775,
        expected_128s_msg_bytes=6493,
    ),
    MoleProtocolSpec(
        name="VOLE-IHAT unbound_issue_req",
        witness_bytes=232,          # r(16) + nf_key(16) + s5,s9(200)
        qs_degree=9,
        reuse_crt_witness=True,
        outer_header_bytes=45,      # commitment t(45)
        uov_preimage_bytes=0,
        keccak_evals=1,
        selector_bytes=0,
        carry_bytes=0,
        other_secret_bytes=32,
        expected_128f_msg_bytes=6909,   # 6864 proof + 45 t (published)
        expected_128s_msg_bytes=5293,   # derived from FAEST-EM-128s wire formula
        published_128s=False,
    ),
    MoleProtocolSpec(
        name="VOLE-IHAT unbound_redeem_req",
        witness_bytes=559,          # r(16) + nf_key(16) + s(119) + 2x(200) + b(8)
        qs_degree=9,
        reuse_crt_witness=True,
        outer_header_bytes=24,      # nullifier nf(24)
        uov_preimage_bytes=119,
        keccak_evals=2,
        selector_bytes=8,
        carry_bytes=0,
        other_secret_bytes=32,
        expected_128f_msg_bytes=12447,  # 12423 proof + 24 nf (published)
        expected_128s_msg_bytes=8869,   # derived from FAEST-EM-128s wire formula
        published_128s=False,
    ),
    MoleProtocolSpec(
        name="VOLE-ACT issue_request",
        witness_bytes=240,          # r(16) + nf(24) + s5,s9(200)
        qs_degree=9,
        reuse_crt_witness=True,
        outer_header_bytes=32,      # commitment c(32)
        uov_preimage_bytes=0,
        keccak_evals=1,
        selector_bytes=0,
        carry_bytes=0,
        other_secret_bytes=40,
        expected_128f_msg_bytes=7032,
        expected_128s_msg_bytes=5368,
    ),
    MoleProtocolSpec(
        name="VOLE-ACT spend_request",
        witness_bytes=847,          # r(16)+t(8)+x(8)+c(32)+nf'(24)+t'(8)+r'(16)+s(119)+k1(8)+k2(8)+3x200
        qs_degree=9,
        reuse_crt_witness=True,
        outer_header_bytes=64,      # nf(24) + d(8) + c'(32)
        uov_preimage_bytes=119,
        keccak_evals=3,
        selector_bytes=0,
        carry_bytes=16,
        other_secret_bytes=112,
        expected_128f_msg_bytes=17383,
        expected_128s_msg_bytes=12077,
    ),
]


def compute_voleith_proof_breakdown(
    witness_bytes: int,
    qs_degree: int,
    profile: VoleithProfile,
    reuse_crt_witness: bool = True,
    use_crt_masks: bool = True,
    use_ag_crt: bool = False,
    bitpack_cmult: bool = False,
    t_open_override: Optional[int] = None,
) -> Dict[str, int]:
    """Exact byte breakdown matching faest-arch-opt v3.0.0 + vole-mole Patch 0005."""
    sB = profile.secpar_bytes
    tau = profile.tau
    t_open = profile.t_open if t_open_override is None else t_open_override
    leaf_h = profile.leaf_hash_mult * sB

    if use_crt_masks:
        label_bytes = 0 if reuse_crt_witness else sB
        corr_rows_bytes = witness_bytes + label_bytes
        vole_commit_corr = corr_rows_bytes * (tau - 1)
        n_mask = (qs_degree - 1) + 4
        n_mult = profile.n_mult_ag if use_ag_crt else profile.n_mult_p1
        if bitpack_cmult:
            cmult = (n_mask * n_mult + 7) // 8
        else:
            cmult = n_mask * ((n_mult + 7) // 8)
        vole_check_proof = 4 * sB
    else:
        # Classic FAEST v2 / SDitH v3 subfield bit-by-bit masks (no CRT)
        qs_mask_bytes = (qs_degree - 1) * sB
        vchk_bytes = sB + 2  # lambda + 16 bits
        corr_rows_bytes = witness_bytes + qs_mask_bytes + vchk_bytes
        vole_commit_corr = corr_rows_bytes * (tau - 1)
        cmult = 0
        vole_check_proof = vchk_bytes

    witness_d = witness_bytes
    qs_proof = (qs_degree - 1) * sB
    bavc_open = tau * leaf_h + t_open * sB
    tail = sB + 16 + profile.grinding_ctr_bytes  # delta + iv_pre + grinding_ctr

    total = (
        vole_commit_corr
        + cmult
        + vole_check_proof
        + witness_d
        + qs_proof
        + bavc_open
        + tail
    )
    return {
        "vole_commit_corr": vole_commit_corr,
        "cmult": cmult,
        "vole_check_proof": vole_check_proof,
        "witness_d": witness_d,
        "qs_proof": qs_proof,
        "bavc_open": bavc_open,
        "tail": tail,
        "total_proof": total,
        "n_mask": (qs_degree - 1) + 4 if use_crt_masks else 0,
        "n_mult": (profile.n_mult_ag if use_ag_crt else profile.n_mult_p1) if use_crt_masks else 0,
    }


def verify_upstream_mole_sizes() -> Tuple[int, int, int, int]:
    """
    Verify 0-byte match against 12 directly published cloudflareresearch/vole-mole
    (87af6871) wire sizes plus 2 derived 128s unbound totals (14/14 total).
    Returns (pub_passed, pub_total, derived_passed, derived_total).
    """
    pub_passed = 0
    pub_total = 0
    der_passed = 0
    der_total = 0
    for spec in MOLE_PROTOCOLS:
        # Verify internal witness accounting
        calc_wit = (
            spec.uov_preimage_bytes
            + spec.keccak_evals * 200
            + spec.selector_bytes
            + spec.carry_bytes
            + spec.other_secret_bytes
        )
        assert calc_wit == spec.witness_bytes, f"{spec.name}: witness sum {calc_wit} != {spec.witness_bytes}"

        for prof, expected, is_pub in [
            (FAEST_EM_128F, spec.expected_128f_msg_bytes, True),
            (FAEST_EM_128S, spec.expected_128s_msg_bytes, spec.published_128s),
        ]:
            if expected is None:
                continue
            bd = compute_voleith_proof_breakdown(
                spec.witness_bytes, spec.qs_degree, prof, spec.reuse_crt_witness
            )
            got = bd["total_proof"] + spec.outer_header_bytes
            assert got == expected, f"{spec.name} ({prof.name}): got {got}, expected {expected}"
            if is_pub:
                pub_total += 1
                pub_passed += 1
            else:
                der_total += 1
                der_passed += 1
    assert (pub_passed, pub_total, der_passed, der_total) == (12, 12, 2, 2)
    return pub_passed, pub_total, der_passed, der_total


# =============================================================================
# 2. Exact One-Tree BAVC Occupancy, t=3 Collapse & Degree-d Soundness Audit
# =============================================================================

def faest_pos_in_tree_1idx(i: int, j: int, tau: int, tau1: int, k: int, L: int) -> int:
    """Verbatim FAEST v3 pos_in_tree converted to 1-indexed binary heap node."""
    half = 1 << (k - 1)
    if j < half:
        return L + tau * j + i
    mask = half - 1
    return L + tau * half + tau1 * (j & mask) + i


def encode_leaf_1idx(node_1idx: int, max_depth: int = 30) -> Tuple[int, int]:
    d = node_1idx.bit_length() - 1
    bits = node_1idx ^ (1 << d)
    return (bits << (max_depth - d), d)


def one_tree_open_size_faest(tau: int, delta_bits: int, indices: Sequence[int]) -> int:
    """Exact O(tau log tau) One-Tree opening node count matching FAEST v3 bavc_open."""
    max_k = delta_bits // tau + 1
    min_k = max_k - 1
    tau1 = delta_bits % tau
    if tau1 == 0:
        # All tau trees have identical depth min_k
        k = min_k
        tau1_eff = tau
        L = tau << min_k
    else:
        k = max_k
        tau1_eff = tau1
        L = (tau1 << max_k) + ((tau - tau1) << min_k)

    encoded = []
    for i, j in enumerate(indices):
        if tau1 == 0:
            u = L + tau * j + i
        else:
            u = faest_pos_in_tree_1idx(i, j, tau, tau1_eff, k, L)
        encoded.append(encode_leaf_1idx(u))
    encoded.sort()
    b_prev, d_prev = encoded[0]
    nh = 1 + d_prev
    for idx in range(1, len(encoded)):
        b_cur, d_cur = encoded[idx]
        x = b_prev ^ b_cur
        lca_d = 30 - x.bit_length()
        nh += d_cur - lca_d
        b_prev = b_cur
    return nh - 2 * len(encoded) + 1


def floor_outward_2(val: float) -> float:
    """Floor a security lower bound outward to 2 decimal places (never round inward)."""
    return math.floor(val * 100.0) / 100.0


def rivain_cipherpow_thm1_bound(
    eps_log2: float,
    w: int,
    log2_q_e: float = 127.0,
    log2_q_h0: float = 124.0,
    log2_q_h1: float = 127.0,
    lam: int = 128,
    kappa: int = 127,
    theta: int = 95,
    ell: int = 32,
) -> Dict[str, float]:
    """
    Evaluate the complete classical ICM+ROM bound of Rivain (ePrint 2026/1625,
    Theorem 1 & Section 5.2 Configuration 2) for 2-call CipherPoW with
    key-selector domain-separated keys (kappa = 127 bits, k0 || 0 and k1 || 1),
    transcript-derived plaintext prefixes (theta = 95 bits) plus plaintext
    selector bit 1 (disjoint from VOLEitH PRG/BAVC plaintexts with bit 0),
    ell = 32-bit counter, and H1 hashing both ciphertexts (c0 || c1):

        eps' <= eps * [ (4/3)*Q_E/2^w + mu*2^ell*Q_E/2^lam + mu*2^ell*alpha
                        + mu*Q_E*Q_{H0}^3/2^(2*(kappa+theta))
                        + Q_{H0}*Q_E^2/2^(2*(kappa+theta)+2)
                        + 5*(1+alpha)*Q_{H1}/2^lam ] + p_{mu+1},

    with alpha = Q_E / (2^lam - Q_E) and p_{mu+1} <= C(2*Q_{H0}, mu+1) / 2^(mu*kappa).
    Minimizes over integer mu >= 1 and returns effective security log2(Q_E / eps')
    plus total non-leading overhead (collision terms AND p_{mu+1}) in bits.
    """
    assert log2_q_e < lam, "Q_E must lie strictly below 2^lam"
    alpha_log = log2_q_e - math.log2(float(1 << lam) - (2.0 ** log2_q_e))
    best_tot_log = float("inf")
    best_mu = 1
    t1_lead = math.log2(4.0 / 3.0) + log2_q_e - float(w)
    lead_tot_log = eps_log2 + t1_lead

    for mu in range(1, 200):
        t2 = math.log2(mu) + ell + log2_q_e - lam
        t3 = math.log2(mu) + ell + alpha_log
        t4 = math.log2(mu) + log2_q_e + 3.0 * log2_q_h0 - 2.0 * (kappa + theta)
        t5 = log2_q_h0 + 2.0 * log2_q_e - (2.0 * (kappa + theta) + 2.0)
        t6 = math.log2(5.0) + math.log2(1.0 + (2.0 ** alpha_log)) + log2_q_h1 - lam
        terms = [t1_lead, t2, t3, t4, t5, t6]
        m_t = max(terms)
        br_log = m_t + math.log2(sum(2.0 ** (t - m_t) for t in terms))
        log2_fact = math.lgamma(mu + 2) / math.log(2.0)
        p_log = (mu + 1) * (1.0 + log2_q_h0) - log2_fact - mu * kappa
        a_log = eps_log2 + br_log
        m_tot = max(a_log, p_log)
        tot_log = m_tot + math.log2(2.0 ** (a_log - m_tot) + 2.0 ** (p_log - m_tot))
        if tot_log < best_tot_log:
            best_tot_log = tot_log
            best_mu = mu

    best_overhead = best_tot_log - lead_tot_log
    eff_sec_exact = log2_q_e - best_tot_log
    leading_only_exact = -eps_log2 + w - math.log2(4.0 / 3.0)
    return {
        "eff_sec_exact": eff_sec_exact,
        "eff_sec_floor": floor_outward_2(eff_sec_exact),
        "leading_only_exact": leading_only_exact,
        "leading_only_floor": floor_outward_2(leading_only_exact),
        "collision_overhead_bits": best_overhead,
        "opt_mu": float(best_mu),
    }


def naive_aes_inv_attack_cost(d: int = 9, zero_prefix_bits: int = 96, h2_aes_eq: int = 16) -> Dict[str, float]:
    """
    Known-key AES^{-1} inversion cost against naive AES_k(ctr || 0^96) directly
    emitting chall3 on d planted Vieta roots.
    Per h2 trial, attacker tests all d planted roots via d AES^{-1} calls:
      - Classical expected h2 trials = 2^96 / d
      - Classical expected AES^{-1} calls = d * (2^96 / d) = 2^96.00 (independent of d)
      - Classical total AES-eq work (h2 = 16 AES-eq + d AES^{-1}) = (16 + d) * 2^96 / d
      - Grover search over h2: (pi/4) * sqrt(2^96 / d) queries (46.06 b at d=9),
        costing d * queries = 49.23 b AES^{-1} calls (dominating forward-only 62.06 b).
    """
    aes_inv_bits = float(zero_prefix_bits)
    total_aes_eq_exact = zero_prefix_bits + math.log2((h2_aes_eq + d) / float(d))
    grover_queries_exact = math.log2(math.pi / 4.0) + 0.5 * (float(zero_prefix_bits) - math.log2(d))
    grover_aes_inv_exact = grover_queries_exact + math.log2(d)
    return {
        "aes_inv_calls_bits": floor_outward_2(aes_inv_bits),
        "total_aes_eq_exact": total_aes_eq_exact,
        "total_aes_eq_floor": floor_outward_2(total_aes_eq_exact),
        "grover_query_bits": floor_outward_2(grover_queries_exact),
        "grover_aes_inv_bits": floor_outward_2(grover_aes_inv_exact),
    }


def audit_mole_bavc_and_soundness(
    trials: int = 20000,
    cond_trials: int = 3000,
    seed: int = 20261210,
) -> Dict[str, dict]:
    """
    Verify One-Tree p2 (trials samples), t=2/3/4 conditional clustering collapse
    (cond_trials empirical samples), distinct Vieta tuples, full Rivain Thm. 1
    classical CipherPoW bounds, and separated Grover query vs AES-call estimates.
    """
    rng = random.Random(seed)
    results: Dict[str, dict] = {}
    # Share exact Monte Carlo draws across profiles with identical One-Tree geometry (tau, db)
    tree_cache: Dict[Tuple[int, int], Tuple[List[int], List[int], List[int], List[int], List[int]]] = {}

    def get_tree_samples(tau: int, db: int) -> Tuple[List[int], List[int], List[int], List[int], List[int]]:
        key = (tau, db)
        if key not in tree_cache:
            max_k = db // tau + 1
            min_k = max_k - 1
            tau1 = db % tau
            ks = ([min_k] * tau) if tau1 == 0 else ([max_k] * tau1 + [min_k] * (tau - tau1))
            sizes = [one_tree_open_size_faest(tau, db, [rng.randrange(1 << k) for k in ks]) for _ in range(trials)]
            s_t2 = [one_tree_open_size_faest(tau, db, [0, 0] + [rng.randrange(1 << k) for k in ks[2:]]) for _ in range(cond_trials)]
            s_t3 = [one_tree_open_size_faest(tau, db, [0, 0, 0] + [rng.randrange(1 << k) for k in ks[3:]]) for _ in range(cond_trials)]
            s_t4 = [one_tree_open_size_faest(tau, db, [0, 0, 0, 0] + [rng.randrange(1 << k) for k in ks[4:]]) for _ in range(cond_trials)]
            v9 = [one_tree_open_size_faest(tau, db, [j] * tau) for j in range(9)]
            tree_cache[key] = (sizes, s_t2, s_t3, s_t4, v9)
        return tree_cache[key]

    configs = [
        ("MOLE-128f (w=8, T=105, SHAKE)", 17, 120, 8, 105, [2, 7, 9, 16, 32]),
        ("MOLE-128f-CipherPoW-repair (w=12, T=105)", 17, 120, 12, 105, [9]),
        ("MOLE-128f-CipherPoW-tight (w=12, T=99)", 17, 120, 12, 99, [9]),
        ("MOLE-128f-CipherPoW-d32-w5 (w=13, T=99)", 17, 120, 13, 99, [32]),
        ("MOLE-128f-CipherPoW-d32-w6 (w=14, T=99)", 17, 120, 14, 99, [32]),
        ("MOLE-128s (w=7, T=103, SHAKE)", 11, 121, 7, 103, [2, 7, 9, 16, 32]),
        ("MOLE-128s-CipherPoW-repair (w=11, T=103)", 11, 121, 11, 103, [9]),
        ("MOLE-128s-CipherPoW-tight (w=11, T=101)", 11, 121, 11, 101, [9]),
        ("MOLE-128s-CipherPoW-d32-w5 (w=12, T=101)", 11, 121, 12, 101, [32]),
        ("MOLE-128s-CipherPoW-d32-w6 (w=13, T=101)", 11, 121, 13, 101, [32]),
    ]
    for label, tau, db, w_grind, t_open, degs in configs:
        sizes, s_t2, s_t3, s_t4, vieta9_opens = get_tree_samples(tau, db)
        mean = sum(sizes) / len(sizes)
        std = math.sqrt(sum((x - mean) ** 2 for x in sizes) / len(sizes))
        p2 = sum(1 for x in sizes if x <= t_open) / len(sizes)
        neg_log2_p2 = -math.log2(p2) if p2 > 0 else float("inf")
        # Rivain (ePrint 2026/1625, Figs. 1/4, Thm. 1) 2-call CipherPoW derives both keys
        # (k0, k1) and domain-separated plaintext prefixes (p0, p1) from h2 via H0, checks
        # (w - 1) zero bits in c0 ^ c1 (2 AES calls per counter -> 2^w AES calls/hit), then
        # derives all delta_bits via H1 (SHAKE128) on winning hits only.
        is_cipherpow = "CipherPoW" in label
        exp_calls = (1 << w_grind) / p2 if p2 > 0 else float("inf")
        p2_t2 = sum(1 for x in s_t2 if x <= t_open) / len(s_t2)
        p2_t3 = sum(1 for x in s_t3 if x <= t_open) / len(s_t3)
        p2_t4 = sum(1 for x in s_t4 if x <= t_open) / len(s_t4)

        sha_to_aes_bits = 0.0 if is_cipherpow else 4.0  # ~16x SHAKE128-to-AES gate ratio
        deg_table = {}
        for d in degs:
            eff_bits = db + w_grind
            eps_log2 = math.log2(d) - float(db)
            if is_cipherpow:
                # Candidate trials check (w - 1) zero bits (2^(db + w - 1) / d candidates).
                # Full Rivain Thm. 1 classical ICM+ROM bound at balanced ceiling (2^127, 2^124, 2^127)
                # including 4/3 leading factor, all collision terms, and p_{mu+1}.
                riv = rivain_cipherpow_thm1_bound(eps_log2, w_grind, log2_q_e=127.0, log2_q_h0=124.0, log2_q_h1=127.0)
                cand_trials = eff_bits - 1.0 - math.log2(d)
                # Separate Grover query estimate (oracle calls) from Grover AES-call estimate (2 AES/iter):
                grover_queries = 0.5 * cand_trials + math.log2(math.pi / 4.0)
                grover_aes = grover_queries + 1.0
                deg_table[d] = {
                    "eff_bits": eff_bits,
                    "ro_query_bits": None,
                    "cand_trial_bits": floor_outward_2(cand_trials),
                    "rivain_thm1_bits": riv["eff_sec_floor"],
                    "rivain_thm1_exact": riv["eff_sec_exact"],
                    "rivain_collision_overhead": riv["collision_overhead_bits"],
                    "aes_eq_bits": riv["eff_sec_floor"],
                    "grover_query_bits": floor_outward_2(grover_queries),
                    "grover_aes_bits": floor_outward_2(grover_aes),
                }
            else:
                ro_bits = eff_bits - math.log2(d)
                aes_eq = ro_bits + sha_to_aes_bits
                grover_queries = 0.5 * ro_bits + math.log2(math.pi / 4.0)
                deg_table[d] = {
                    "eff_bits": eff_bits,
                    "ro_query_bits": floor_outward_2(ro_bits),
                    "cand_trial_bits": floor_outward_2(ro_bits),
                    "rivain_thm1_bits": None,
                    "rivain_thm1_exact": None,
                    "rivain_collision_overhead": None,
                    "aes_eq_bits": floor_outward_2(aes_eq),
                    "grover_query_bits": floor_outward_2(grover_queries),
                    "grover_aes_bits": None,
                }
        results[label] = {
            "tau": tau,
            "active_bits": db,
            "w_grind": w_grind,
            "t_open": t_open,
            "trials": trials,
            "cond_trials": cond_trials,
            "mean": mean,
            "std": std,
            "p2": p2,
            "neg_log2_p2": neg_log2_p2,
            "w_tot": w_grind + neg_log2_p2,
            "exp_trials": exp_calls,
            "p2_t2": p2_t2,
            "p2_t3": p2_t3,
            "p2_t4": p2_t4,
            "vieta9_open_min": min(vieta9_opens),
            "vieta9_open_max": max(vieta9_opens),
            "open_all_zero": vieta9_opens[0],
            "deg_soundness": deg_table,
        }
    return results


# =============================================================================
# 3. Algebraic Unit Checks for Proposed MOLE Circuit Compressions
# =============================================================================

GF128_MOD = (1 << 128) | 0x87  # x^128 + x^7 + x^2 + x + 1 (FAEST GF(2^128))


def gf128_mul(a: int, b: int) -> int:
    """Fast GF(2^128) multiplication modulo x^128 + x^7 + x^2 + x + 1 using bit-skipping."""
    if a == 0 or b == 0:
        return 0
    if a == 1:
        return b
    if b == 1:
        return a
    # Carryless product via 4-bit nibble lookup on b (4x fewer iterations in Python)
    t = [0, a, a << 1, (a << 1) ^ a]
    t4 = a << 2
    t.extend([t4, t4 ^ t[1], t4 ^ t[2], t4 ^ t[3]])
    t8 = a << 3
    t.extend([t8, t8 ^ t[1], t8 ^ t[2], t8 ^ t[3], t8 ^ t[4], t8 ^ t[5], t8 ^ t[6], t8 ^ t[7]])
    raw = 0
    shift = 0
    while b:
        nib = b & 0xF
        if nib:
            raw ^= t[nib] << shift
        b >>= 4
        shift += 4
    # Fast modular reduction mod x^128 + x^7 + x^2 + x + 1:
    # Since x^128 = x^7 + x^2 + x + 1, folding high 128 bits takes 2 shifts!
    hi = raw >> 128
    lo = raw & ((1 << 128) - 1)
    if hi:
        # Fold hi * (x^7 + x^2 + x + 1)
        r = (hi << 7) ^ (hi << 2) ^ (hi << 1) ^ hi
        hi2 = r >> 128
        lo ^= r & ((1 << 128) - 1)
        if hi2:
            lo ^= (hi2 << 7) ^ (hi2 << 2) ^ (hi2 << 1) ^ hi2
    return lo


def qs_poly_mul(p: Sequence[int], q: Sequence[int]) -> List[int]:
    """Multiply two QuickSilver MAC polynomials over GF(2^128)[Delta]."""
    out = [0] * (len(p) + len(q) - 1)
    for i, pi in enumerate(p):
        if pi == 0:
            continue
        for j, qj in enumerate(q):
            if qj:
                out[i + j] ^= gf128_mul(pi, qj)
    return out


def qs_poly_lift(p: Sequence[int], target_deg: int) -> List[int]:
    """Lift a degree-d QuickSilver polynomial to target_deg >= d by multiplying by Delta^(target_deg - d)."""
    d = len(p) - 1
    assert target_deg >= d
    shift = target_deg - d
    return [0] * shift + list(p)


def qs_poly_add(p: Sequence[int], q: Sequence[int]) -> List[int]:
    """Add two QuickSilver polynomials, lifting the lower-degree one by Delta^(d_max - d_min)."""
    d = max(len(p), len(q)) - 1
    pl = qs_poly_lift(p, d)
    ql = qs_poly_lift(q, d)
    return [a ^ b for a, b in zip(pl, ql)]


def qs_poly_eval(p: Sequence[int], delta: int) -> int:
    acc = 0
    for coeff in reversed(p):
        acc = gf128_mul(acc, delta) ^ coeff
    return acc


def verify_binary_tree_anchor_selector(num_trials: int = 128, seed: int = 42) -> Dict[str, int]:
    """
    Algebraic identity and invalid-witness unit checks in GF(2^128)[Delta] for the
    proposed 6-bit Binary-Tree Anchor Selector for VOLE-IHAT (N <= 64, degree 6 + 2 = 8 <= 9;
    7-bit reaches degree 9 for N <= 128; N > 128 requires intermediate tree layers),
    including 2 degree-1 zero-padding constraints on unused bits 6 and 7.

    Note: Checks verifier-side Q-evaluations against truncated prover polynomials
    (degree < d) over GF(2^128), NOT a complete VOLE commitment / Fiat-Shamir
    protocol execution or malicious-prover soundness proof.
    """
    rng = random.Random(seed)
    honest_pass = 0
    cheat_reject = 0
    pad_reject = 0
    gf_muls_tree_naive = 0
    gf_muls_tree_opt = 0

    for trial in range(num_trials):
        N = rng.randint(1, 64)
        delta = rng.getrandbits(128) or 1
        u_hon = rng.randrange(N)
        P_evals = [rng.getrandbits(128) for _ in range(N)]
        P_polys = [[rng.getrandbits(128), rng.getrandbits(128), v] for v in P_evals]
        target_val = P_evals[u_hon]

        def run_selector_qs(byte_val: int) -> bool:
            nonlocal gf_muls_tree_naive, gf_muls_tree_opt
            # Commit all 8 bits of the 1-byte selector witness: bits 0..5 index, bits 6..7 zero pad
            x_polys = [[rng.getrandbits(128), (byte_val >> j) & 1] for j in range(8)]
            # Build 64 Lagrange indicators via depth-6 binary MUX tree (MSB first so level[u] = chi_u(x))
            level = [[1]]  # degree 0 constant 1
            muls_naive = 0
            muls_opt = 0
            for j in reversed(range(6)):
                xj = x_polys[j]
                one_plus_xj = [xj[0], xj[1] ^ 1]
                nxt = []
                for node in level:
                    # Optimized: branch1 = node * x_j, branch0 = node * Delta + branch1 (halves tree muls!)
                    br1 = qs_poly_mul(node, xj)
                    br0 = qs_poly_add(qs_poly_lift(node, len(node)), br1)
                    assert br0 == qs_poly_mul(node, one_plus_xj)
                    nxt.append(br0)
                    nxt.append(br1)
                    muls_naive += 2 * (len(node) - 1)
                    muls_opt += (len(node) - 1)
                level = nxt
            gf_muls_tree_naive = muls_naive
            gf_muls_tree_opt = muls_opt
            assert len(level) == 64
            assert all(len(chi) == 7 for chi in level)  # syntactic degree 6

            # Range constraint: sum_{u=0}^{N-1} chi_u(x) + 1 = 0 (degree 6)
            range_poly = [0] * 7
            for u in range(N):
                range_poly = qs_poly_add(range_poly, level[u])
            range_poly[6] ^= 1

            # Signature constraint: sum_{u=0}^{N-1} chi_u(x) * l(P_u(s)) + target = 0 (degree 8)
            sig_poly = [0] * 9
            for u in range(N):
                sig_poly = qs_poly_add(sig_poly, qs_poly_mul(level[u], P_polys[u]))
            sig_poly[8] ^= target_val

            # Verifier-side Q-evaluation at random Delta against truncated degree-<d proof polynomials
            # (prover omits the top degree-d coefficient which must vanish).
            q_bits = [qs_poly_eval(xp, delta) for xp in x_polys]
            # Degree-1 zero-padding check: verifier tests Q(x_pad) == A_0 (i.e., x_pad * Delta == 0).
            ver_pad_ok = ((q_bits[6] ^ x_polys[6][0]) == 0) and ((q_bits[7] ^ x_polys[7][0]) == 0)
            q_level = [1]
            for j in reversed(range(6)):
                qj = q_bits[j]
                q1j = qj ^ delta
                q_nxt = []
                for node_q in q_level:
                    q_nxt.append(gf128_mul(node_q, q1j))
                    q_nxt.append(gf128_mul(node_q, qj))
                q_level = q_nxt
            delta_pow6 = 1
            for _ in range(6):
                delta_pow6 = gf128_mul(delta_pow6, delta)
            delta_pow8 = gf128_mul(delta_pow6, gf128_mul(delta, delta))
            ver_range = delta_pow6
            for u in range(N):
                ver_range ^= q_level[u]
            assert ver_range == qs_poly_eval(range_poly, delta)
            ver_range_ok = (ver_range ^ qs_poly_eval(range_poly[:6], delta)) == 0

            ver_sig = gf128_mul(target_val, delta_pow8)
            for u in range(N):
                ver_sig ^= gf128_mul(q_level[u], qs_poly_eval(P_polys[u], delta))
            assert ver_sig == qs_poly_eval(sig_poly, delta)
            ver_sig_ok = (ver_sig ^ qs_poly_eval(sig_poly[:8], delta)) == 0
            return ver_pad_ok and ver_range_ok and ver_sig_ok

        assert run_selector_qs(u_hon)
        honest_pass += 1

        # Adversarial trial 1: out-of-range index u in [N, 63] if N < 64, else wrong anchor
        if N < 64:
            u_bad = rng.randrange(N, 64)
        else:
            u_bad = (u_hon + 1) % 64
        assert not run_selector_qs(u_bad)
        cheat_reject += 1

        # Adversarial trial 2: nonzero unused padding bits (bit 6 or bit 7 set on honest index)
        u_pad_bad = u_hon | (1 << (6 + (trial % 2)))
        assert not run_selector_qs(u_pad_bad)
        pad_reject += 1

    # Combine cost: each qs_bit<6> (6 GF128 MACs + 1 F2 bit) * qs_val<2> (3 GF128 coeffs) = 6*3 = 18 GF128 muls
    combine_muls_n64 = 64 * 6 * 3
    return {
        "honest_pass": honest_pass,
        "cheat_reject": cheat_reject,
        "pad_reject": pad_reject,
        "witness_bytes_saved": 7,  # 8 B one-hot -> 1 B binary (single-layer supports N <= 128 at deg 9)
        "constraints_old": 128,    # 64 bit/zero + 63 parity + 1 weight (src/ihat/circuit.hpp)
        "constraints_new": 9,      # 6 bit + 2 zero-pad + 1 degree-6 range-sum
        "selector_degree": 8,      # 6 + 2 <= 9
        "extra_gf_muls_n64_opt": gf_muls_tree_opt + combine_muls_n64,      # 258 + 1152 = 1410
        "extra_gf_muls_n64_naive": gf_muls_tree_naive + combine_muls_n64,  # 516 + 1152 = 1668
    }


def verify_8bit_carry_lookahead_adder(num_trials: int = 200, seed: int = 99) -> Dict[str, int]:
    """
    Algebraic identity and invalid-witness unit checks in GF(2^128)[Delta] for the
    proposed 8-bit Carry-Lookahead credit-conservation circuit for VOLE-ACT spend
    (t + x = t' + d, syntactic degree <= 9). Reduces carry witness from 16 B (128 bits)
    to 2 B (14 inter-byte carry bits + 2 unused padding bits pinned to zero via degree-1
    constraints). Checks verifier-side Q-evaluations against truncated degree-<d prover
    polynomials on every trial for both adders (including public d in t' + d).

    Note: Unit checks over GF(2^128)[Delta], NOT a complete VOLE commitment /
    Fiat-Shamir protocol execution or malicious-prover soundness proof.
    """
    rng = random.Random(seed)
    honest_pass = 0
    cheat_reject = 0
    pad_reject = 0
    max_observed_deg = 0
    pub_d_byte0_max_deg = 0
    pub_d_overall_max_deg = 0

    def cla_64_qs(
        a_polys: List[List[int]],
        b_polys: List[List[int]],
        carry_polys: List[List[int]],  # 7 committed inter-byte carries k_8, k_16, ..., k_56
        track_pub_d: bool = False,
    ) -> Tuple[List[List[int]], List[List[int]], int]:
        """Returns (sum_polys[0..64], carry_check_constraints[0..6], gf128_muls)."""
        nonlocal max_observed_deg, pub_d_byte0_max_deg, pub_d_overall_max_deg
        sum_polys: List[List[int]] = []
        checks: List[List[int]] = []
        gf_muls = 0
        cin = [0]  # degree-0 constant 0 for byte 0
        for blk in range(8):
            c = cin
            for bit in range(8):
                idx = 8 * blk + bit
                ai = a_polys[idx]
                bi = b_polys[idx]
                p = qs_poly_add(ai, bi)       # degree 1
                g = qs_poly_mul(ai, bi)       # degree 2 (secret b) or degree 1 (public b)
                gf_muls += (len(ai) - 1) * (len(bi) - 1)
                s_bit = qs_poly_add(p, c)
                max_observed_deg = max(max_observed_deg, len(s_bit) - 1)
                sum_polys.append(s_bit)
                pc = qs_poly_mul(p, c)
                gf_muls += (len(p) - 1) * (len(c) - 1)
                c = qs_poly_add(g, pc)
                max_observed_deg = max(max_observed_deg, len(c) - 1)
                if track_pub_d:
                    pub_d_overall_max_deg = max(pub_d_overall_max_deg, len(c) - 1)
                    if blk == 0:
                        pub_d_byte0_max_deg = max(pub_d_byte0_max_deg, len(c) - 1)
            if blk < 7:
                checks.append(qs_poly_add(c, carry_polys[blk]))
                cin = carry_polys[blk]
            else:
                sum_polys.append(c)  # bit 64 = final carry k_64 (degree <= 9), zero witness bit
        return sum_polys, checks, gf_muls

    def byte_carries_7(a: int, b: int) -> List[int]:
        carries = []
        c = 0
        for i in range(64):
            ai = (a >> i) & 1
            bi = (b >> i) & 1
            c = (ai & bi) | (ai & c) | (bi & c)
            if (i + 1) % 8 == 0 and i < 63:
                carries.append(c)
        return carries

    gf_muls_secret_both = 0
    gf_muls_public_d = 0

    for trial in range(num_trials):
        if trial == 0:
            t_val = (1 << 64) - 1
            x_val = (1 << 63)
            d_val = (1 << 63) + 12345
        elif trial == 1:
            t_val, x_val, d_val = 1, 0, 1
        else:
            t_val = rng.getrandbits(64)
            x_val = rng.getrandbits(64)
            lo = max(0, t_val + x_val - ((1 << 64) - 1))
            hi = min((1 << 64) - 1, t_val + x_val)
            d_val = rng.randint(lo, hi)
        t_next = t_val + x_val - d_val
        assert 0 <= t_next < (1 << 64)

        k1_bits = byte_carries_7(t_val, x_val)
        k2_bits = byte_carries_7(t_next, d_val)

        def make_bits(val: int, public: bool = False) -> List[List[int]]:
            if public:
                return [[(val >> i) & 1] for i in range(64)]
            return [[rng.getrandbits(128), (val >> i) & 1] for i in range(64)]

        t_p = make_bits(t_val)
        x_p = make_bits(x_val)
        tn_p = make_bits(t_next)
        d_p_sec = make_bits(d_val, public=False)
        d_p_pub = make_bits(d_val, public=True)
        # 2-byte carry vector: 14 active inter-byte carries + 2 zero-padded spare bits
        k1_p = [[rng.getrandbits(128), b] for b in k1_bits]
        k2_p = [[rng.getrandbits(128), b] for b in k2_bits]
        pad_p = [[rng.getrandbits(128), 0], [rng.getrandbits(128), 0]]

        s1, chk1, m1 = cla_64_qs(t_p, x_p, k1_p)
        s2_sec, chk2_sec, m2_sec = cla_64_qs(tn_p, d_p_sec, k2_p)
        s2_pub, chk2_pub, m2_pub = cla_64_qs(tn_p, d_p_pub, k2_p, track_pub_d=True)
        gf_muls_secret_both = m1 + m2_sec
        gf_muls_public_d = m1 + m2_pub

        def eval_adder_q(
            a_polys: List[List[int]],
            b_polys: List[List[int]],
            carry_polys: List[List[int]],
            sum_polys: List[List[int]],
            checks: List[List[int]],
            d_pows: List[int],
            delta: int,
        ) -> Tuple[List[Tuple[int, int]], bool]:
            """Evaluate verifier Q-wires for one 64-bit CLA adder and verify truncated carry checks."""
            qa = [qs_poly_eval(p, delta) for p in a_polys]
            qb = [qs_poly_eval(p, delta) for p in b_polys]
            b_deg = len(b_polys[0]) - 1
            qk = [qs_poly_eval(p, delta) for p in carry_polys]
            sum_qs: List[Tuple[int, int]] = []
            c_q = 0
            c_deg = 0
            chks_ok = True
            for blk in range(8):
                for bit in range(8):
                    idx = 8 * blk + bit
                    p_deg = max(1, b_deg)
                    p_q = gf128_mul(qa[idx], d_pows[p_deg - 1]) ^ gf128_mul(qb[idx], d_pows[p_deg - b_deg])
                    g_deg = 1 + b_deg
                    g_q = gf128_mul(qa[idx], qb[idx])
                    s_deg = max(p_deg, c_deg)
                    s_q = gf128_mul(p_q, d_pows[s_deg - p_deg]) ^ gf128_mul(c_q, d_pows[s_deg - c_deg])
                    assert s_q == qs_poly_eval(sum_polys[idx], delta)
                    sum_qs.append((s_q, s_deg))
                    pc_q = gf128_mul(p_q, c_q)
                    pc_deg = p_deg + c_deg
                    next_deg = max(g_deg, pc_deg)
                    c_q = gf128_mul(g_q, d_pows[next_deg - g_deg]) ^ gf128_mul(pc_q, d_pows[next_deg - pc_deg])
                    c_deg = next_deg
                if blk < 7:
                    chk_q = c_q ^ gf128_mul(qk[blk], d_pows[c_deg - 1])
                    assert chk_q == qs_poly_eval(checks[blk], delta)
                    # Verifier checks Q(chk) against truncated prover polynomial checks[blk][:-1] (top coeff must be 0)
                    if (chk_q ^ qs_poly_eval(checks[blk][:-1], delta)) != 0:
                        chks_ok = False
                    c_q = qk[blk]
                    c_deg = 1
                else:
                    assert c_q == qs_poly_eval(sum_polys[64], delta)
                    sum_qs.append((c_q, c_deg))
            return sum_qs, chks_ok

        def verifier_accepts_conservation(
            a1: List[List[int]],
            b1: List[List[int]],
            ck1: List[List[int]],
            sum1: List[List[int]],
            ch1: List[List[int]],
            a2: List[List[int]],
            b2: List[List[int]],
            ck2: List[List[int]],
            sum2: List[List[int]],
            ch2: List[List[int]],
            pad_polys: List[List[int]],
            delta: int,
        ) -> bool:
            d_pows = [1]
            for _ in range(9):
                d_pows.append(gf128_mul(d_pows[-1], delta))
            sq1, ok1 = eval_adder_q(a1, b1, ck1, sum1, ch1, d_pows, delta)
            sq2, ok2 = eval_adder_q(a2, b2, ck2, sum2, ch2, d_pows, delta)
            # Conservation diffs: verifier checks Q(sum1[i] ^ sum2[i]) against truncated degree-<d prover diff
            cons_ok = True
            for i in range(65):
                diff_poly = qs_poly_add(sum1[i], sum2[i])
                q1, d1 = sq1[i]
                q2, d2 = sq2[i]
                dm = max(d1, d2)
                diff_q = gf128_mul(q1, d_pows[dm - d1]) ^ gf128_mul(q2, d_pows[dm - d2])
                assert diff_q == qs_poly_eval(diff_poly, delta)
                if (diff_q ^ qs_poly_eval(diff_poly[:-1], delta)) != 0:
                    cons_ok = False
            # Degree-1 padding checks: verifier checks Q(pad) == pad[0] (i.e., pad_bit * Delta == 0)
            pad_ok = all((qs_poly_eval(pp, delta) ^ pp[0]) == 0 for pp in pad_polys)
            return ok1 and ok2 and cons_ok and pad_ok

        delta = rng.getrandbits(128) or 1
        assert verifier_accepts_conservation(t_p, x_p, k1_p, s1, chk1, tn_p, d_p_sec, k2_p, s2_sec, chk2_sec, pad_p, delta)
        assert verifier_accepts_conservation(t_p, x_p, k1_p, s1, chk1, tn_p, d_p_pub, k2_p, s2_pub, chk2_pub, pad_p, delta)
        honest_pass += 1

        # Adversarial check 1: flip 1 bit in t' or in k1 (rejected by verifier-side Q-predicate)
        if trial % 2 == 0:
            bad_tn = make_bits(t_next ^ (1 << rng.randrange(64)))
            s2b, chk2b, _ = cla_64_qs(bad_tn, d_p_pub, k2_p)
            assert not verifier_accepts_conservation(t_p, x_p, k1_p, s1, chk1, bad_tn, d_p_pub, k2_p, s2b, chk2b, pad_p, delta)
        else:
            bad_k1 = [list(p) for p in k1_p]
            bad_k1[rng.randrange(7)][1] ^= 1
            s1b, chk1b, _ = cla_64_qs(t_p, x_p, bad_k1)
            assert not verifier_accepts_conservation(t_p, x_p, bad_k1, s1b, chk1b, tn_p, d_p_pub, k2_p, s2_pub, chk2_pub, pad_p, delta)
        cheat_reject += 1

        # Adversarial check 2: set one of the 2 unused padding bits (rejected by verifier-side Q-predicate)
        bad_pad = [list(p) for p in pad_p]
        bad_pad[trial % 2][1] ^= 1
        assert not verifier_accepts_conservation(t_p, x_p, k1_p, s1, chk1, tn_p, d_p_pub, k2_p, s2_pub, chk2_pub, bad_pad, delta)
        pad_reject += 1

    assert max_observed_deg <= 9, f"Observed degree {max_observed_deg} > 9!"
    assert pub_d_byte0_max_deg == 8 and pub_d_overall_max_deg == 9
    return {
        "honest_pass": honest_pass,
        "cheat_reject": cheat_reject,
        "pad_reject": pad_reject,
        "max_observed_degree": max_observed_deg,
        "pub_d_byte0_deg": pub_d_byte0_max_deg,
        "witness_bytes_saved": 14,  # 16 B (128 bits) -> 2 B (14 carries + 2 zero-pad bits)
        "carry_bits_old": 128,
        "carry_bits_new": 14,
        "gf_muls_secret_both": gf_muls_secret_both,  # exact actual (blk0 cin=0 -> 702 vs 704 upper bound)
        "gf_muls_public_d": gf_muls_public_d,        # exact with public d in t' + d
    }


def compute_keccak_d32_mul_blowup() -> Dict[str, int]:
    """Exact schoolbook GF(2^128) mul counts for 3x Keccak-p[800,12] in VOLE-ACT spend (d=9 vs d=32)."""
    def perm_muls(segs: Sequence[Tuple[int, int]], final_rounds: int, out_bits: int) -> int:
        # Matches vole-mole src/keccak/segmented.hpp + schoolbook mul_reduce (3*d1*d2 CLMULs)
        total = 0
        for fwd, bwd in segs:
            # Forward chi rounds: deg 1->2->4->8->16->32; each bit-mul of deg d costs d*d GF128 muls
            d = 1
            for _ in range(fwd):
                total += 800 * d * d
                d *= 2
            # Backward chi^-1 rounds (5-bit lane inversion, deg 1 -> 3 -> 9 -> 27):
            # In vole-mole src/keccak/circuit.hpp, each bit performs one deg-(d, d)
            # product and one deg-(d, 2d) product: 800 * (d^2 + 2*d^2) = 2400 * d^2
            # GF(2^128) muls per round (48,000 across two 2-round segments at d=9;
            # 218,400 for one 3-round segment at d=32).
            db = 1
            for _ in range(bwd):
                total += 800 * (db * db + db * (2 * db))
                db *= 3
        # Final forward rounds: last round evaluates only the output bits.
        df = 1
        for r in range(final_rounds):
            bits = out_bits if r == final_rounds - 1 else 800
            total += bits * df * df
            df *= 2
        return total

    # Evaluate Com() (256 out-bits, x2) and Tag() (360 out-bits, x1) for VOLE-ACT spend.
    d9_com = perm_muls([(3, 2), (2, 2)], 3, 256)
    d9_tag = perm_muls([(3, 2), (2, 2)], 3, 360)
    d32_com = perm_muls([(5, 3)], 4, 256)
    d32_tag = perm_muls([(5, 3)], 4, 360)
    d9_act = 2 * d9_com + d9_tag
    d32_act = 2 * d32_com + d32_tag
    assert d9_com == 76896 and d9_tag == 78560 and d9_act == 232352
    assert d32_com == 524384 and d32_tag == 531040 and d32_act == 1579808
    return {
        "d9_act_gf128_muls": d9_act,
        "d32_act_gf128_muls": d32_act,
        "d9_act_clmuls": 3 * d9_act,
        "d32_act_clmuls": 3 * d32_act,
        "ratio": round(d32_act / d9_act, 2),
    }


# =============================================================================
# 4. Schur-Macaulay / Divided-Power Wedge Estimator (Merz-Ran 2026/2181)
#    + Li-Tao (2026/2272, 2026/2444) & Ostuzzi (2026/2247) Parameter Hardening
# =============================================================================

@lru_cache(maxsize=None)
def _dim_ext(n: int, d: int) -> int:
    if d < 0 or d > n:
        return 0
    return math.comb(n, d)


def _dim_exts(n_tuple: Tuple[int, ...], a_tuple: Tuple[int, ...]) -> int:
    return math.prod(_dim_ext(ni, ai) for ni, ai in zip(n_tuple, a_tuple))


def _signed_sort(n: Tuple[int, ...], d: Tuple[int, ...]) -> Tuple[Tuple[int, ...], Tuple[int, ...], int]:
    """Insertion sort (d_i, n_i) ascending lexicographically; return sign or 0 on duplicates."""
    n_l = list(n)
    d_l = list(d)
    s = 1
    for i in range(1, len(d_l)):
        x, y = d_l[i], n_l[i]
        j = i
        while j and (d_l[j - 1], n_l[j - 1]) > (x, y):
            d_l[j], n_l[j] = d_l[j - 1], n_l[j - 1]
            j -= 1
        if (i - j) & 1:
            s = -s
        if j and (d_l[j - 1], n_l[j - 1]) == (x, y):
            s = 0
        d_l[j], n_l[j] = x, y
    return tuple(n_l), tuple(d_l), s


def _bounded_sequences(bounds: Tuple[int, ...], total: int):
    if not bounds:
        if total == 0:
            yield ()
        return
    if len(bounds) == 1:
        if 0 <= total <= bounds[0]:
            yield (total,)
        return
    b0 = min(bounds[0], total)
    for x in range(b0 + 1):
        for rest in _bounded_sequences(bounds[1:], total - x):
            yield (x,) + rest


@lru_cache(maxsize=None)
def wedge_prediction(n: int, o: int, m: int, divided_powers: bool = True) -> int:
    if divided_powers:
        return sum((-1) ** i * math.comb(m, i) * _dim_ext(n, o - 2 * i) for i in range(o // 2 + 1))
    return sum((-1) ** i * math.comb(m + i - 1, i) * _dim_ext(n, o - 2 * i) for i in range(o // 2 + 1))


@lru_cache(maxsize=None)
def schur_series(n: Tuple[int, ...], d: Tuple[int, ...], m: int, odd: bool = False) -> int:
    if any(di < 0 for di in d):
        return 0
    l = len(d)
    if l == 0:
        return 1
    if l == 1:
        return _dim_ext(n[0], d[0]) if odd else wedge_prediction(n[0], d[0], m, True)
    res = 0
    for i in range(min(l, d[0] + 1)):
        for j in range(d[0] - i + 1):
            mult = ((-1) ** (l - 1 - i + j)) * (
                _dim_ext(n[0], d[0] - i - j) if odd else wedge_prediction(n[0], d[0] - i - j, m, True)
            )
            if mult == 0:
                continue
            for s_idx in combinations(range(l - 1), i):
                D = tuple(dk - (0 if x in s_idx else 1) for x, dk in enumerate(d[1:]))
                for t in _bounded_sequences(D, j):
                    d_new = tuple(dk - tk for dk, tk in zip(D, t))
                    n_new, d_new, sgn = _signed_sort(n[1:], d_new)
                    if sgn != 0:
                        res += sgn * mult * math.prod(math.comb(m, y) for y in t) * schur_series(n_new, d_new, m, odd)
    return res


def schur_prediction(n_tuple: Tuple[int, ...], a: Tuple[int, ...], m: int, odd: bool = False) -> int:
    d = tuple(x + (len(a) - 1 - i) for i, x in enumerate(a))
    n_s, d_s, sgn = _signed_sort(n_tuple, d)
    if sgn == 0:
        return 0
    return max(0, sgn * schur_series(n_s, d_s, m, odd))


def _avg_density_char2(n: Tuple[int, ...], a: Tuple[int, ...], m: int) -> float:
    w_dens = [math.comb(n[0] - (a[0] - (1 << i)), 1 << i) for i in range(1, a[0].bit_length())]
    w_rows = [m * _dim_exts(n, (a[0] - (1 << i),) + a[1:]) for i in range(1, a[0].bit_length())]
    t_dens = [
        math.comb(a[i] + (1 << j), 1 << j)
        for i in range(len(a) - 1)
        for j in range(a[i + 1].bit_length())
    ]
    t_rows = [
        _dim_exts(
            n,
            tuple(
                a[ii] + ((1 << j) if i == ii else (-(1 << j) if i + 1 == ii else 0))
                for ii in range(len(a))
            ),
        )
        for i in range(len(a) - 1)
        for j in range(a[i + 1].bit_length())
    ]
    tot_r = sum(w_rows) + sum(t_rows)
    return (sum(d * r for d, r in zip(w_dens, w_rows)) + sum(d * r for d, r in zip(t_dens, t_rows))) / tot_r


def schur_macaulay_cost_char2(v: int, o: int, m: int, q: int, max_part: int = 5) -> Dict[str, object]:
    """
    Compute conditional Merz-Ran (ePrint 2026/2181) Schur-Macaulay & SM+Intersection
    bit-operation complexity over restricted partition shapes:
      - Standard (o, ..., o, b) shapes up to `max_part` columns (default 4 in table)
      - General 2-column shapes (a0, a1) only when o <= 25
    Note: Does NOT search general partitions up to 12 columns and does NOT compute
    the full attack minimum across Kipnis-Shamir, reconciliation, rectangular MinRank,
    direct/hybrid Groebner/XL, divided-power Hilbert series, or one-more-UOV attacks.
    """
    field_op = 2 * (math.log2(q) ** 2) + math.log2(q)

    def _search(vv: int, oo: int, mm: int) -> Tuple[float, Optional[Tuple[int, ...]]]:
        best = float("inf")
        best_a = None
        # 1. Standard (oo, ..., oo, b) shapes up to max_part columns
        for num_full in range(max_part):
            for b in range(1, oo + 1):
                a = (oo,) * num_full + (b,)
                if (a[0] - 1) * mm < 2 * vv:
                    continue
                n_tup = tuple(vv + ai for ai in a)
                cols = _dim_exts(n_tup, a)
                cost = math.log2(3.0) + 2.0 * math.log2(cols) + math.log2(field_op)
                if cost >= best:
                    continue
                dens = _avg_density_char2(n_tup, a, mm)
                cost += math.log2(dens)
                if cost >= best:
                    continue
                if schur_prediction(n_tup, a, mm, odd=False) <= 1:
                    best = cost
                    best_a = a
                    break
        # 2. General 2-column shapes (a0, a1) with oo > a0 >= a1 >= 1 (catches e.g. (11, 11) on ov-Ip+4)
        if oo <= 25:
            for a0 in range(1, oo):
                if (a0 - 1) * mm < 2 * vv:
                    continue
                for a1 in range(1, a0 + 1):
                    a = (a0, a1)
                    n_tup = (vv + a0, vv + a1)
                    cols = _dim_exts(n_tup, a)
                    cost = math.log2(3.0) + 2.0 * math.log2(cols) + math.log2(field_op)
                    if cost >= best:
                        continue
                    dens = _avg_density_char2(n_tup, a, mm)
                    cost += math.log2(dens)
                    if cost >= best:
                        continue
                    if schur_prediction(n_tup, a, mm, odd=False) <= 1:
                        best = cost
                        best_a = a
                        break
        return best, best_a

    sm_cost, sm_shape = _search(v, o, m)
    vi, oi, mi = 2 * v - o, 2 * o - v, 3 * m - 2
    if oi >= 2:
        smi_cost, smi_shape = _search(vi, oi, mi)
    else:
        smi_cost, smi_shape = float("inf"), None
    return {
        "sm_bits": sm_cost,
        "sm_shape": sm_shape,
        "sm_int_bits": smi_cost,
        "sm_int_shape": smi_shape,
        "best_sm_bits": min(sm_cost, smi_cost),
    }


def evaluate_uov_mayo_security() -> List[Dict[str, object]]:
    """
    Evaluate conditional Merz-Ran Schur-Macaulay estimates on UOV R2/R3/candidate
    and MAYO R2/R3/synthetic sets. Reported Li-Tao (2026/2272) and Ostuzzi (2026/2247)
    drops are recorded ONLY where directly published; newly proposed candidates
    (ov-Ip+2, ov-Ip+4) and synthetic MAYO sets are explicitly marked None (N/A, uncomputed).
    """
    cases = [
        # (name, family, v, o, m, k, q, compressed_pk_B, preimage_B, li_tao_delta, ostuzzi_delta, nist_floor)
        ("UOV R2 ov-Ip", "UOV", 68, 44, 44, 1, 256, 43576, 112, -2.0, None, 143.0),
        ("UOV R3 ov-Ip (MOLE)", "UOV", 74, 45, 45, 1, 256, 46591, 119, -2.0, None, 143.0),
        ("UOV ov-Ip+2 (cand.)", "UOV", 76, 45, 45, 1, 256, 46591, 121, None, None, 143.0),
        ("UOV ov-Ip+4 (cand.)", "UOV", 78, 45, 45, 1, 256, 46591, 123, None, None, 143.0),
        ("UOV R3 ov-Is (GF16)", "UOV", 96, 64, 64, 1, 16, 66576, 80, -3.0, None, 143.0),
        ("UOV R2 ov-III", "UOV", 112, 72, 72, 1, 256, 189232, 184, -2.0, None, 207.0),
        ("UOV R3 ov-III", "UOV", 121, 72, 72, 1, 256, 189232, 193, -2.0, None, 207.0),
        ("UOV R2 ov-V", "UOV", 148, 96, 96, 1, 256, 446992, 244, -2.0, None, 272.0),
        ("UOV R3 ov-V", "UOV", 163, 96, 96, 1, 256, 446992, 259, -2.0, None, 272.0),
        ("MAYO1 R2", "MAYO", 78, 8, 78, 10, 16, 1420, 430, None, -18.0, 143.0),
        ("MAYO1 R3", "MAYO", 80, 8, 80, 10, 16, 1456, 440, None, -6.0, 143.0),
        ("MAYO1-hard (synth.)", "MAYO", 86, 8, 84, 11, 16, 1528, 517, None, None, 143.0),
        ("MAYO2 R2", "MAYO", 64, 17, 64, 4, 16, 4912, 162, None, -18.0, 143.0),
        ("MAYO2 R3", "MAYO", 73, 13, 64, 5, 16, 2928, 215, None, -4.0, 143.0),
        ("MAYO2-hard (synth.)", "MAYO", 78, 14, 68, 5, 16, 3586, 230, None, None, 143.0),
        ("MAYO2-hard-k6 (synth.)", "MAYO", 79, 13, 72, 6, 16, 3292, 276, None, None, 143.0),
    ]
    rows = []
    for name, fam, v, o, m, k, q, pk_B, sig_B, lt_d, ost_d, floor in cases:
        res = schur_macaulay_cost_char2(v, o, m, q, max_part=4)
        rows.append({
            "name": name,
            "family": fam,
            "v": v,
            "o": o,
            "m": m,
            "k": k,
            "q": q,
            "n": v + o,
            "pk_bytes": pk_B,
            "preimage_bytes": sig_B,
            "sm_bits": res["sm_bits"],
            "sm_int_bits": res["sm_int_bits"],
            "best_sm_bits": res["best_sm_bits"],
            "sm_shape": res["sm_shape"],
            "sm_int_shape": res["sm_int_shape"],
            "li_tao_reported_drop": lt_d,
            "ostuzzi_reported_drop": ost_d,
            "nist_floor_bitops": floor,
        })
    return rows


# =============================================================================
# 5. MOLE Architectural Pareto Frontier (VOLE-IHAT Redeem & VOLE-ACT Spend)
# =============================================================================

def compute_mole_stacked_protocols() -> List[Dict[str, object]]:
    """
    Exact apples-to-apples stacked protocol sizes on unchanged ov-Ip (119 B preimage),
    separating portable WASM-safe byte-aligned P^1 (T=105/103) from optional native-AES
    bit-packed AG-CRT + tight T_open (T=99/101). Verifies both Lean crossover laws
    (1,265 B P^1 aligned and 1,248 B bit-packed AG-CRT).
    """
    rows = []
    for spec in MOLE_PROTOCOLS:
        if spec.qs_degree < 9:
            continue
        base_f = compute_voleith_proof_breakdown(spec.witness_bytes, 9, FAEST_EM_128F, spec.reuse_crt_witness)["total_proof"] + spec.outer_header_bytes
        base_s = compute_voleith_proof_breakdown(spec.witness_bytes, 9, FAEST_EM_128S, spec.reuse_crt_witness)["total_proof"] + spec.outer_header_bytes
        wit_d9 = spec.witness_bytes - (7 if spec.selector_bytes else 0) - (14 if spec.carry_bytes else 0)
        wit_d32 = wit_d9 - 100 * spec.keccak_evals
        d9_port_f = compute_voleith_proof_breakdown(wit_d9, 9, FAEST_EM_128F, spec.reuse_crt_witness, True, False, False, 105)["total_proof"] + spec.outer_header_bytes
        d9_port_s = compute_voleith_proof_breakdown(wit_d9, 9, FAEST_EM_128S, spec.reuse_crt_witness, True, False, False, 103)["total_proof"] + spec.outer_header_bytes
        d32_port_f = compute_voleith_proof_breakdown(wit_d32, 32, FAEST_EM_128F, spec.reuse_crt_witness, True, False, False, 105)["total_proof"] + spec.outer_header_bytes
        d32_port_s = compute_voleith_proof_breakdown(wit_d32, 32, FAEST_EM_128S, spec.reuse_crt_witness, True, False, False, 103)["total_proof"] + spec.outer_header_bytes
        d9_nat_f = compute_voleith_proof_breakdown(wit_d9, 9, FAEST_EM_128F, spec.reuse_crt_witness, True, True, True, 99)["total_proof"] + spec.outer_header_bytes
        d9_nat_s = compute_voleith_proof_breakdown(wit_d9, 9, FAEST_EM_128S, spec.reuse_crt_witness, True, True, True, 101)["total_proof"] + spec.outer_header_bytes
        d32_nat_f = compute_voleith_proof_breakdown(wit_d32, 32, FAEST_EM_128F, spec.reuse_crt_witness, True, True, True, 99)["total_proof"] + spec.outer_header_bytes
        d32_nat_s = compute_voleith_proof_breakdown(wit_d32, 32, FAEST_EM_128S, spec.reuse_crt_witness, True, True, True, 101)["total_proof"] + spec.outer_header_bytes
        # Verify both exact crossover laws: 1,265 B (byte-aligned P^1) and 1,248 B (bit-packed AG-CRT).
        assert d32_port_f - d9_port_f == 1265 - 100 * spec.keccak_evals * FAEST_EM_128F.tau
        assert d32_port_s - d9_port_s == 1265 - 100 * spec.keccak_evals * FAEST_EM_128S.tau
        assert d32_nat_f - d9_nat_f == 1248 - 100 * spec.keccak_evals * FAEST_EM_128F.tau
        assert d32_nat_s - d9_nat_s == 1248 - 100 * spec.keccak_evals * FAEST_EM_128S.tau
        rows.append({
            "name": spec.name,
            "base_f": base_f,
            "base_s": base_s,
            "d9_port_f": d9_port_f,
            "d9_port_s": d9_port_s,
            "d9_nat_f": d9_nat_f,
            "d9_nat_s": d9_nat_s,
            "d32_port_f": d32_port_f,
            "d32_port_s": d32_port_s,
            "d32_nat_f": d32_nat_f,
            "d32_nat_s": d32_nat_s,
            "pct_d32_nat_f": 100.0 * (d32_nat_f - base_f) / base_f,
            "pct_d32_nat_s": 100.0 * (d32_nat_s - base_s) / base_s,
        })
    return rows


def compute_mole_pareto_frontier() -> List[Dict[str, object]]:
    """
    Compare MOLE presentation-proof architectures head-to-head on VOLE-IHAT
    redeem_request (128f/128s) and VOLE-ACT spend_request (128f/128s).
    Recommended default uses portable WASM-safe byte-aligned P^1 CRT and unchanged
    T_open (105/103); optional tight T_open + bit-packed AG-CRT are isolated explicitly.
    """
    entries = []

    def add_entry(
        label: str,
        pk_bytes: int,
        ihat_wit_B: int,
        act_wit_B: int,
        qs_deg: int,
        use_ag_crt: bool,
        bitpack: bool,
        t_open_f: int,
        t_open_s: int,
        rivain_or_aes_bits: float,
        trapdoor_status: str,
    ):
        ihat_f = compute_voleith_proof_breakdown(
            ihat_wit_B, qs_deg, FAEST_EM_128F, True, True, use_ag_crt, bitpack, t_open_f
        )["total_proof"] + 24
        ihat_s = compute_voleith_proof_breakdown(
            ihat_wit_B, qs_deg, FAEST_EM_128S, True, True, use_ag_crt, bitpack, t_open_s
        )["total_proof"] + 24
        act_f = compute_voleith_proof_breakdown(
            act_wit_B, qs_deg, FAEST_EM_128F, True, True, use_ag_crt, bitpack, t_open_f
        )["total_proof"] + 64
        act_s = compute_voleith_proof_breakdown(
            act_wit_B, qs_deg, FAEST_EM_128S, True, True, use_ag_crt, bitpack, t_open_s
        )["total_proof"] + 64
        entries.append({
            "architecture": label,
            "pk_bytes": pk_bytes,
            "ihat_redeem_128f": ihat_f,
            "ihat_redeem_128s": ihat_s,
            "act_spend_128f": act_f,
            "act_spend_128s": act_s,
            "soundness_bits": rivain_or_aes_bits,
            "notes": trapdoor_status,
        })

    # 1. Baseline vole-mole (UOV R3 ov-Ip, P^1 CRT, SHAKE grinding)
    add_entry(
        "Baseline vole-mole (UOV R3 ov-Ip, d=9)",
        46591, 343, 847, 9, False, False, 105, 103, 128.83,
        "R3 ov-Ip MR SM+Int=143.9b; 124.83b RO",
    )
    # 2. Recommended default: portable WASM-safe byte-aligned P^1 (T=105/103) + ov-Ip+2 + Sel + CLA + 0 B CipherPoW
    add_entry(
        "Default (portable): ov-Ip+2 + d=9 (Sel+CLA+CipherPoW)",
        46591, 343 + 2 - 7, 847 + 2 - 14, 9, False, False, 105, 103, 128.41,
        "Portable default (-85/-204 B 128f, -55/-132 B 128s); 128.41b Rivain Thm 1",
    )
    # 3. Portable margin buffer: ov-Ip+4 (+34 B over ov-Ip+2 on 128f, 0 B pkc growth)
    add_entry(
        "Portable margin buffer: ov-Ip+4 + d=9",
        46591, 343 + 4 - 7, 847 + 4 - 14, 9, False, False, 105, 103, 128.41,
        "Conditional MR SM=166.1b / SM+Int=224.5b (11,11); 0 B pkc growth",
    )
    # 4. Optional native-AES + bit-packed AG-CRT (tight T=99/101, bit-packed 306-gate AG-CRT)
    add_entry(
        "Optional native: ov-Ip+2 + d=9 (tight T + bitpack AG)",
        46591, 343 + 2 - 7, 847 + 2 - 14, 9, True, True, 99, 101, 128.41,
        "HW AES only (-190/-309 B 128f); [Modeled] 4.6x p99 tail, not WASM",
    )
    # 5. Optional native bandwidth-first: 1-state Keccak (d=32, w+6 -> 128.58b Rivain Thm 1)
    add_entry(
        "Optional native: ov-Ip+2 + d=32 1-state Keccak (w+6)",
        46591, 343 + 2 - 7 - 100, 847 + 2 - 14 - 300, 32, True, True, 99, 101, 128.58,
        "Bandwidth-first (-23.9% ACT); 6.8x Keccak muls, [Modeled] 2.5-3.8x slower",
    )
    # 6. UOV R3 ov-Is (GF(16), 80B sig, 66.6KB pkc) + portable d=9
    add_entry(
        "UOV R3 ov-Is (GF16) + portable d=9",
        66576, 343 - 39 - 7, 847 - 39 - 14, 9, False, False, 105, 103, 128.41,
        "MR SM+Int=158.1b (155b post-LT26a); +20KB pkc",
    )
    # 7. Synthetic MAYO2-hard (230B sig) + portable d=9
    add_entry(
        "MAYO2-hard (synth., 230B) + portable d=9",
        3586, 343 + (230 - 119) - 7, 847 + (230 - 119) - 14, 9, False, False, 105, 103, 128.41,
        "3.6KB pkc; +1.9KB proofs; Ostuzzi/Li-Tao uncomputed",
    )
    # 8. Synthetic MAYO1-hard (517B sig) + portable d=9
    add_entry(
        "MAYO1-hard (synth., 517B) + portable d=9",
        1528, 343 + (517 - 119) - 7, 847 + (517 - 119) - 14, 9, False, False, 105, 103, 128.41,
        "1.5KB pkc; +6.7KB vs portable ov-Ip+2; Ostuzzi/Li-Tao uncomputed",
    )
    # 9. Odd-char QR-UOV (q=127, l=3, v=156, m=54) inside binary VOLEitH (ad-hoc estimate: 488B wit)
    add_entry(
        "Odd-char QR-UOV (q=127) in binary VOLEitH (est.)",
        24200, 343 + (488 - 119) - 7, 847 + (488 - 119) - 14, 9, False, False, 105, 103, 128.41,
        "Architecture-specific est. (488B wit); mod-127 breaks binary VOLEitH",
    )
    # 10. Trapdoorless Merkle-KP800 (depth 20, d=9 full private path):
    #     20*200 = 4000 B Keccak states + 20*32 = 640 B sibling hashes + 3 B path direction bits
    #     + 19*32 = 608 B committed parent digests (keeps chained Keccak calls at deg <= 9) = 5251 B.
    #     IHAT removes 119 B UOV + 8 B anchor selector (single accumulator root); ACT replaces 119 B UOV and applies -14 B CLA.
    merkle_full_wit = 20 * 200 + 20 * 32 + 3 + 19 * 32  # 5,251 B
    add_entry(
        "Trapdoorless Merkle-KP800 (d=9 full path, depth 20)",
        32, 343 - 119 - 8 + merkle_full_wit, 847 - 119 - 14 + merkle_full_wit, 9, False, False, 105, 103, 128.41,
        "0 trapdoor; 63-104KB full d=9 path (49-83KB states-only) + epoch delay",
    )
    return entries
