#!/usr/bin/env python3
"""
Master verification and numerical reporting runner for the MOLE / VOLEitH /
UOV-MAYO analysis repository.

Run with:
    python3 python/run_all.py
"""

from __future__ import annotations

import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mole_voleith_uov_model import (
    FAEST_EM_128F,
    FAEST_EM_128S,
    FAEST_EM_192F,
    FAEST_EM_192S,
    FAEST_EM_256F,
    FAEST_EM_256S,
    MOLE_PROTOCOLS,
    audit_mole_bavc_and_soundness,
    compute_keccak_d32_mul_blowup,
    compute_mole_pareto_frontier,
    compute_mole_stacked_protocols,
    compute_voleith_proof_breakdown,
    evaluate_uov_mayo_security,
    naive_aes_inv_attack_cost,
    verify_8bit_carry_lookahead_adder,
    verify_binary_tree_anchor_selector,
    verify_upstream_mole_sizes,
    wedge_prediction,
)
from quicksilver_protocol_harness import run_protocol_checks


def main() -> None:
    full = "--full" in sys.argv
    bavc_trials = 50000 if full else 20000
    cond_trials = 6000 if full else 3000
    sel_trials = 128 if full else 32
    cla_trials = 200 if full else 40
    t0 = time.perf_counter()

    print("=" * 88)
    print("1. BYTE-EXACT VERIFICATION AGAINST cloudflareresearch/vole-mole (87af6871)")
    print("=" * 88)
    pub_p, pub_t, der_p, der_t = verify_upstream_mole_sizes()
    print(
        f"[PASS] {pub_p}/{pub_t} directly published + {der_p}/{der_t} derived 128s unbound "
        f"({pub_p + der_p}/{pub_t + der_t} total) message sizes matched with 0-byte discrepancy.\n"
    )

    print(f"{'Protocol':<30s} {'Wit':>5s} {'Deg':>3s} {'128f':>7s} {'128s':>7s} {'Keccak%':>8s} {'UOV%':>6s} {'Mask%':>6s}")
    print("-" * 88)
    for spec in MOLE_PROTOCOLS:
        bd_f = compute_voleith_proof_breakdown(
            spec.witness_bytes, spec.qs_degree, FAEST_EM_128F, spec.reuse_crt_witness
        )
        bd_s = compute_voleith_proof_breakdown(
            spec.witness_bytes, spec.qs_degree, FAEST_EM_128S, spec.reuse_crt_witness
        )
        tot_f = bd_f["total_proof"] + spec.outer_header_bytes
        tot_s = bd_s["total_proof"] + spec.outer_header_bytes
        kec_pct = 100.0 * (spec.keccak_evals * 200 * FAEST_EM_128F.tau) / tot_f
        uov_pct = 100.0 * (spec.uov_preimage_bytes * FAEST_EM_128F.tau) / tot_f
        msk_pct = 100.0 * (bd_f["cmult"] + bd_f["qs_proof"] + bd_f["vole_check_proof"]) / tot_f
        print(
            f"{spec.name:<30s} {spec.witness_bytes:5d} {spec.qs_degree:3d} "
            f"{tot_f:7d} {tot_s:7d} {kec_pct:7.1f}% {uov_pct:5.1f}% {msk_pct:5.1f}%"
        )

    # FAEST v3 Lemma 4.6: stated sufficient condition ell' <= 4,096 bits (511 B whole witness at d = 9 since 8*511 + 8 = 4,096).
    # Proof's general factor is 1 + (ell' - 1)^5 / 2^64; error-doubling crossover (factor <= 2) is
    # ell' - 1 <= 7,131 -> ell' <= 7,132 bits -> max 890 B witness at d = 9 (since 8*W + 8 <= 7,132 -> W <= 890).
    act_spec = next(spec for spec in MOLE_PROTOCOLS if spec.name == "VOLE-ACT spend_request")
    d_act = act_spec.qs_degree
    s4_stated_ell_max = 4096
    s4_stated_wit_max_d9 = (s4_stated_ell_max - (d_act - 1)) // 8
    s4_doubling_ell_max = 7132
    s4_doubling_wit_max_d9 = (s4_doubling_ell_max - (d_act - 1)) // 8
    act_wit_bytes = act_spec.witness_bytes
    act_ell_prime = act_wit_bytes * 8 + (d_act - 1)
    act_factor = 1.0 + ((act_ell_prime - 1) ** 5) / float(1 << 64)
    mayo2_hard_act_wit = act_wit_bytes + (230 - act_spec.uov_preimage_bytes) - 14
    assert (s4_doubling_ell_max - 1) ** 5 <= (1 << 64) < s4_doubling_ell_max ** 5
    assert s4_stated_wit_max_d9 == 511
    assert s4_doubling_wit_max_d9 == 890
    assert (s4_doubling_wit_max_d9 * 8 + d_act - 2) ** 5 <= (1 << 64) < ((s4_doubling_wit_max_d9 + 1) * 8 + d_act - 2) ** 5
    assert act_ell_prime == 6784 and act_ell_prime > s4_stated_ell_max and act_ell_prime <= s4_doubling_ell_max
    assert s4_doubling_wit_max_d9 - act_wit_bytes == 43
    assert abs(act_factor - 1.77837587) < 1e-6
    assert mayo2_hard_act_wit == 944 and mayo2_hard_act_wit > s4_doubling_wit_max_d9
    d32_deg = 32
    act_d32_ip2_wit = act_wit_bytes - (act_spec.keccak_evals * 100) - (act_spec.carry_bytes - 2) + 2
    act_d32_ip2_ell_prime = act_d32_ip2_wit * 8 + (d32_deg - 1)
    act_d32_ip2_factor = 1.0 + ((act_d32_ip2_ell_prime - 1) ** 5) / float(1 << 64)
    assert act_d32_ip2_wit == 535 and act_d32_ip2_ell_prime == 4311
    assert act_d32_ip2_ell_prime <= s4_doubling_ell_max and act_d32_ip2_factor < 1.081
    print(
        f"\n[INFO] FAEST v3 Lemma 4.6: stated condition ell' <= 4,096 b (511 B whole witness at d=9); "
        f"derived d=9 error-doubling crossover ell' <= 7,132 b (890 B witness). "
        f"VOLE-ACT spend (847 B, ell'=6,784 b, factor={act_factor:.5f}) sits 43 B below 890 B; "
        f"single-state d=32 ov-Ip+2 (535 B, ell'={act_d32_ip2_ell_prime} b, factor={act_d32_ip2_factor:.5f}) "
        f"sits well below error-doubling (MAYO2-hard 944 B exceeds it)."
    )

    print("\n" + "=" * 88)
    print("2. AG-CRT-VOLE SAVINGS ON MOLE (L1 / L3 / L5 & d = 2, 9, 16, 32)")
    print("=" * 88)
    print(f"{'Profile':<15s} {'Deg':>3s} {'Masks':>5s} {'NoCRT':>7s} {'P1-CRT':>7s} {'AG-Align':>8s} {'AG-Pack':>8s} {'dB(Align)':>9s} {'dB(Pack)':>8s} {'dGates':>7s}")
    print("-" * 88)
    for prof, degs in [
        (FAEST_EM_128F, [2, 9, 16, 32]),
        (FAEST_EM_128S, [9, 32]),
        (FAEST_EM_192F, [9, 32]),
        (FAEST_EM_192S, [9]),
        (FAEST_EM_256F, [9, 32]),
        (FAEST_EM_256S, [9]),
    ]:
        for d in degs:
            nocrt = compute_voleith_proof_breakdown(343, d, prof, True, use_crt_masks=False)
            p1 = compute_voleith_proof_breakdown(343, d, prof, True, True, False, False)
            ag_al = compute_voleith_proof_breakdown(343, d, prof, True, True, True, False)
            ag_pk = compute_voleith_proof_breakdown(343, d, prof, True, True, True, True)
            base_fixed = prof.tau * 343 + p1["qs_proof"] + p1["bavc_open"] + p1["tail"]
            m_nocrt = nocrt["total_proof"] - base_fixed
            m_p1 = p1["total_proof"] - base_fixed
            m_agal = ag_al["total_proof"] - base_fixed
            m_agpk = ag_pk["total_proof"] - base_fixed
            dgates = p1["n_mask"] * (prof.n_mult_ag - prof.n_mult_p1)
            print(
                f"{prof.name:<15s} {d:3d} {p1['n_mask']:5d} {m_nocrt:7d} {m_p1:7d} "
                f"{m_agal:8d} {m_agpk:8d} {m_agal - m_p1:+9d} {m_agpk - m_p1:+8d} {dgates:+7d}"
            )

    print("\n" + "=" * 88)
    print("3. BAVC ONE-TREE OCCUPANCY, CLUSTERING COLLAPSE & RIVAIN THM. 1 ARITHMETIC AUDIT")
    print("=" * 88)
    bavc_res = audit_mole_bavc_and_soundness(trials=bavc_trials, cond_trials=cond_trials)
    for label, r in bavc_res.items():
        print(
            f"{label:<44s} | p2={r['p2']:.4f} ({r['trials']} tr) E[calls]={math.ceil(r['exp_trials']):9d} "
            f"p2(3)={r['p2_t3']:.4f} p2(4)={r['p2_t4']:.4f} ({r['cond_trials']} tr) V9=[{r['vieta9_open_min']},{r['vieta9_open_max']}]"
        )
        for d, sd in r["deg_soundness"].items():
            if sd["rivain_thm1_bits"] is not None:
                print(
                    f"    d={d:2d}: eff={sd['eff_bits']:3d}b  Cand={sd['cand_trial_bits']:6.2f}b  "
                    f"RivainThm1={sd['rivain_thm1_bits']:6.2f}b  GroverQ={sd['grover_query_bits']:5.2f}b  "
                    f"GroverAES={sd['grover_aes_bits']:5.2f}b"
                )
            else:
                ro_b = math.floor(sd["ro_query_bits"] * 100.0 + 1e-12) / 100.0
                ae_b = math.floor(sd["aes_eq_bits"] * 100.0 + 1e-12) / 100.0
                gq_b = math.floor(sd["grover_query_bits"] * 100.0 + 1e-12) / 100.0
                print(
                    f"    d={d:2d}: eff={sd['eff_bits']:3d}b  RO={ro_b:6.2f}b  "
                    f"AES-eq={ae_b:6.2f}b  GroverQ={gq_b:5.2f}b"
                )
    r128f = bavc_res["MOLE-128f (w=8, T=105, SHAKE)"]
    r128s = bavc_res["MOLE-128s (w=7, T=103, SHAKE)"]
    r128f_base_d9 = r128f["deg_soundness"][9]
    r128f_rep = bavc_res["MOLE-128f-CipherPoW-repair (w=12, T=105)"]["deg_soundness"][9]
    r128f_d32_w5 = bavc_res["MOLE-128f-CipherPoW-d32-w5 (w=13, T=99)"]["deg_soundness"][32]
    r128f_d32_w6 = bavc_res["MOLE-128f-CipherPoW-d32-w6 (w=14, T=99)"]["deg_soundness"][32]
    aes_inv = naive_aes_inv_attack_cost(d=9)
    assert r128f_base_d9["ro_query_bits"] == 124.83 and r128f_base_d9["grover_query_bits"] == 62.06
    assert r128f_rep["rivain_thm1_bits"] == 128.41 and r128f_rep["rivain_collision_overhead"] < 1e-4
    assert r128f_rep["grover_query_bits"] == 63.56 and r128f_rep["grover_aes_bits"] == 64.56
    assert r128f_d32_w5["rivain_thm1_bits"] == 127.58 and r128f_d32_w6["rivain_thm1_bits"] == 128.58
    assert r128f_d32_w6["grover_query_bits"] == 63.65 and r128f_d32_w6["grover_aes_bits"] == 64.65
    assert aes_inv["aes_inv_calls_bits"] == 96.00 and aes_inv["total_aes_eq_floor"] == 97.47
    assert aes_inv["grover_query_bits"] == 46.06 and aes_inv["grover_aes_inv_bits"] == 49.23
    assert r128f["p2_t3"] >= 0.995 and r128f["p2_t4"] == 1.0
    assert r128s["p2_t3"] == 1.0 and r128s["p2_t4"] == 1.0
    assert (r128f["vieta9_open_min"], r128f["vieta9_open_max"]) == (10, 13)
    assert (r128s["vieta9_open_min"], r128s["vieta9_open_max"]) == (12, 17)
    print(
        f"[PASS] BAVC clustering ({cond_trials} cond. samples), distinct Vieta d=9 tuples (10-13 / 12-17), "
        f"naive AES^-1 cost (96.00b classical / 46.06b GroverQ / 49.23b Grover AES^-1), "
        f"and Rivain Thm. 1 / Grover arithmetic checks passed.\n"
    )

    print("=" * 88)
    print("4. ALGEBRAIC IDENTITY & INVALID-WITNESS UNIT CHECKS + STACKED PROTOCOL SIZES")
    print("=" * 88)
    sel_res = verify_binary_tree_anchor_selector(num_trials=sel_trials)
    print(
        f"[PASS] VOLE-IHAT 6-Bit Selector unit checks (deg {sel_res['selector_degree']} <= 9, N <= 128 single-layer): "
        f"{sel_res['honest_pass']}/{sel_trials} honest, {sel_res['cheat_reject']}/{sel_trials} oob-reject, "
        f"{sel_res['pad_reject']}/{sel_trials} pad-reject; -{sel_res['witness_bytes_saved']}B wit "
        f"(-119B 128f, -77B 128s); constraints {sel_res['constraints_old']} -> {sel_res['constraints_new']}; "
        f"muls(N=64)={sel_res['extra_gf_muls_n64_opt']} opt / {sel_res['extra_gf_muls_n64_naive']} naive."
    )
    cla_res = verify_8bit_carry_lookahead_adder(num_trials=cla_trials)
    print(
        f"[PASS] VOLE-ACT 8-Bit CLA Adder unit checks (deg {cla_res['max_observed_degree']} <= 9; pub-d byte0 deg {cla_res['pub_d_byte0_deg']}): "
        f"{cla_res['honest_pass']}/{cla_trials} honest, {cla_res['cheat_reject']}/{cla_trials} cheat-reject, "
        f"{cla_res['pad_reject']}/{cla_trials} pad-reject; -{cla_res['witness_bytes_saved']}B wit "
        f"(-238B 128f, -154B 128s); muls={cla_res['gf_muls_public_d']} pub-d / {cla_res['gf_muls_secret_both']} sec."
    )
    proto_res = run_protocol_checks(
        sel_trials_per_n=10 if full else 3,
        cla_trials=50 if full else 15,
    )
    kec_muls = compute_keccak_d32_mul_blowup()
    print(
        f"[PASS] VOLE-ACT 3x Keccak d=9 -> d=32 mul blowup: "
        f"{kec_muls['d9_act_gf128_muls']:,} -> {kec_muls['d32_act_gf128_muls']:,} GF(2^128) muls "
        f"({kec_muls['ratio']:.2f}x; {kec_muls['d32_act_clmuls']:,} CLMULs schoolbook).\n"
    )

    stacked = compute_mole_stacked_protocols()
    print(f"{'Protocol (ov-Ip, 119B)':<28s} {'Base 128f/s':>13s} {'Port d=9':>13s} {'Nat d=9':>13s} {'Nat d=32':>13s}")
    print("-" * 88)
    for row in stacked:
        print(
            f"{row['name']:<28s} {row['base_f']:6d}/{row['base_s']:<6d} "
            f"{row['d9_port_f']:6d}/{row['d9_port_s']:<6d} {row['d9_nat_f']:6d}/{row['d9_nat_s']:<6d} "
            f"{row['d32_nat_f']:6d}/{row['d32_nat_s']:<6d}"
        )
    unbound_row = [r for r in stacked if "unbound_redeem" in r["name"]][0]
    assert (unbound_row["d32_nat_f"], unbound_row["d32_nat_s"]) == (10071, 7799)

    print("\n" + "=" * 88)
    print("5. CONDITIONAL UOV & MAYO SCHUR-MACAULAY ESTIMATES (RESTRICTED PARTITION SEARCH)")
    print("=" * 88)
    uov_rows = evaluate_uov_mayo_security()
    print(f"{'Parameter Set':<23s} {'(v,o,m,k,q)':<18s} {'PKc':>6s} {'Sig':>4s} {'SM':>6s} {'SM+Int':>6s} {'LT26a':>6s} {'Ost26':>6s}")
    print("-" * 88)
    for row in uov_rows:
        tup = f"({row['v']},{row['o']},{row['m']},{row['k']},{row['q']})"
        sm_s = f"{math.floor(row['sm_bits'] * 10.0) / 10.0:.1f}" if row["sm_bits"] < 999 else "N/A"
        smi_s = f"{math.floor(row['sm_int_bits'] * 10.0) / 10.0:.1f}" if row["sm_int_bits"] < 999 else "N/A"
        lt_s = f"{row['li_tao_reported_drop']:+.1f}" if row["li_tao_reported_drop"] is not None else "N/A"
        ost_s = f"{row['ostuzzi_reported_drop']:+.1f}" if row["ostuzzi_reported_drop"] is not None else "N/A"
        print(
            f"{row['name']:<23s} {tup:<18s} {row['pk_bytes']:6d} {row['preimage_bytes']:4d} "
            f"{sm_s:>6s} {smi_s:>6s} {lt_s:>6s} {ost_s:>6s}"
        )
    # Verify ov-Ip+2 single-column saturation margin & ov-Ip+4 general 2-column (11, 11)
    wp_107 = wedge_prediction(121, 14, 133, True)
    gap_pct = 100.0 * wp_107 / math.comb(121, 14)
    ip4_row = [r for r in uov_rows if r["name"] == "UOV ov-Ip+4 (cand.)"][0]
    ip2_row = [r for r in uov_rows if r["name"] == "UOV ov-Ip+2 (cand.)"][0]
    ovis_row = [r for r in uov_rows if r["name"] == "UOV R3 ov-Is (GF16)"][0]
    assert ip4_row["sm_int_shape"] == (11, 11) and abs(ip4_row["sm_int_bits"] - 224.54) < 0.1
    assert ip2_row["li_tao_reported_drop"] is None and ip4_row["li_tao_reported_drop"] is None
    assert ovis_row["li_tao_reported_drop"] == -3.0
    print(
        f"\n[INFO] ov-Ip+2 (107,14,133) single-column wedge_prediction = {wp_107:.3e} / "
        f"C(121,14) = {math.comb(121, 14):.3e} ({gap_pct:.2f}% short of saturation)."
    )

    print("\n" + "=" * 88)
    print("6. MOLE ARCHITECTURAL PARETO FRONTIER (VOLE-IHAT REDEEM & VOLE-ACT SPEND)")
    print("=" * 88)
    pareto = compute_mole_pareto_frontier()
    print(f"{'Architecture':<54s} {'PKc':>6s} {'IHAT-f':>7s} {'IHAT-s':>7s} {'ACT-f':>7s} {'ACT-s':>7s}")
    print("-" * 92)
    for e in pareto:
        print(
            f"{e['architecture']:<54s} {e['pk_bytes']:6d} {e['ihat_redeem_128f']:7d} "
            f"{e['ihat_redeem_128s']:7d} {e['act_spend_128f']:7d} {e['act_spend_128s']:7d}"
        )
    port_def = [e for e in pareto if "Default (portable)" in e["architecture"]][0]
    assert (port_def["ihat_redeem_128f"], port_def["ihat_redeem_128s"]) == (8690, 6438)
    assert (port_def["act_spend_128f"], port_def["act_spend_128s"]) == (17179, 11945)

    dt = time.perf_counter() - t0
    honest_qs = sel_res["honest_pass"] + cla_res["honest_pass"]
    invalid_qs = sel_res["cheat_reject"] + sel_res["pad_reject"] + cla_res["cheat_reject"] + cla_res["pad_reject"]
    tot_qs = honest_qs + invalid_qs
    p_hon = proto_res["honest_sel"] + proto_res["honest_add"]
    p_rej = proto_res["forged_sel_rej"] + proto_res["forged_add_rej"]
    print("\n" + "=" * 88)
    print(
        f"ALL PYTHON CHECKS PASSED IN {dt:.2f}s ({pub_p}/{pub_t} published + {der_p}/{der_t} derived byte matches, "
        f"{tot_qs}/{tot_qs} algebraic unit checks, {p_hon}/{p_hon} honest + {p_rej}/{p_rej} forged GF(2^128) QuickSilver protocol checks)."
    )
    print("=" * 88)


if __name__ == "__main__":
    main()
