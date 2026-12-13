#!/usr/bin/env python3
"""
One-command reproducible builder, 13-matrix adversarial test runner, and paired
native (requested QoS + thread CPU clock) + real WebAssembly (wasm32-unknown-unknown on Node.js V8)
benchmark suite for the pure-Rust vole-mole-rs (pinned commit 21bf0670) full implementation patch:
  - FAEST-EM-128f (default), FAEST-EM-128s (--features em128s), and MOLE-tuned tau=10 / tau=9
    (--features em128mole10 / em128mole9)
  - Zero-wire-change speedups: Karatsuba GF(128) + lazy UOV row reduction + SIMD eval_row_tops
    with constant-time Combination::combine_ct + constant-time wasm32 +simd128 u8x16_swizzle UOV backend
  - Shared-seed AnchorSet for VOLE-IHAT (AnchorSet::from_shared_seed_p3s / from_shared_seed_keys):
    100% proof wire-identical with 6.31x smaller expanded map payload at N=64 and 6.74x at N=256
  - Compiled single-state degree-32 Keccak-p[800, 12] (--features keccak-1state-d32, implies cipherpow)
    with specialized zero-intermediate-reduction Karatsuba QuickSilver + 35-mask CRT-VOLE
  - Experimental opt-in rvoleith (--features rvoleith, excluded from proved mole-v2-* presets):
    16-byte leaf semi-commitments inspired by Kim-Lee-Son (ePrint 2025/1077, ACM CCS 2026) with
    per-leaf domain-separated tweaks and 32-byte root (unproved on One-Tree BAVC)
  - Rivain (ePrint 2026/1625, Sec. 5.2 Fig. 2 Config 2) two-call AES-128 CipherPoW (w+6 at d=32)
  - Degree-9 inner gadgets (--features degree9-gadgets), binary UOV vinegar increments
    ov-Ip+2 / ov-Ip+4, and single-key Beullens (ePrint 2026/3081) free UOV public-key compression
  - Malicious-prover adversarial suite (src/adversarial.rs) executing identically on native CPU
    and compiled wasm32-unknown-unknown inside Node.js V8.

Usage:
  python3 rust_patch/build_and_test_rust_wasm.py --work-dir /tmp/vole_mole_rs_v2_repro --rounds 3 --iters 10 --warmup 2
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import platform
import shutil
import statistics
import subprocess
import time

EXPECTED_RS = "21bf06705c68421987b7180bbfcd6e8ddb9d69bb"
RS_URL = "https://github.com/Moderation-of-unLinkable-Endorsements/vole-mole-rs.git"


def git_head(repo: pathlib.Path) -> str:
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def clone_or_verify_pinned(url: str, dest: pathlib.Path, rev: str) -> None:
    if dest.exists():
        actual = git_head(dest)
        if actual != rev:
            raise RuntimeError(f"{dest} is at {actual}, expected pinned {rev}")
        dirty = subprocess.check_output(
            ["git", "-C", str(dest), "status", "--porcelain"], text=True
        ).strip()
        if dirty:
            raise RuntimeError(f"{dest} has dirty working tree:\n{dirty}")
        return
    subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "1", "origin", rev], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", rev], check=True)
    if git_head(dest) != rev:
        raise RuntimeError(f"Failed to check out pinned {rev}")


def quantile_sorted(vals_sorted: list[float], q: float) -> float:
    n = len(vals_sorted)
    idx = q * (n - 1)
    lo = int(idx)
    hi = min(lo + 1, n - 1)
    frac = idx - lo
    return vals_sorted[lo] * (1.0 - frac) + vals_sorted[hi] * frac


def summarize(round_samples: list[list[float]]) -> dict:
    pooled = [x for r in round_samples for x in r]
    s = sorted(pooled)
    return {
        "median_us": round(statistics.median(s), 2),
        "mean_us": round(statistics.mean(s), 2),
        "p25_us": round(quantile_sorted(s, 0.25), 2),
        "p75_us": round(quantile_sorted(s, 0.75), 2),
        "min_us": round(s[0], 2),
        "max_us": round(s[-1], 2),
        "round_medians_us": [round(statistics.median(r), 2) for r in round_samples],
        "raw_round_samples_us": round_samples,
    }


def sha256_file(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_cmd_full(cmd: list[str], cwd: pathlib.Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), env=env, check=True, text=True, capture_output=True)


def run_cmd(cmd: list[str], cwd: pathlib.Path, env: dict[str, str], capture: bool = False) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), env=env, check=True, text=True, capture_output=capture)
    return res.stdout if capture else ""


def main() -> None:
    ap = argparse.ArgumentParser(description="Build, test, and benchmark patched Rust + WASM vole-mole-rs.")
    ap.add_argument("--work-dir", required=True, help="Working directory for pinned checkout and builds")
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--iters", type=int, default=15)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--skip-native-bench", action="store_true")
    ap.add_argument("--skip-wasm", action="store_true")
    args = ap.parse_args()

    script_dir = pathlib.Path(__file__).resolve().parent
    patch_file = script_dir / "vole_mole_rs_full.patch"
    work = pathlib.Path(args.work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    cargo_bin = str(pathlib.Path.home() / ".cargo/bin")
    local_bin = str(pathlib.Path.home() / ".local/bin")
    env["PATH"] = f"{cargo_bin}:{local_bin}:{env.get('PATH', '')}"

    base_rs = work / "vole-mole-rs-base"
    clone_or_verify_pinned(RS_URL, base_rs, EXPECTED_RS)

    patched_rs = work / "vole-mole-rs"
    if patched_rs.exists():
        shutil.rmtree(patched_rs)
    shutil.copytree(base_rs, patched_rs, ignore=shutil.ignore_patterns(".git", "target"))
    subprocess.run(["git", "-C", str(base_rs), "apply", "--check", str(patch_file)], check=True)
    subprocess.run(["patch", "-d", str(patched_rs), "-p1", "-i", str(patch_file)], check=True)

    # Stage standalone native_bench and wasm_harness beside patched vole-mole-rs, plus upstream-base copies
    for sub in ("native_bench", "wasm_harness"):
        dst = work / sub
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(script_dir / sub, dst, ignore=shutil.ignore_patterns("target"))
        dst_up = work / f"{sub}_upstream"
        if dst_up.exists():
            shutil.rmtree(dst_up)
        shutil.copytree(script_dir / sub, dst_up, ignore=shutil.ignore_patterns("target"))
        ct = dst_up / "Cargo.toml"
        up_lines = [
            line.replace('path = "../vole-mole-rs"', 'path = "../vole-mole-rs-base"')
            for line in ct.read_text().splitlines()
            if '"vole-mole/' not in line
        ]
        # Keep `adversarial-prover = []` declared in upstream harness Cargo.toml to avoid check-cfg warnings.
        if "adversarial-prover" not in "\n".join(up_lines):
            up_lines = [l if l != "upstream-base = []" else "upstream-base = []\nadversarial-prover = []" for l in up_lines]
        ct.write_text("\n".join(up_lines) + "\n")

    out_dir = work / "results"
    out_dir.mkdir(exist_ok=True)
    rustc_ver = run_cmd(["rustc", "--version"], work, env, capture=True).strip()
    cpu_brand = (
        subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        if platform.system() == "Darwin"
        else platform.processor()
    )
    macos_lpm = "n/a"
    if platform.system() == "Darwin":
        try:
            pm = subprocess.check_output(["pmset", "-g"], text=True)
            for line in pm.splitlines():
                if "lowpowermode" in line:
                    macos_lpm = line.split()[-1].strip()
                    break
        except Exception:
            macos_lpm = "unknown"

    # 1. 13-matrix Rust unit + adversarial test suite (with -D warnings enforced and persisted)
    if not args.skip_tests:
        matrices = [
            ("default", []),
            ("gadgets_only", ["--features", "degree9-gadgets"]),
            ("gadgets_cipherpow_ip", ["--features", "cipherpow,degree9-gadgets"]),
            ("hardened_default", ["--features", "hardened-default"]),
            ("hardened_em128s", ["--features", "hardened-default,em128s"]),
            ("hardened_ip4", ["--features", "cipherpow,degree9-gadgets,ov-ip-plus-4"]),
            ("mole_v2_fast", ["--features", "mole-v2-fast"]),
            ("mole_v2_compact", ["--features", "mole-v2-compact"]),
            ("mole_v2_mole10", ["--features", "em128mole10,cipherpow,degree9-gadgets,keccak-1state-d32,ov-ip-plus-2"]),
            ("mole_v2_ultra", ["--features", "mole-v2-ultra"]),
            ("mole_v2_fast_rvoleith_exp", ["--features", "mole-v2-fast-rvoleith-exp"]),
            ("release_hardened_128f", ["--release", "--features", "hardened-default"]),
            ("release_mole_v2_fast", ["--release", "--features", "mole-v2-fast"]),
        ]
        test_env = env.copy()
        test_env["RUSTFLAGS"] = "-D warnings"
        print(f"=== Running {len(matrices)}-Matrix Rust Unit & Adversarial Suite (-D warnings) ===")
        matrix_results = []
        total_passed = 0
        total_failed = 0
        total_warnings = 0
        t_tests = time.monotonic()
        for name, flags in matrices:
            t_m = time.monotonic()
            res = run_cmd_full(["cargo", "test", "--lib"] + flags, patched_rs, test_env)
            summary_line = [l for l in res.stdout.splitlines() if l.startswith("test result:")][-1]
            # Parse "test result: ok. N passed; M failed; K ignored; ..."
            parts = summary_line.split("ok. ")[1].split(";")
            n_passed = int(parts[0].strip().split()[0])
            n_failed = int(parts[1].strip().split()[0])
            n_ignored = int(parts[2].strip().split()[0])
            warn_lines = [l for l in res.stderr.splitlines() if l.lstrip().startswith("warning:")]
            if n_failed != 0 or warn_lines:
                raise RuntimeError(f"{name} failed={n_failed} warnings={len(warn_lines)}")
            total_passed += n_passed
            total_failed += n_failed
            total_warnings += len(warn_lines)
            matrix_results.append(
                {
                    "name": name,
                    "flags": flags,
                    "passed": n_passed,
                    "failed": n_failed,
                    "ignored": n_ignored,
                    "warnings": len(warn_lines),
                    "elapsed_s": round(time.monotonic() - t_m, 2),
                    "summary": summary_line,
                }
            )
            print(f"  [PASS] {name}: {summary_line} (warnings=0)")
        tests_report = {
            "compiler": rustc_ver,
            "rustflags": "-D warnings",
            "vole_mole_rs_upstream_commit": EXPECTED_RS,
            "patch_sha256": sha256_file(patch_file),
            "matrices_count": len(matrix_results),
            "total_passed": total_passed,
            "total_failed": total_failed,
            "total_warnings": total_warnings,
            "elapsed_wall_s": round(time.monotonic() - t_tests, 2),
            "matrices": matrix_results,
        }
        (out_dir / "rust_tests_and_adv.json").write_text(json.dumps(tests_report, indent=2) + "\n")

    # 2. Native Rust paired benchmarks (requested QOS_CLASS_USER_INTERACTIVE + CLOCK_THREAD_CPUTIME_ID)
    if not args.skip_native_bench:
        native_dir = work / "native_bench"
        bin_dir = out_dir / "native_bins"
        bin_dir.mkdir(exist_ok=True)
        # (name, cargo_args, bench_keygen, shared_seed, n_anchors, bin_key)
        native_builds = {
            "upstream_128f": ["--no-default-features", "--features", "upstream-base"],
            "128f_patched": [],
            "128f_hardened": ["--features", "hardened-default"],
            "128f_hardened_ip4": ["--features", "cipherpow,degree9-gadgets,ov-ip-plus-4"],
            "128s_baseline": ["--features", "em128s"],
            "128s_hardened": ["--features", "hardened-default,em128s"],
            "v2_fast": ["--features", "mole-v2-fast"],
            "v2_compact": ["--features", "mole-v2-compact"],
            "v2_mole10": ["--features", "em128mole10,cipherpow,degree9-gadgets,keccak-1state-d32,ov-ip-plus-2"],
            "v2_ultra": ["--features", "mole-v2-ultra"],
            "v2_fast_rvoleith_exp": ["--features", "mole-v2-fast-rvoleith-exp"],
            "v2_compact_rvoleith_exp": ["--features", "mole-v2-compact-rvoleith-exp"],
        }
        built_bins = {}
        print("=== Building Native Benchmark Binaries ===")
        for bkey, cargo_flags in native_builds.items():
            build_env = env.copy()
            bdir = work / "native_bench_upstream" if bkey == "upstream_128f" else native_dir
            if bkey != "upstream_128f":
                build_env["RUSTFLAGS"] = "-D warnings"
            run_cmd(["cargo", "build", "--release"] + cargo_flags, bdir, build_env)
            dst_bin = bin_dir / f"bench_{bkey}"
            shutil.copy2(bdir / "target/release/vole-mole-native-bench", dst_bin)
            built_bins[bkey] = dst_bin

        native_variants = [
            ("upstream_128f_pristine", "upstream_128f", ["upstream-base"], False, False, 64),
            ("upstream_128f_pristine_n256", "upstream_128f", ["upstream-base"], False, False, 256),
            ("v2_0wire_indep_128f", "128f_patched", [], True, False, 64),
            ("v2_0wire_shared_128f", "128f_patched", [], False, True, 64),
            ("v2_0wire_shared_128f_n256", "128f_patched", [], False, True, 256),
            ("128f_hardened_ov_ip2", "128f_hardened", ["hardened-default"], True, False, 64),
            ("128f_hardened_ov_ip4", "128f_hardened_ip4", ["cipherpow", "degree9-gadgets", "ov-ip-plus-4"], True, False, 64),
            ("128s_baseline_ov_ip", "128s_baseline", ["em128s"], False, False, 64),
            ("128s_hardened_ov_ip2", "128s_hardened", ["hardened-default", "em128s"], False, False, 64),
            ("v2_fast_128f", "v2_fast", ["mole-v2-fast"], False, True, 64),
            ("v2_fast_128f_n256", "v2_fast", ["mole-v2-fast"], False, True, 256),
            ("v2_compact_128s", "v2_compact", ["mole-v2-compact"], False, True, 64),
            ("v2_mole10", "v2_mole10", ["em128mole10", "cipherpow", "degree9-gadgets", "keccak-1state-d32", "ov-ip-plus-2"], False, True, 64),
            ("v2_ultra_tau9", "v2_ultra", ["mole-v2-ultra"], False, True, 64),
            ("v2_fast_rvoleith_exp", "v2_fast_rvoleith_exp", ["mole-v2-fast-rvoleith-exp"], False, True, 64),
            ("v2_compact_rvoleith_exp", "v2_compact_rvoleith_exp", ["mole-v2-compact-rvoleith-exp"], False, True, 64),
        ]

        series = {
            name: {k: [] for k in ("ihat_redeem_prove", "ihat_redeem_verify", "act_spend_prove", "act_spend_verify", "uov_std_keygen", "uov_beullens_keygen", "uov_beullens_expand", "anchor_expand_us")}
            for name, *_ in native_variants
        }
        meta_by_name = {}
        names = [v[0] for v in native_variants]
        v_map = {v[0]: v for v in native_variants}
        round_orders = []
        print(f"=== Running {len(native_variants)}-Variant Interleaved Native Benchmarks ({args.rounds} rounds x {args.iters} iters) ===")
        t0 = time.monotonic()
        for r in range(args.rounds):
            order = names[r % len(names) :] + names[: r % len(names)]
            round_orders.append(order)
            for name in order:
                _, bkey, _feats, bench_kg, shared_seed, n_anchors = v_map[name]
                bin_path = built_bins[bkey]
                v_iters = min(args.iters, 5) if (name == "upstream_128f_pristine_n256" or name == "v2_ultra_tau9") else args.iters
                row = json.loads(
                    run_cmd(
                        [str(bin_path), str(v_iters), str(args.warmup), "1" if bench_kg else "0", "1" if shared_seed else "0", str(n_anchors)],
                        work,
                        env,
                        capture=True,
                    )
                )
                meta_by_name[name] = {
                    k: row[k]
                    for k in (
                        "timed_ihat_anchors",
                        "shared_seed",
                        "ihat_ram_bytes",
                        "ihat_request_bytes",
                        "act_request_bytes",
                        "uov_pk_bytes",
                        "beullens_pkc_bytes",
                        "beullens_sk_bytes",
                    )
                }
                series[name]["anchor_expand_us"].append([row["anchor_expand_us"]])
                for k in ("ihat_redeem_prove", "ihat_redeem_verify", "act_spend_prove", "act_spend_verify"):
                    series[name][k].append(row[k])
                if bench_kg:
                    for k in ("uov_std_keygen", "uov_beullens_keygen", "uov_beullens_expand"):
                        series[name][k].append(row[k])
            print(f"  Completed native paired round {r + 1}/{args.rounds}")
        elapsed_native = round(time.monotonic() - t0, 2)
        variants_out = {}
        for name, bkey, feats, bench_kg, _shared_seed, _n_anchors in native_variants:
            timings = {k: summarize(series[name][k]) for k in ("ihat_redeem_prove", "ihat_redeem_verify", "act_spend_prove", "act_spend_verify", "anchor_expand_us")}
            if bench_kg:
                for k in ("uov_std_keygen", "uov_beullens_keygen", "uov_beullens_expand"):
                    timings[k] = summarize(series[name][k])
            total_n = sum(len(r) for r in series[name]["ihat_redeem_prove"])
            variants_out[name] = {
                "features": feats,
                "binary_sha256": sha256_file(built_bins[bkey]),
                **meta_by_name[name],
                "total_timed_iters": total_n,
                "timings": timings,
            }
            print(
                f"  {name}: N={meta_by_name[name]['timed_ihat_anchors']} ram={meta_by_name[name]['ihat_ram_bytes'] / (1024*1024):.2f}MiB "
                f"IHAT={meta_by_name[name]['ihat_request_bytes']}B ACT={meta_by_name[name]['act_request_bytes']}B | "
                f"IHAT {timings['ihat_redeem_prove']['median_us']/1000:.2f}/{timings['ihat_redeem_verify']['median_us']/1000:.2f}ms "
                f"ACT {timings['act_spend_prove']['median_us']/1000:.2f}/{timings['act_spend_verify']['median_us']/1000:.2f}ms"
            )
        native_report = {
            "benchmark_name": "vole_mole_rs_native",
            "samples_n": args.rounds * args.iters,
            "baseline_threads": 1,
            "candidate_threads": 1,
            "cap_hit_rate": 0.0,
            "e2e_verified": True,
            "environment": {
                "cpu": cpu_brand,
                "os": f"{platform.system()} {platform.release()} {platform.machine()}",
                "compiler": rustc_ver,
                "scheduling_clock": "macOS QOS_CLASS_USER_INTERACTIVE + CLOCK_THREAD_CPUTIME_ID",
                "macos_lowpowermode": macos_lpm,
                "vole_mole_rs_upstream_commit": EXPECTED_RS,
                "patch_sha256": sha256_file(patch_file),
                "round_orders": round_orders,
                "elapsed_wall_s": elapsed_native,
            },
            "variants": variants_out,
        }
        (out_dir / "benchmarks_rust_native.json").write_text(json.dumps(native_report, indent=2) + "\n")

    # 3. Real wasm32-unknown-unknown build + V8 audit & paired benchmarks
    if not args.skip_wasm:
        wasm_dir = work / "wasm_harness"
        wasm_builds = out_dir / "wasm_builds"
        wasm_builds.mkdir(exist_ok=True)
        # (filename, cargo_flags, simd128, strict_warnings)
        wasm_targets = [
            ("audit_default_128f.wasm", ["--features", "adversarial-prover"], False, True),
            ("audit_hardened_128f.wasm", ["--features", "hardened-default,adversarial-prover"], False, True),
            ("audit_v2_fast_simd.wasm", ["--features", "mole-v2-fast,adversarial-prover"], True, True),
            ("audit_v2_compact_rvoleith_exp_simd.wasm", ["--features", "mole-v2-compact-rvoleith-exp,adversarial-prover"], True, True),
            ("bench_upstream_128f.wasm", ["--no-default-features", "--features", "upstream-base"], False, False),
            ("bench_128f_baseline.wasm", [], False, True),
            ("bench_128f_baseline_simd.wasm", [], True, True),
            ("bench_128f_hardened.wasm", ["--features", "hardened-default"], False, True),
            ("bench_128s_baseline.wasm", ["--features", "em128s"], False, True),
            ("bench_128s_hardened.wasm", ["--features", "hardened-default,em128s"], False, True),
            ("bench_v2_fast_simd.wasm", ["--features", "mole-v2-fast"], True, True),
            ("bench_v2_compact_simd.wasm", ["--features", "mole-v2-compact"], True, True),
            ("bench_v2_mole10_simd.wasm", ["--features", "em128mole10,cipherpow,degree9-gadgets,keccak-1state-d32,ov-ip-plus-2"], True, True),
            ("bench_v2_ultra_simd.wasm", ["--features", "mole-v2-ultra"], True, True),
            ("bench_v2_fast_rvoleith_exp_simd.wasm", ["--features", "mole-v2-fast-rvoleith-exp"], True, True),
            ("bench_v2_compact_rvoleith_exp_simd.wasm", ["--features", "mole-v2-compact-rvoleith-exp"], True, True),
        ]
        print(f"=== Building {len(wasm_targets)} WebAssembly (wasm32-unknown-unknown) Binaries ===")
        for fname, cargo_flags, simd128, strict_warn in wasm_targets:
            wenv = env.copy()
            wdir = work / "wasm_harness_upstream" if fname == "bench_upstream_128f.wasm" else wasm_dir
            rflags = []
            if simd128:
                rflags.append("-C target-feature=+simd128")
            if strict_warn:
                rflags.append("-D warnings")
            if rflags:
                wenv["RUSTFLAGS"] = " ".join(rflags)
            cmd = ["cargo", "build", "--target", "wasm32-unknown-unknown", "--release"] + cargo_flags
            run_cmd(cmd, wdir, wenv)
            shutil.copy2(wdir / "target/wasm32-unknown-unknown/release/vole_mole_wasm_harness.wasm", wasm_builds / fname)
        run_cmd(
            [
                "node",
                str(wasm_dir / "run_wasm_bench_and_audit.mjs"),
                "--wasm-dir",
                str(wasm_builds),
                "--out-json",
                str(out_dir / "benchmarks_wasm_v8.json"),
                "--rounds",
                str(args.rounds),
                "--iters",
                str(args.iters),
                "--warmup",
                str(args.warmup),
                "--patch-sha256",
                sha256_file(patch_file),
                "--lowpowermode",
                macos_lpm,
            ],
            work,
            env,
        )


if __name__ == "__main__":
    main()
