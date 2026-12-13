#!/usr/bin/env python3
"""
One-command reproducible builder and paired A/B/C benchmark runner for the
Cloudflare vole-mole (commit 87af6871) C++23 patch:
  - 6-bit binary-tree anchor selector (-7 B witness, -119 B proof on bound & unbound VOLE-IHAT)
  - 8-bit carry-lookahead credit adder (-14 B witness, -238 B proof on VOLE-ACT)
  - Optional Rivain (ePrint 2026/1625, Fig. 2 & Sec. 5.2 Configuration 2) two-call AES-128
    CipherPoW (kappa = 127 key-selector bits, theta = 95 plaintext prefix + 1-bit plaintext
    domain separation against VOLEitH iv, w = 12 -> 11 zero bits, H1(dom1 || h2 || ctr || c0 || c1),
    0 B wire overhead, 128.41 b classical Thm. 1 bound at d = 9).

Usage:
  python3 cpp_patch/build_and_bench.py --work-dir /tmp/vole_mole_repro --rounds 5 --iters 15
  python3 cpp_patch/build_and_bench.py /tmp/vole_mole_repro 5 15

Requires clang/clang++ (C++23), python3, git, and network access once to clone
pinned cloudflareresearch/vole-mole (87af6871) and its pinned subprojects
(faest-arch-opt 1d833097, pqov fac2ec1f, XKCP eb5244d6).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import platform
import random
import shutil
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

EXPECTED_VM = "87af6871f49d29f9613ee893485c50566ca7d620"
EXPECTED_FAEST = "1d8330979cb467c54edac43ffe695da249fa3417"
EXPECTED_PQOV = "fac2ec1fe6d8ea508eab4b98eb5341e1eed930a4"
EXPECTED_XKCP = "eb5244d6b95fb1c434b211bac293093e18aa8fd1"


def git_head(repo: pathlib.Path) -> str:
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def git_dirty(repo: pathlib.Path) -> str:
    return subprocess.check_output(["git", "-C", str(repo), "status", "--porcelain"], text=True).strip()


def clone_or_verify_pinned(url: str, dest: pathlib.Path, rev: str, expect_clean: bool = True) -> bool:
    """Clone at pinned commit if missing; otherwise verify HEAD (and clean status if requested).
    Returns True if freshly cloned, False if verified reused."""
    if dest.exists():
        actual = git_head(dest)
        if actual != rev:
            raise RuntimeError(f"{dest} is at {actual}, expected pinned {rev}")
        if expect_clean and git_dirty(dest):
            raise RuntimeError(f"{dest} has unexpected local modifications; clean or use a fresh --work-dir")
        return False
    subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "1", "origin", rev], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", rev], check=True)
    actual = git_head(dest)
    if actual != rev:
        raise RuntimeError(f"Clone of {dest} ended at {actual}, expected {rev}")
    return True


def quantile_sorted(vals_sorted: list[float], q: float) -> float:
    n = len(vals_sorted)
    idx = q * (n - 1)
    lo = int(idx)
    hi = min(lo + 1, n - 1)
    frac = idx - lo
    return vals_sorted[lo] * (1.0 - frac) + vals_sorted[hi] * frac


def summarize_series(round_samples: list[list[float]]) -> dict:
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


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Build and benchmark patched C++23 vole-mole.")
    ap.add_argument("pos_work_dir", nargs="?", help="Optional positional work_dir (legacy form)")
    ap.add_argument("pos_rounds", nargs="?", type=int, help="Optional positional rounds")
    ap.add_argument("pos_iters", nargs="?", type=int, help="Optional positional iters")
    ap.add_argument("--work-dir", help="Working directory for pinned checkouts and build outputs")
    ap.add_argument("--rounds", type=int, default=None, help="Number of paired A/B/C rounds (default: 5)")
    ap.add_argument("--iters", type=int, default=None, help="Timed iterations per round (default: 15)")
    ap.add_argument("--warmup", type=int, default=3, help="Warmup iterations per launch (default: 3)")
    ap.add_argument("--shuffle-seed", type=int, default=None, help="Optional RNG seed to shuffle round order (default: deterministic cyclic round-robin)")
    ap.add_argument("--out-json", default=None, help="Output JSON path (default: <work_dir>/benchmarks_run.json)")
    args = ap.parse_args()
    work_dir = args.work_dir or args.pos_work_dir
    if not work_dir:
        ap.error("Provide --work-dir <dir> (or positional <work_dir>).")
    args.work_dir = work_dir
    args.rounds = args.rounds if args.rounds is not None else (args.pos_rounds if args.pos_rounds is not None else 5)
    args.iters = args.iters if args.iters is not None else (args.pos_iters if args.pos_iters is not None else 15)
    return args


def main() -> None:
    args = parse_args()
    work = pathlib.Path(args.work_dir).resolve()
    rounds = args.rounds
    iters = args.iters
    warmup = args.warmup

    script_dir = pathlib.Path(__file__).resolve().parent
    patch_file = script_dir / "vole_mole_gadgets_cipherpow.patch"
    bench_cpp = script_dir / "bench_mole.cpp"
    patch_sha256 = hashlib.sha256(patch_file.read_bytes()).hexdigest()
    driver_sha256 = hashlib.sha256(bench_cpp.read_bytes()).hexdigest()

    work.mkdir(parents=True, exist_ok=True)
    base_vm = work / "vole-mole-base"
    clone_or_verify_pinned("https://github.com/cloudflareresearch/vole-mole.git", base_vm, EXPECTED_VM, expect_clean=False)
    # Verify base_vm tracked files (ignoring untracked subprojects) are clean
    tracked_dirty = subprocess.check_output(
        ["git", "-C", str(base_vm), "status", "--porcelain", "--untracked-files=no"], text=True
    ).strip()
    if tracked_dirty:
        raise RuntimeError(f"{base_vm} has modified tracked files:\n{tracked_dirty}")

    sub = base_vm / "subprojects"
    faest = sub / "faest-arch-opt"
    faest_patches = sorted((sub / "packagefiles/faest-arch-opt").glob("*.patch"))
    if not clone_or_verify_pinned("https://github.com/faest-sign/faest-arch-opt.git", faest, EXPECTED_FAEST, expect_clean=False):
        # Reset tracked files and remove patch-created untracked files while preserving cloned subprojects/xkcp
        subprocess.run(["git", "-C", str(faest), "checkout", "--", "."], check=True)
        subprocess.run(["git", "-C", str(faest), "clean", "-fd", "-e", "subprojects/xkcp"], check=True)
    if subprocess.check_output(["git", "-C", str(faest), "status", "--porcelain", "--untracked-files=no"], text=True).strip():
        raise RuntimeError(f"{faest} tracked working tree not clean before patching")
    for p in faest_patches:
        subprocess.run(["git", "-C", str(faest), "apply", str(p)], check=True)
        subprocess.run(["git", "-C", str(faest), "apply", "-R", "--check", str(p)], check=True)

    xkcp = faest / "subprojects/xkcp"
    if not clone_or_verify_pinned("https://github.com/XKCP/XKCP.git", xkcp, EXPECTED_XKCP, expect_clean=False):
        subprocess.run(["git", "-C", str(xkcp), "checkout", "--", "."], check=True)
        subprocess.run(["git", "-C", str(xkcp), "clean", "-fd"], check=True)
    if subprocess.check_output(["git", "-C", str(xkcp), "status", "--porcelain", "--untracked-files=no"], text=True).strip():
        raise RuntimeError(f"{xkcp} tracked working tree not clean before packagefiles copy")
    for item in (faest / "subprojects/packagefiles/xkcp").iterdir():
        dst = xkcp / item.name
        if item.is_dir():
            shutil.copytree(item, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(item, dst)

    pqov = sub / "pqov"
    pqov_patches = sorted((sub / "packagefiles/pqov-patches").glob("*.patch"))
    if not clone_or_verify_pinned("https://github.com/pqov/pqov.git", pqov, EXPECTED_PQOV, expect_clean=False):
        subprocess.run(["git", "-C", str(pqov), "checkout", "--", "."], check=True)
        subprocess.run(["git", "-C", str(pqov), "clean", "-fd"], check=True)
    if subprocess.check_output(["git", "-C", str(pqov), "status", "--porcelain", "--untracked-files=no"], text=True).strip():
        raise RuntimeError(f"{pqov} tracked working tree not clean before patching")
    for p in pqov_patches:
        subprocess.run(["git", "-C", str(pqov), "apply", str(p)], check=True)
        subprocess.run(["git", "-C", str(pqov), "apply", "-R", "--check", str(p)], check=True)

    # Create fresh patched sibling tree and verify patch applies cleanly against pinned base_vm
    patch_vm = work / "vole-mole-patched"
    if patch_vm.exists():
        shutil.rmtree(patch_vm)
    patch_vm.mkdir()
    for d in ["include", "src", "examples", "tests"]:
        shutil.copytree(base_vm / d, patch_vm / d)
    subprocess.run(["git", "-C", str(base_vm), "apply", "--check", str(patch_file)], check=True)
    subprocess.run(["patch", "-d", str(patch_vm), "-p1", "-i", str(patch_file)], check=True)

    # Generate FAEST CRT tables keyed by pinned faest HEAD + diff + generator scripts
    gen = work / "gen"
    gen.mkdir(exist_ok=True)
    faest_diff = subprocess.check_output(["git", "-C", str(faest), "diff"], text=False)
    gen_key_h = hashlib.sha256()
    gen_key_h.update(EXPECTED_FAEST.encode())
    gen_key_h.update(faest_diff)
    gen_key_h.update((faest / "tools/vole_mult_tables.py").read_bytes())
    gen_key_h.update((faest / "tools/gen_crt_tables.py").read_bytes())
    gen_key = gen_key_h.hexdigest()
    gen_stamp = gen / ".crt_tables_key"
    gen_stale = (not gen_stamp.exists()) or (gen_stamp.read_text().strip() != gen_key)
    presets = ["128f", "128s", "192f", "192f_em", "192s", "192s_em", "256f", "256s"]
    crt_cpps = []
    inc_lines = []
    for p in presets:
        js = gen / f"crt_constants_{p}.json"
        cpp = gen / f"crt_constants_{p}.cpp"
        hpp = gen / f"crt_constants_{p}.hpp"
        if gen_stale or not js.exists():
            subprocess.run(["python3", str(faest / "tools/vole_mult_tables.py"), "--preset", p, "--out", str(js)], check=True)
        if gen_stale or not cpp.exists():
            cpp.write_bytes(subprocess.check_output(["python3", str(faest / "tools/gen_crt_tables.py"), str(js)]))
        if gen_stale or not hpp.exists():
            hpp.write_bytes(subprocess.check_output(["python3", str(faest / "tools/gen_crt_tables.py"), "--header", str(js)]))
        crt_cpps.append(cpp)
        inc_lines.append(f'#include "crt_constants_{p}.hpp"\n')
    (gen / "generated_crt_constants.hpp").write_text("".join(inc_lines))
    gen_stamp.write_text(gen_key + "\n")

    # Compute transitive header tree digest across all include roots so .o cache invalidates on header edits
    hdr_h = hashlib.sha256()
    hdr_roots = [base_vm / "include", base_vm / "src", faest, gen, xkcp, pqov]
    hdr_exts = {".h", ".hpp", ".inc", ".hh", ".macros", ".inl", ".def"}
    seen_hdrs: set[pathlib.Path] = set()
    for root in hdr_roots:
        for hp in sorted(root.rglob("*")):
            if hp.is_file() and hp.suffix in hdr_exts and ".git" not in hp.parts:
                rp = hp.resolve()
                if rp not in seen_hdrs:
                    seen_hdrs.add(rp)
                    hdr_h.update(str(hp.relative_to(work)).encode() + b"\0")
                    hdr_h.update(hp.read_bytes() + b"\0")
    headers_digest = hdr_h.hexdigest()

    # Build shared objects keyed by compiler version, flags, transitive header digest, and source bytes
    compiler_ver = subprocess.check_output(["clang++", "--version"], text=True).splitlines()[0].strip()
    obj = work / "shared_obj"
    obj.mkdir(exist_ok=True)
    arch_flags = ["-O2", "-DNDEBUG", "-march=armv8.2-a+crypto", "-mtune=native", "-Wno-psabi", "-Wno-assume"]
    pqov_defs = ["-D_UTILS_BUILTIN_", "-D_OV256_119_45", "-D_OV_PKC", "-D_BLAS_NEON_", "-D_APPLE_SILICON_"]
    xkcp_incs = [
        xkcp, xkcp / "lib/common", xkcp / "lib/high/Keccak",
        xkcp / "lib/high/Keccak/FIPS202", xkcp / "lib/low/common",
        xkcp / "lib/low/KeccakP-1600/common",
        xkcp / "lib/low/KeccakP-1600/plain-64bits",
        xkcp / "lib/low/KeccakP-1600/plain-64bits/SnP",
        xkcp / "lib/low/KeccakP-1600-times4/ARMv8A",
    ]
    xkcp_inc_f = [f"-I{d}" for d in xkcp_incs]
    pqov_incs = [pqov / "src", pqov / "utils", pqov / "src/ref", pqov / "src/amd64", pqov / "src/neon", pqov / "utils/neon_aesinst"]
    pqov_inc_f = [f"-I{d}" for d in pqov_incs]
    faest_inc_f = [f"-I{faest}", f"-I{gen}"] + xkcp_inc_f

    jobs = []
    def add(src: pathlib.Path, cmd: list[str]) -> pathlib.Path:
        h = hashlib.sha256()
        h.update(compiler_ver.encode())
        h.update("\0".join(cmd).encode())
        h.update(headers_digest.encode())
        h.update(src.read_bytes())
        out = obj / (h.hexdigest()[:16] + "_" + src.name + ".o")
        if not out.exists():
            jobs.append((src, cmd + ["-c", str(src), "-o", str(out)]))
        return out

    shared_objs = []
    for s in [
        xkcp / "lib/high/Keccak/FIPS202/KeccakHash.c",
        xkcp / "lib/high/Keccak/KeccakSponge.c",
        xkcp / "lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c",
        xkcp / "lib/low/KeccakP-1600-times4/ARMv8A/KeccakP-1600-times4-armv8a.c",
    ]:
        shared_objs.append(add(s, ["clang"] + arch_flags + xkcp_inc_f))
    shared_objs.append(add(xkcp / "lib/low/KeccakP-1600-times4/ARMv8A/KeccakP-1600-times4-x4-v8a-asm.s", ["clang", "-x", "assembler-with-cpp"] + arch_flags + xkcp_inc_f))
    shared_objs.append(add(faest / "randomness_os.c", ["clang"] + arch_flags + ["-DHAVE_ARC4RANDOM_BUF", f"-I{faest}"]))
    for s in [
        pqov / "src/blas_matrix.c", pqov / "src/ov.c", pqov / "src/ov_keypair.c",
        pqov / "src/ov_keypair_computation.c", pqov / "src/ov_publicmap.c",
        pqov / "src/parallel_matrix_op.c", pqov / "utils/aes128_4r_ffs.c",
        pqov / "utils/fips202.c", pqov / "utils/utils_hash.c", pqov / "utils/utils_prng.c",
        pqov / "utils/utils_randombytes.c", pqov / "src/ref/blas_matrix_ref.c",
        pqov / "src/neon/blas_matrix_neon.c", pqov / "src/neon/gf16_tabs_neon.c",
        pqov / "utils/neon_aesinst/aes_neonaes.c",
    ]:
        shared_objs.append(add(s, ["clang", "-std=c99", "-flax-vector-conversions"] + arch_flags + pqov_defs + pqov_inc_f))
    for s in [
        faest / "aes.cpp", faest / "polynomials_constants.cpp",
        faest / "sha3/KeccakHash-times4.c", faest / "sha3/KeccakSponge-times4.c",
        faest / "small_vole.cpp", faest / "vector_com.cpp", faest / "vole_commit.cpp",
    ] + crt_cpps:
        cc = ["clang", "-std=c11"] if s.suffix == ".c" else ["clang++", "-std=c++23"]
        shared_objs.append(add(s, cc + arch_flags + faest_inc_f))
    vm_shared_inc = [f"-I{base_vm / 'include'}", f"-I{base_vm / 'src'}"] + faest_inc_f + [f"-I{pqov / 'src'}"]
    for s in [base_vm / "src/keccak/keccak.cpp", base_vm / "src/random.cpp", base_vm / "src/uov/uov.cpp"]:
        shared_objs.append(add(s, ["clang++", "-std=c++23"] + arch_flags + pqov_defs + vm_shared_inc))

    def run_j(j):
        r = subprocess.run(j[1], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"FAIL {j[0]}:\n{r.stderr[:1500]}")
    with ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(run_j, jobs))

    bins = {}
    for label, vdir, xdefs in [
        ("baseline", base_vm, []),
        ("gadgets_shake", patch_vm, []),
        ("gadgets_rivain12", patch_vm, ["-DVOLE_MOLE_RIVAIN_CIPHERPOW"]),
        ("gadgets_128s_shake", patch_vm, ["-DVOLE_MOLE_EM128S"]),
        ("gadgets_128s_rivain11", patch_vm, ["-DVOLE_MOLE_EM128S", "-DVOLE_MOLE_RIVAIN_CIPHERPOW"]),
    ]:
        vout = work / f"bin_{label}"
        if vout.exists():
            shutil.rmtree(vout)
        vout.mkdir()
        inc_f = [f"-I{vdir / 'include'}", f"-I{vdir / 'src'}"] + faest_inc_f + [f"-I{pqov / 'src'}"]
        lobjs = []
        for s in [vdir / "src/act/act.cpp", vdir / "src/ihat/ihat.cpp", vdir / "src/pomfrit/pomfrit.cpp"]:
            o = vout / f"{s.stem}.o"
            subprocess.run(["clang++", "-std=c++23"] + arch_flags + pqov_defs + xdefs + inc_f + ["-c", str(s), "-o", str(o)], check=True)
            lobjs.append(o)
        eb = vout / f"bench_mole_{label}"
        subprocess.run(["clang++", "-std=c++23"] + arch_flags + pqov_defs + xdefs + inc_f + [str(bench_cpp)] + [str(o) for o in shared_objs + lobjs] + ["-o", str(eb)], check=True)
        bins[label] = eb

    order = ["baseline", "gadgets_shake", "gadgets_rivain12", "gadgets_128s_shake", "gadgets_128s_rivain11"]
    raw: dict[str, list[dict]] = {k: [] for k in order}
    round_orders = []
    rng = random.Random(args.shuffle_seed) if args.shuffle_seed is not None else None
    schedule_mode = f"seeded_random_shuffle(seed={args.shuffle_seed})" if rng is not None else "deterministic_cyclic_round_robin"
    t0 = time.time()
    for r in range(rounds):
        if rng is not None:
            rot = list(order)
            rng.shuffle(rot)
        else:
            rot = order[r % len(order):] + order[:r % len(order)]
        round_orders.append(rot)
        for label in rot:
            rec = json.loads(subprocess.check_output([str(bins[label]), str(iters), str(warmup)], text=True))
            # Fail-closed per-round assertions on every honest and tamper check
            assert rec["ihat_honest_pass"] == rec["ihat_honest_total"], f"{label} r={r} IHAT honest fail"
            assert rec["unbound_ihat_honest_pass"] == rec["unbound_ihat_honest_total"], f"{label} r={r} Unbound fail"
            assert rec["ihat_tamper_reject"] == rec["ihat_tamper_total"], f"{label} r={r} IHAT tamper fail"
            assert rec["act_honest_pass"] == rec["act_honest_total"], f"{label} r={r} ACT honest fail"
            assert rec["act_tamper_reject"] == rec["act_tamper_total"], f"{label} r={r} ACT tamper fail"
            raw[label].append(rec)
    elapsed_wall = round(time.time() - t0, 2)

    try:
        cpu_brand = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    except Exception:
        cpu_brand = platform.processor() or platform.machine()

    variants_out = {}
    for label in order:
        recs = raw[label]
        r0 = recs[0]
        variants_out[label] = {
            "timed_ihat_anchors": r0["timed_ihat_anchors"],
            "timed_ihat_issuer_index": r0["timed_ihat_issuer_index"],
            "ihat_proof_bytes": r0["ihat_proof_bytes"],
            "ihat_request_bytes": r0["ihat_request_bytes"],
            "unbound_ihat_proof_bytes": r0["unbound_ihat_proof_bytes"],
            "unbound_ihat_request_bytes": r0["unbound_ihat_request_bytes"],
            "act_proof_bytes": r0["act_proof_bytes"],
            "act_request_bytes": r0["act_request_bytes"],
            "total_timed_iters": rounds * iters,
            "per_round_ihat_honest": [f"{x['ihat_honest_pass']}/{x['ihat_honest_total']}" for x in recs],
            "per_round_unbound_honest": [f"{x['unbound_ihat_honest_pass']}/{x['unbound_ihat_honest_total']}" for x in recs],
            "per_round_ihat_tamper_reject": [f"{x['ihat_tamper_reject']}/{x['ihat_tamper_total']}" for x in recs],
            "per_round_act_honest": [f"{x['act_honest_pass']}/{x['act_honest_total']}" for x in recs],
            "per_round_act_tamper_reject": [f"{x['act_tamper_reject']}/{x['act_tamper_total']}" for x in recs],
            "ihat_prove_us": summarize_series([x["ihat_prove_us"] for x in recs]),
            "ihat_verify_us": summarize_series([x["ihat_verify_us"] for x in recs]),
            "act_prove_us": summarize_series([x["act_prove_us"] for x in recs]),
            "act_spend_response_us": summarize_series([x["act_spend_response_us"] for x in recs]),
        }

    report = {
        "benchmark_name": "vole_mole_cpp23_apple_m2",
        "samples_n": rounds * iters,
        "baseline_threads": 1,
        "candidate_threads": 1,
        "cap_hit_rate": 0.0,
        "e2e_verified": True,
        "environment": {
            "cpu": cpu_brand,
            "os": f"{platform.system()} {platform.release()} {platform.machine()}",
            "compiler": compiler_ver,
            "cxxflags": "-std=c++23 -O2 -DNDEBUG -march=armv8.2-a+crypto -mtune=native",
            "vole_mole_upstream_commit": EXPECTED_VM,
            "patch_sha256": patch_sha256,
            "bench_driver_sha256": driver_sha256,
            "scheduling_clock": "Single-threaded requesting P-core QoS via pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0); timed via CLOCK_THREAD_CPUTIME_ID.",
            "schedule_mode": schedule_mode,
            "rng_seed": args.shuffle_seed,
            "headers_tree_sha256": headers_digest,
            "protocol": f"Interleaved 5-variant paired rounds (128f baseline/gadgets_shake/gadgets_rivain12 + 128s gadgets_shake/gadgets_rivain11; {rounds} rounds x {iters} timed iterations + {warmup} warmup per round; {schedule_mode}).",
            "round_orders": round_orders,
            "elapsed_wall_s": elapsed_wall,
        },
        "variants": variants_out,
    }

    out_json = pathlib.Path(args.out_json) if args.out_json else (work / "benchmarks_run.json")
    out_json.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Reproduced paired {rounds}x{iters} benchmark cleanly ({elapsed_wall}s) -> {out_json}")
    base = variants_out["baseline"]
    for label in order:
        v = variants_out[label]
        ip = v["ihat_prove_us"]["median_us"] / 1000.0
        iv = v["ihat_verify_us"]["median_us"] / 1000.0
        ap = v["act_prove_us"]["median_us"] / 1000.0
        asr = v["act_spend_response_us"]["median_us"] / 1000.0
        print(
            f"  {label:18s}: IHAT(N={v['timed_ihat_anchors']})={v['ihat_request_bytes']}B "
            f"(prove {ip:.3f}ms / verify {iv:.3f}ms) | ACT={v['act_request_bytes']}B "
            f"(prove {ap:.3f}ms / spend_resp {asr:.3f}ms)"
        )


if __name__ == "__main__":
    main()
