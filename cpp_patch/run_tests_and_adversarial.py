#!/usr/bin/env python3
"""
One-command reproducible runner for all 15 upstream C++23 vole-mole test binaries
(across baseline KAT parity + 3 patched modes: 128f+SHAKE, 128f+Rivain12, 128s+Rivain11)
and the standalone C++23 malicious-prover adversarial security suite across all 4 modes.

Reuses pinned checkouts created by `cpp_patch/build_and_bench.py --work-dir <dir>`,
or clones pinned commits automatically when pointed at an empty `--work-dir`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

EXPECTED_VM = "87af6871f49d29f9613ee893485c50566ca7d620"
EXPECTED_FAEST = "1d8330979cb467c54edac43ffe695da249fa3417"
EXPECTED_PQOV = "fac2ec1fe6d8ea508eab4b98eb5341e1eed930a4"
EXPECTED_XKCP = "eb5244d6b95fb1c434b211bac293093e18aa8fd1"


def run_job(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")


def git_head(repo: pathlib.Path) -> str:
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def clone_or_verify_pinned(url: str, dest: pathlib.Path, rev: str) -> bool:
    if dest.exists():
        if git_head(dest) != rev:
            raise RuntimeError(f"{dest} HEAD mismatch, expected {rev}")
        return False
    subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "1", "origin", rev], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", rev], check=True)
    return True


def main() -> None:
    ap = argparse.ArgumentParser(description="Run all C++23 upstream tests and adversarial suites.")
    ap.add_argument("--work-dir", required=True, help="Working directory (can reuse build_and_bench.py work-dir)")
    ap.add_argument("--out-json", default=None)
    args = ap.parse_args()

    script_dir = pathlib.Path(__file__).resolve().parent
    patch_file = script_dir / "vole_mole_gadgets_cipherpow.patch"
    adv_cpp = script_dir / "test_adversarial.cpp"
    gtest_inc = script_dir / "gtest_shim"
    work = pathlib.Path(args.work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)

    base_vm = work / "vole-mole-base"
    clone_or_verify_pinned("https://github.com/cloudflareresearch/vole-mole.git", base_vm, EXPECTED_VM)
    sub = base_vm / "subprojects"
    faest = sub / "faest-arch-opt"
    if not clone_or_verify_pinned("https://github.com/faest-sign/faest-arch-opt.git", faest, EXPECTED_FAEST):
        subprocess.run(["git", "-C", str(faest), "checkout", "--", "."], check=True)
        subprocess.run(["git", "-C", str(faest), "clean", "-fd", "-e", "subprojects/xkcp"], check=True)
    for p in sorted((sub / "packagefiles/faest-arch-opt").glob("*.patch")):
        subprocess.run(["git", "-C", str(faest), "apply", str(p)], check=True)

    xkcp = faest / "subprojects/xkcp"
    if not clone_or_verify_pinned("https://github.com/XKCP/XKCP.git", xkcp, EXPECTED_XKCP):
        subprocess.run(["git", "-C", str(xkcp), "checkout", "--", "."], check=True)
        subprocess.run(["git", "-C", str(xkcp), "clean", "-fd"], check=True)
    for item in (faest / "subprojects/packagefiles/xkcp").iterdir():
        dst = xkcp / item.name
        if item.is_dir():
            shutil.copytree(item, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(item, dst)

    pqov = sub / "pqov"
    if not clone_or_verify_pinned("https://github.com/pqov/pqov.git", pqov, EXPECTED_PQOV):
        subprocess.run(["git", "-C", str(pqov), "checkout", "--", "."], check=True)
        subprocess.run(["git", "-C", str(pqov), "clean", "-fd"], check=True)
    for p in sorted((sub / "packagefiles/pqov-patches").glob("*.patch")):
        subprocess.run(["git", "-C", str(pqov), "apply", str(p)], check=True)

    patch_vm = work / "vole-mole-patched"
    if patch_vm.exists():
        shutil.rmtree(patch_vm)
    patch_vm.mkdir()
    for d in ("include", "src", "examples", "tests"):
        shutil.copytree(base_vm / d, patch_vm / d)
    subprocess.run(["git", "-C", str(base_vm), "apply", "--check", str(patch_file)], check=True)
    subprocess.run(["patch", "-d", str(patch_vm), "-p1", "-i", str(patch_file)], check=True)

    gen = work / "gen"
    gen.mkdir(exist_ok=True)
    presets = ["128f", "128s", "192f", "192f_em", "192s", "192s_em", "256f", "256s"]
    inc_lines = []
    for p in presets:
        js = gen / f"crt_constants_{p}.json"
        cpp = gen / f"crt_constants_{p}.cpp"
        hpp = gen / f"crt_constants_{p}.hpp"
        if not js.exists():
            subprocess.run(["python3", str(faest / "tools/vole_mult_tables.py"), "--preset", p, "--out", str(js)], check=True)
        if not cpp.exists():
            cpp.write_bytes(subprocess.check_output(["python3", str(faest / "tools/gen_crt_tables.py"), str(js)]))
        if not hpp.exists():
            hpp.write_bytes(subprocess.check_output(["python3", str(faest / "tools/gen_crt_tables.py"), "--header", str(js)]))
        inc_lines.append(f'#include "crt_constants_{p}.hpp"\n')
    (gen / "generated_crt_constants.hpp").write_text("".join(inc_lines))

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

    build = work / "test_build"
    obj_dir = build / "shared_obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    jobs: list[list[str]] = []
    shared: list[pathlib.Path] = []
    clang_ver = subprocess.check_output(["clang++", "--version"], text=True).splitlines()[0]
    hdr_hasher = hashlib.sha256()
    hdr_hasher.update(clang_ver.encode())
    for root in (faest, pqov, xkcp, gen):
        for hp in sorted(p for p in root.rglob("*") if p.suffix in (".h", ".hpp", ".inc", ".macros", ".inl", ".def")):
            hdr_hasher.update(str(hp.relative_to(root)).encode())
            hdr_hasher.update(hp.read_bytes())
    hdr_digest = hdr_hasher.hexdigest()[:16]

    def add(src: pathlib.Path, cmd: list[str]) -> None:
        src_digest = hashlib.sha256(src.read_bytes()).hexdigest()[:16]
        key = hashlib.sha256(f"{src}\0{src_digest}\0{hdr_digest}\0{' '.join(cmd)}".encode()).hexdigest()[:12]
        out = obj_dir / f"{src.stem}_{key}.o"
        shared.append(out)
        if not out.exists():
            jobs.append(cmd + ["-c", str(src), "-o", str(out)])

    for s in [
        xkcp / "lib/high/Keccak/FIPS202/KeccakHash.c",
        xkcp / "lib/high/Keccak/KeccakSponge.c",
        xkcp / "lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c",
        xkcp / "lib/low/KeccakP-1600-times4/ARMv8A/KeccakP-1600-times4-armv8a.c",
    ]:
        add(s, ["clang"] + arch_flags + xkcp_inc_f)
    add(xkcp / "lib/low/KeccakP-1600-times4/ARMv8A/KeccakP-1600-times4-x4-v8a-asm.s",
        ["clang", "-x", "assembler-with-cpp"] + arch_flags + xkcp_inc_f)
    add(faest / "randomness_os.c", ["clang"] + arch_flags + ["-DHAVE_ARC4RANDOM_BUF", f"-I{faest}"])
    for s in [
        pqov / "src/blas_matrix.c", pqov / "src/ov.c", pqov / "src/ov_keypair.c",
        pqov / "src/ov_keypair_computation.c", pqov / "src/ov_publicmap.c",
        pqov / "src/parallel_matrix_op.c", pqov / "utils/aes128_4r_ffs.c",
        pqov / "utils/fips202.c", pqov / "utils/utils_hash.c", pqov / "utils/utils_prng.c",
        pqov / "utils/utils_randombytes.c", pqov / "src/ref/blas_matrix_ref.c",
        pqov / "src/neon/blas_matrix_neon.c", pqov / "src/neon/gf16_tabs_neon.c",
        pqov / "utils/neon_aesinst/aes_neonaes.c",
    ]:
        add(s, ["clang", "-std=c99", "-flax-vector-conversions"] + arch_flags + pqov_defs + pqov_inc_f)
    for s in [
        faest / "aes.cpp", faest / "polynomials_constants.cpp",
        faest / "sha3/KeccakHash-times4.c", faest / "sha3/KeccakSponge-times4.c",
        faest / "small_vole.cpp", faest / "vector_com.cpp", faest / "vole_commit.cpp",
        faest / "faest.cpp",
        faest / "owf_proof_enc_v2.cpp", faest / "owf_proof_enc_v3.cpp", faest / "owf_proof_key_sched.cpp",
        faest / "owf_proof_v2.cpp", faest / "owf_proof_v2_em.cpp",
        faest / "owf_proof_v3.cpp", faest / "owf_proof_v3_em.cpp",
    ] + [gen / f"crt_constants_{p}.cpp" for p in presets]:
        cc = ["clang", "-std=c11"] if s.suffix == ".c" else ["clang++", "-std=c++23"]
        add(s, cc + arch_flags + faest_inc_f)

    t0 = time.monotonic()
    if jobs:
        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(run_job, jobs))

    def build_vm(vm_root: pathlib.Path, tag: str, defs: list[str]) -> list[pathlib.Path]:
        od = build / f"vm_{tag}"
        od.mkdir(parents=True, exist_ok=True)
        inc_f = [f"-I{vm_root / 'include'}", f"-I{vm_root / 'src'}"] + faest_inc_f + pqov_inc_f
        vsrcs = [
            vm_root / "src/act/act.cpp", vm_root / "src/ihat/ihat.cpp",
            vm_root / "src/keccak/keccak.cpp", vm_root / "src/pomfrit/pomfrit.cpp",
            vm_root / "src/random.cpp", vm_root / "src/uov/uov.cpp",
        ]
        objs = [od / f"{s.stem}.o" for s in vsrcs]
        cmds = [["clang++", "-std=c++23"] + arch_flags + pqov_defs + defs + inc_f + ["-c", str(s), "-o", str(o)] for s, o in zip(vsrcs, objs)]
        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(run_job, cmds))
        return objs

    tests = [
        ("act_issue", "act/test_issue.cpp"), ("act_spend", "act/test_spend.cpp"), ("act", "act/test_act.cpp"),
        ("ihat_issue", "ihat/test_issue.cpp"), ("unbound_ihat_issue", "ihat/test_unbound_issue.cpp"),
        ("ihat_redeem", "ihat/test_redeem.cpp"), ("unbound_ihat_redeem", "ihat/test_unbound_redeem.cpp"),
        ("ihat", "ihat/test_ihat.cpp"), ("unbound_ihat", "ihat/test_unbound_ihat.cpp"),
        ("keccak", "keccak/test_keccak.cpp"), ("pomfrit", "pomfrit/test_pomfrit.cpp"),
        ("poly2d", "poly2d/test_poly2d.cpp"), ("random", "random/test_random.cpp"),
        ("uov", "uov/test_uov.cpp"), ("voleith", "voleith/test_voleith.cpp"),
    ]
    summary = {"upstream_suites": {}, "adversarial_suites": {}}
    for mname, vroot, defs in [
        ("baseline_upstream_kats", base_vm, ["-DVOLE_MOLE_CHECK_UPSTREAM_KAT"]),
        ("patched_128f_shake", patch_vm, []),
        ("patched_128f_rivain12", patch_vm, ["-DVOLE_MOLE_RIVAIN_CIPHERPOW"]),
        ("patched_128s_rivain11", patch_vm, ["-DVOLE_MOLE_EM128S", "-DVOLE_MOLE_RIVAIN_CIPHERPOW"]),
    ]:
        vm_objs = build_vm(vroot, mname, defs)
        bd = build / f"bins_{mname}"
        bd.mkdir(parents=True, exist_ok=True)
        inc_f = [f"-I{gtest_inc}", f"-I{vroot / 'include'}", f"-I{vroot / 'src'}", f"-I{vroot / 'tests'}"] + faest_inc_f + pqov_inc_f
        ddef = f'-DVOLE_MOLE_TEST_DATA_DIR="{vroot / "tests"}"'
        cmds = []
        bins = []
        for tname, trel in tests:
            exe = bd / f"test_{tname}"
            bins.append((tname, exe))
            cmds.append(["clang++", "-std=c++23"] + arch_flags + pqov_defs + defs + [ddef] + inc_f + [str(vroot / "tests" / trel)] + [str(o) for o in vm_objs + shared] + ["-o", str(exe)])
        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(run_job, cmds))
        total = 0
        for tname, exe in bins:
            res = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            line = [l for l in res.stdout.splitlines() if "SUMMARY" in l][-1]
            p = int(line.split("passed=")[1].split()[0])
            f = int(line.split("failed=")[1].split()[0])
            assert f == 0, f"{mname}/{tname} failed"
            total += p
        print(f"[PASS] {mname}: 15/15 binaries, {total} test cases, 0 failed")
        summary["upstream_suites"][mname] = {"binaries_passed": 15, "cases_passed": total}

    for name, defs in [
        ("128f_shake", []),
        ("128f_rivain12", ["-DVOLE_MOLE_RIVAIN_CIPHERPOW"]),
        ("128s_shake", ["-DVOLE_MOLE_EM128S"]),
        ("128s_rivain11", ["-DVOLE_MOLE_EM128S", "-DVOLE_MOLE_RIVAIN_CIPHERPOW"]),
    ]:
        vm_objs = build_vm(patch_vm, f"adv_{name}", defs)
        inc_f = [f"-I{patch_vm / 'include'}", f"-I{patch_vm / 'src'}", f"-I{patch_vm / 'tests'}"] + faest_inc_f + pqov_inc_f
        exe = build / f"cpp_adv_{name}"
        run_job(["clang++", "-std=c++23"] + arch_flags + pqov_defs + defs + inc_f + [str(adv_cpp)] + [str(o) for o in vm_objs + shared] + ["-o", str(exe)])
        out = subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout.strip()
        print(f"[PASS] {out}")
        summary["adversarial_suites"][name] = out

    out_path = pathlib.Path(args.out_json) if args.out_json else (work / "cpp_tests_and_adv.json")
    out_path.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"ALL C++23 TESTS & ADVERSARIAL SUITES PASSED in {time.monotonic()-t0:.1f}s -> {out_path}")


if __name__ == "__main__":
    main()
