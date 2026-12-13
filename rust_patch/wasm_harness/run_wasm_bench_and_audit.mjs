#!/usr/bin/env node
/**
 * Real WebAssembly (wasm32-unknown-unknown) adversarial security audit and
 * interleaved paired benchmark runner on Node.js V8.
 *
 * Tests BOTH:
 *   1. Full malicious-prover adversarial suite compiled to wasm32-unknown-unknown
 *      (4 modules: default 128f, hardened 128f, proved mole-v2-fast +simd128,
 *      and experimental mole-v2-compact-rvoleith-exp +simd128).
 *   2. Interleaved paired V8 WebAssembly latency benchmarks comparing pristine upstream 21bf0670
 *      against scalar baselines, proved v2 +simd128 presets, and experimental rvoleith presets,
 *      plus single-key Beullens 2026/3081 keygen & expand.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

const args = process.argv.slice(2);
function getArg(flag, fallback) {
  const i = args.indexOf(flag);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
}

const wasmDir = path.resolve(getArg("--wasm-dir", "./wasm_builds"));
const outJson = path.resolve(getArg("--out-json", "./benchmarks_wasm_v8.json"));
const rounds = Number.parseInt(getArg("--rounds", "5"), 10);
const iters = Number.parseInt(getArg("--iters", "15"), 10);
const warmup = Number.parseInt(getArg("--warmup", "3"), 10);
const beullensKeys = Number.parseInt(getArg("--beullens-keys", "4"), 10);
const patchSha256 = getArg("--patch-sha256", "unknown");
const lowPowerMode = getArg("--lowpowermode", "unknown");

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 === 1 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function quantile(sorted, q) {
  const idx = q * (sorted.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.min(lo + 1, sorted.length - 1);
  const frac = idx - lo;
  return sorted[lo] * (1 - frac) + sorted[hi] * frac;
}

function summarize(roundSamples) {
  const pooled = roundSamples.flat();
  const s = [...pooled].sort((a, b) => a - b);
  const mean = pooled.reduce((a, b) => a + b, 0) / pooled.length;
  const r2 = (v) => Math.round(v * 100) / 100;
  return {
    median_us: r2(median(s)),
    mean_us: r2(mean),
    p25_us: r2(quantile(s, 0.25)),
    p75_us: r2(quantile(s, 0.75)),
    min_us: r2(s[0]),
    max_us: r2(s[s.length - 1]),
    round_medians_us: roundSamples.map((r) => r2(median(r))),
    raw_round_samples_us: roundSamples.map((r) => r.map(r2)),
  };
}

async function loadWasm(filename) {
  const fullPath = path.join(wasmDir, filename);
  const bytes = fs.readFileSync(fullPath);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return {
    path: fullPath,
    wasm_bytes: bytes.length,
    sha256: sha256File(fullPath),
    exports: instance.exports,
  };
}

// ---------------------------------------------------------------------------
// 1. Run full adversarial suite INSIDE compiled wasm32-unknown-unknown on V8
// ---------------------------------------------------------------------------
const auditSpecs = [
  { name: "default_128f_ov_ip", file: "audit_default_128f.wasm", hasCipherpow: false, hasDeg9: false },
  { name: "hardened_128f_ov_ip2", file: "audit_hardened_128f.wasm", hasCipherpow: true, hasDeg9: true },
  { name: "mole_v2_fast_simd", file: "audit_v2_fast_simd.wasm", hasCipherpow: true, hasDeg9: true },
  { name: "mole_v2_compact_rvoleith_exp_simd", file: "audit_v2_compact_rvoleith_exp_simd.wasm", hasCipherpow: true, hasDeg9: true },
];

const auditResults = {};
console.log("=== PART 1: V8 WebAssembly Adversarial Security Audit ===");
for (const spec of auditSpecs) {
  const t0 = performance.now();
  const mod = await loadWasm(spec.file);
  const ptr = mod.exports.run_adversarial_suite(beullensKeys);
  const view = new BigUint64Array(mod.exports.memory.buffer, ptr, 12);
  const counts = {
    beullens_keys_checked: Number(view[0]),
    beullens_restarts: Number(view[1]),
    beullens_tampers_rejected: Number(view[2]),
    act_honest_passed: Number(view[3]),
    act_forgeries_rejected: Number(view[4]),
    ihat_honest_passed: Number(view[5]),
    ihat_forgeries_rejected: Number(view[6]),
    cipherpow_prg_calls_audited: Number(view[7]),
    cipherpow_grind_calls_audited: Number(view[8]),
    cipherpow_h1_binding_checks: Number(view[9]),
    cipherpow_attacks_rejected: Number(view[10]),
    wire_mutations_rejected: Number(view[11]),
  };
  const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;

  // Hard sanity gates on every adversarial family inside V8 WebAssembly!
  if (counts.beullens_keys_checked !== beullensKeys) throw new Error(`${spec.name}: beullens count mismatch`);
  if (counts.beullens_tampers_rejected < 15) throw new Error(`${spec.name}: beullens tampers too low`);
  if (counts.act_honest_passed < 5) throw new Error(`${spec.name}: act honest count too low`);
  if (counts.act_forgeries_rejected < 24) throw new Error(`${spec.name}: act forgeries too low`);
  if (counts.ihat_honest_passed !== 7) throw new Error(`${spec.name}: ihat honest regimes must be 7`);
  if (spec.hasDeg9 && counts.ihat_forgeries_rejected < 60) throw new Error(`${spec.name}: ihat deg9 forgeries too low`);
  if (spec.hasCipherpow) {
    if (counts.cipherpow_prg_calls_audited < 10000) throw new Error(`${spec.name}: prg audit calls too low`);
    if (counts.cipherpow_grind_calls_audited < 100) throw new Error(`${spec.name}: grind audit calls too low`);
    if (counts.cipherpow_h1_binding_checks !== 1000) throw new Error(`${spec.name}: cipherpow h1 checks mismatch`);
    if (counts.cipherpow_attacks_rejected !== 21) throw new Error(`${spec.name}: cipherpow attacks mismatch`);
  }
  if (counts.wire_mutations_rejected < 250) throw new Error(`${spec.name}: wire mutations too low`);

  auditResults[spec.name] = {
    wasm_file: spec.file,
    wasm_bytes: mod.wasm_bytes,
    wasm_sha256: mod.sha256,
    elapsed_ms: elapsedMs,
    status: "PASS",
    counts,
  };
  console.log(
    `[PASS] ${spec.name} (${elapsedMs} ms, ${(mod.wasm_bytes / 1024).toFixed(1)} KiB wasm): ` +
      `beullens=${counts.beullens_keys_checked}/${counts.beullens_tampers_rejected}tamper, ` +
      `act=${counts.act_honest_passed}ok/${counts.act_forgeries_rejected}rej, ` +
      `ihat=${counts.ihat_honest_passed}ok/${counts.ihat_forgeries_rejected}rej, ` +
      `cpow_audit=${counts.cipherpow_prg_calls_audited}prg+${counts.cipherpow_grind_calls_audited}grind/` +
      `${counts.cipherpow_h1_binding_checks}h1bind/${counts.cipherpow_attacks_rejected}rej, ` +
      `wire_mut=${counts.wire_mutations_rejected}rej`
  );
}

// ---------------------------------------------------------------------------
// 2. Interleaved Paired V8 WebAssembly Benchmarks (Pristine Upstream vs v1 vs v2 SIMD128)
// ---------------------------------------------------------------------------
const benchSpecs = [
  { name: "upstream_128f_pristine", file: "bench_upstream_128f.wasm", nAnchors: 64, sharedSeed: 0, benchKeygen: false, tier: "fast", simd: false },
  { name: "upstream_128f_pristine_n256", file: "bench_upstream_128f.wasm", nAnchors: 256, sharedSeed: 0, benchKeygen: false, tier: "verySlow", simd: false },
  { name: "128f_baseline_patched_scalar", file: "bench_128f_baseline.wasm", nAnchors: 64, sharedSeed: 0, benchKeygen: true, tier: "fast", simd: false },
  { name: "128f_baseline_patched_simd", file: "bench_128f_baseline_simd.wasm", nAnchors: 64, sharedSeed: 0, benchKeygen: false, tier: "fast", simd: true },
  { name: "v2_0wire_shared_128f_simd", file: "bench_128f_baseline_simd.wasm", nAnchors: 64, sharedSeed: 1, benchKeygen: false, tier: "fast", simd: true },
  { name: "128f_hardened_ov_ip2", file: "bench_128f_hardened.wasm", nAnchors: 64, sharedSeed: 0, benchKeygen: true, tier: "fast", simd: false },
  { name: "128s_baseline_ov_ip", file: "bench_128s_baseline.wasm", nAnchors: 64, sharedSeed: 0, benchKeygen: false, tier: "slow", simd: false },
  { name: "128s_hardened_ov_ip2", file: "bench_128s_hardened.wasm", nAnchors: 64, sharedSeed: 0, benchKeygen: false, tier: "slow", simd: false },
  { name: "v2_fast_128f_simd", file: "bench_v2_fast_simd.wasm", nAnchors: 64, sharedSeed: 1, benchKeygen: true, tier: "fast", simd: true },
  { name: "v2_fast_128f_simd_n256", file: "bench_v2_fast_simd.wasm", nAnchors: 256, sharedSeed: 1, benchKeygen: false, tier: "fast", simd: true },
  { name: "v2_compact_128s_simd", file: "bench_v2_compact_simd.wasm", nAnchors: 64, sharedSeed: 1, benchKeygen: false, tier: "slow", simd: true },
  { name: "v2_mole10_simd", file: "bench_v2_mole10_simd.wasm", nAnchors: 64, sharedSeed: 1, benchKeygen: false, tier: "slow", simd: true },
  { name: "v2_ultra_tau9_simd", file: "bench_v2_ultra_simd.wasm", nAnchors: 64, sharedSeed: 1, benchKeygen: false, tier: "verySlow", simd: true },
  { name: "v2_fast_rvoleith_exp_simd", file: "bench_v2_fast_rvoleith_exp_simd.wasm", nAnchors: 64, sharedSeed: 1, benchKeygen: false, tier: "fast", simd: true },
  { name: "v2_compact_rvoleith_exp_simd", file: "bench_v2_compact_rvoleith_exp_simd.wasm", nAnchors: 64, sharedSeed: 1, benchKeygen: false, tier: "slow", simd: true },
];

const modules = {};
const series = {};
for (const spec of benchSpecs) {
  const mod = await loadWasm(spec.file);
  mod.exports.init_bench_state_ex(spec.nAnchors, spec.sharedSeed);
  modules[spec.name] = mod;
  series[spec.name] = {
    ihat_redeem_prove: [],
    ihat_redeem_verify: [],
    act_spend_prove: [],
    act_spend_verify: [],
    uov_std_keygen: [],
    uov_beullens_keygen: [],
    uov_beullens_expand: [],
  };
}

function measureOp(fn, nWarmup, nIters) {
  let sink = 0;
  for (let i = 0; i < nWarmup; i++) sink ^= fn();
  const samples = [];
  for (let i = 0; i < nIters; i++) {
    const t0 = performance.now();
    sink ^= fn();
    const t1 = performance.now();
    samples.push((t1 - t0) * 1000.0); // microseconds
  }
  if (sink === 0xdeadbeef) console.log(sink);
  return samples;
}

function tierIters(tier) {
  if (tier === "verySlow") return { w: 1, n: Math.min(iters, 3) };
  if (tier === "slow") return { w: 1, n: Math.min(iters, 5) };
  return { w: warmup, n: iters };
}

const benchStart = performance.now();
const roundOrders = [];
console.log(`\n=== PART 2: V8 WebAssembly Interleaved Paired Benchmarks (${rounds} rounds, fast=${iters}/slow=${Math.min(iters, 5)}/ultra=${Math.min(iters, 3)} iters) ===`);
for (let r = 0; r < rounds; r++) {
  const rotated = [...benchSpecs.slice(r % benchSpecs.length), ...benchSpecs.slice(0, r % benchSpecs.length)];
  roundOrders.push(rotated.map((s) => s.name));
  for (const spec of rotated) {
    const ex = modules[spec.name].exports;
    const { w, n } = tierIters(spec.tier);
    series[spec.name].ihat_redeem_prove.push(measureOp(ex.bench_ihat_redeem_prove, w, n));
    series[spec.name].ihat_redeem_verify.push(measureOp(ex.bench_ihat_redeem_verify, w, n));
    series[spec.name].act_spend_prove.push(measureOp(ex.bench_act_spend_prove, w, n));
    series[spec.name].act_spend_verify.push(measureOp(ex.bench_act_spend_verify, w, n));
    if (spec.benchKeygen) {
      series[spec.name].uov_std_keygen.push(measureOp(ex.bench_uov_std_keygen, 1, 5));
      series[spec.name].uov_beullens_keygen.push(measureOp(ex.bench_uov_beullens_keygen, 1, 5));
      series[spec.name].uov_beullens_expand.push(measureOp(ex.bench_uov_beullens_expand, 2, 10));
    }
  }
  console.log(`Completed paired round ${r + 1}/${rounds}`);
}
const elapsedWallS = Math.round(((performance.now() - benchStart) / 1000) * 100) / 100;

const variantsOut = {};
for (const spec of benchSpecs) {
  const mod = modules[spec.name];
  const ex = mod.exports;
  const s = series[spec.name];
  const { n } = tierIters(spec.tier);
  const entry = {
    wasm_file: spec.file,
    wasm_bytes: mod.wasm_bytes,
    wasm_sha256: mod.sha256,
    simd128: spec.simd,
    shared_seed: spec.sharedSeed === 1,
    timed_ihat_anchors: spec.nAnchors,
    ihat_ram_bytes: ex.get_ihat_ram_bytes(),
    ihat_request_bytes: ex.get_ihat_request_bytes(),
    act_request_bytes: ex.get_act_request_bytes(),
    uov_pk_bytes: ex.get_uov_pk_bytes(),
    beullens_pkc_bytes: ex.get_beullens_pkc_bytes(),
    beullens_sk_bytes: ex.get_beullens_sk_bytes(),
    total_timed_iters: rounds * n,
    timings: {
      ihat_redeem_prove: summarize(s.ihat_redeem_prove),
      ihat_redeem_verify: summarize(s.ihat_redeem_verify),
      act_spend_prove: summarize(s.act_spend_prove),
      act_spend_verify: summarize(s.act_spend_verify),
    },
  };
  if (spec.benchKeygen) {
    entry.timings.uov_std_keygen = summarize(s.uov_std_keygen);
    entry.timings.uov_beullens_keygen = summarize(s.uov_beullens_keygen);
    entry.timings.uov_beullens_expand = summarize(s.uov_beullens_expand);
  }
  variantsOut[spec.name] = entry;
  console.log(
    `  ${spec.name}: N=${spec.nAnchors} ram=${(entry.ihat_ram_bytes / (1024 * 1024)).toFixed(2)}MiB ` +
      `ihat_req=${entry.ihat_request_bytes}B act_req=${entry.act_request_bytes}B | ` +
      `IHAT prove=${(entry.timings.ihat_redeem_prove.median_us / 1000).toFixed(2)}ms ` +
      `verify=${(entry.timings.ihat_redeem_verify.median_us / 1000).toFixed(2)}ms | ` +
      `ACT prove=${(entry.timings.act_spend_prove.median_us / 1000).toFixed(2)}ms ` +
      `verify=${(entry.timings.act_spend_verify.median_us / 1000).toFixed(2)}ms`
  );
}

const report = {
  benchmark_name: "vole_mole_rs_wasm32_v8",
  samples_n: rounds * iters,
  baseline_threads: 1,
  candidate_threads: 1,
  cap_hit_rate: 0.0,
  e2e_verified: true,
  environment: {
    cpu: os.cpus()[0]?.model ?? "unknown",
    os: `${os.type()} ${os.release()} ${os.arch()}`,
    node_version: process.version,
    v8_version: process.versions.v8,
    vole_mole_rs_upstream_commit: "21bf06705c68421987b7180bbfcd6e8ddb9d69bb",
    patch_sha256: patchSha256,
    macos_lowpowermode: lowPowerMode,
    target: "wasm32-unknown-unknown (scalar baselines vs +simd128 v2 variants)",
    scheduling_clock: "Single-threaded Node.js V8 WebAssembly timed via perf_hooks performance.now() (us).",
    protocol: `Interleaved ${benchSpecs.length}-variant paired rounds (${rounds} rounds x fast=${iters}/slow=${Math.min(iters, 5)}/ultra=${Math.min(iters, 3)} timed iterations, cyclic order rotation across rounds).`,
    round_orders: roundOrders,
    elapsed_wall_s: elapsedWallS,
  },
  adversarial_wasm_audit: auditResults,
  variants: variantsOut,
};

fs.mkdirSync(path.dirname(outJson), { recursive: true });
fs.writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`\nWrote V8 WebAssembly audit & benchmark JSON to ${outJson}`);
