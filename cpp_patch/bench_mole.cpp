#include <vole_mole/act.hpp>
#include <vole_mole/ihat.hpp>
#include <vole_mole/uov.hpp>
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <vector>
#ifdef __APPLE__
#include <pthread/qos.h>
#endif

using namespace vole_mole;

static double now_us() {
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return static_cast<double>(ts.tv_sec) * 1e6 + static_cast<double>(ts.tv_nsec) * 1e-3;
}

static ihat::Context mk_ctx(uint64_t a, uint64_t b) {
    return std::bit_cast<ihat::Context>(std::array<uint64_t, 2>{a, b});
}

static void print_arr(const char* name, const std::vector<double>& v, bool comma) {
    std::printf("  \"%s\": [", name);
    for (size_t i = 0; i < v.size(); ++i) {
        std::printf("%.2f%s", v[i], (i + 1 < v.size()) ? ", " : "");
    }
    std::printf("]%s\n", comma ? "," : "");
}

int main(int argc, char** argv) {
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    int iters = (argc > 1) ? std::atoi(argv[1]) : 15;
    int warmup = (argc > 2) ? std::atoi(argv[2]) : 3;
    const auto ctx_iss = mk_ctx(1791244800, 86400);
    const auto ctx_red = mk_ctx(0x6578616d706c65ULL, 1);
    const auto ctx_bad = mk_ctx(0x6578616d706c65ULL, 2);
    const ihat::ChallengeDigest cd{0x42};

    std::vector<uov::SecretKey> sks;
    std::vector<uov::PublicKey> pks;
    sks.reserve(64);
    pks.reserve(64);
    for (size_t u = 0; u < 64; ++u) {
        sks.emplace_back(uov::generate_secret_key_bytes());
        pks.emplace_back(sks.back().public_key_bytes());
    }

    // 1. Fail-closed correctness & tamper checks: IHAT N in {1, 16, 64} + Unbound IHAT N=16
    int ihat_ok = 0, ihat_tamper_rej = 0, ihat_tamper_tot = 0;
    for (size_t N : {size_t{1}, size_t{16}, size_t{64}}) {
        std::vector<uov::PublicKey> sub_pks;
        sub_pks.reserve(N);
        for (size_t u = 0; u < N; ++u) sub_pks.emplace_back(sks[u].public_key_bytes());
        ihat::AnchorSet aset(sub_pks);
        size_t issuer = N - 1;
        auto [pt, ireq] = ihat::issue_request(ctx_iss, ctx_red);
        auto iresp = ihat::issue_response(sks[issuer], ireq, ctx_iss);
        if (!iresp) return 1;
        auto tok = std::move(pt).finalize_issue(sub_pks[issuer], *iresp);
        if (!tok) return 2;
        auto rreq = std::move(*tok).redeem_request(aset, ctx_iss, ctx_red, cd);
        if (!ihat::finalize_redeem(aset, rreq, ctx_iss, ctx_red, cd)) return 3;
        ihat_ok++;
        for (int t = 0; t < 20; ++t) {
            auto bad = rreq;
            bad[(t * 431 + 17) % bad.size()] ^= uint8_t(1u << (t & 7));
            ihat_tamper_tot++;
            if (ihat::finalize_redeem(aset, bad, ctx_iss, ctx_red, cd)) {
                std::fprintf(stderr, "FAIL: IHAT accepted tampered proof (N=%zu, t=%d)\n", N, t);
                return 20;
            }
            ihat_tamper_rej++;
        }
        ihat_tamper_tot++;
        if (ihat::finalize_redeem(aset, rreq, ctx_iss, ctx_bad, cd)) {
            std::fprintf(stderr, "FAIL: IHAT accepted wrong redeem context (N=%zu)\n", N);
            return 21;
        }
        ihat_tamper_rej++;
    }

    int unbound_ok = 0;
    {
        std::vector<uov::PublicKey> sub_pks;
        sub_pks.reserve(16);
        for (size_t u = 0; u < 16; ++u) sub_pks.emplace_back(sks[u].public_key_bytes());
        ihat::AnchorSet aset(sub_pks);
        auto [pt, ireq] = ihat::unbound_issue_request(ctx_iss);
        auto iresp = ihat::unbound_issue_response(sks[15], ireq, ctx_iss);
        if (!iresp) return 4;
        auto tok = std::move(pt).finalize_issue(sub_pks[15], *iresp);
        if (!tok) return 5;
        auto rreq = tok->redeem_request(aset, ctx_iss, ctx_red, cd);
        if (!ihat::unbound_finalize_redeem(aset, rreq, ctx_iss, ctx_red, cd)) return 6;
        auto bad = rreq;
        bad[bad.size() / 2] ^= 0x04;
        if (ihat::unbound_finalize_redeem(aset, bad, ctx_iss, ctx_red, cd)) {
            std::fprintf(stderr, "FAIL: Unbound IHAT accepted tampered proof\n");
            return 22;
        }
        unbound_ok = 1;
    }

    // 2. Fail-closed ACT checks incl. genuine 65-bit carry-out overflow (k_64 = k'_64 = 1)
    // In spend2: t_next = init - spend1, x_next = refund1, so spend2 proves
    //   t_next + x_next == t_next2 + spend2.
    // Edge 3: (2^64 - 2) + 10 = 2^64 + 8  == (2^64 - 12) + 20 (k_64 = k'_64 = 1).
    // Edge 4: (2^64 - 2) + 2  = 2^64      == (2^64 - 2)  + 2  (k_64 = k'_64 = 1, exact boundary).
    int act_ok = 0, act_tamper_rej = 0, act_tamper_tot = 0;
    const auto act_ctx = std::bit_cast<act::Context>(std::array<uint64_t, 2>{1791244800, 86400});
    const auto act_ctx_bad = std::bit_cast<act::Context>(std::array<uint64_t, 2>{1791244800, 86401});
    struct Edge { act::Credits init, spend1, refund1, spend2; };
    std::vector<Edge> edges = {
        {100, 30, 15, 85},
        {0x000000FF000000FFULL, 1, 0x0000000100000001ULL, 0x000000FF000000FFULL},
        {UINT64_MAX, 1, 10, 20},
        {UINT64_MAX, 1, 2, 2},
    };
    for (auto e : edges) {
        auto [pt, ireq] = act::issue_request(e.init, act_ctx);
        auto iresp = act::issue_response(sks[0], ireq, e.init, act_ctx);
        if (!iresp) return 8;
        auto tok = std::move(pt).finalize_issue(pks[0], *iresp);
        if (!tok) return 9;
        auto [ps1, sreq1] = std::move(*tok).spend_request(pks[0], e.spend1, act_ctx);
        auto sresp1 = act::spend_response(sks[0], sreq1, act_ctx, e.refund1);
        if (!sresp1 || sresp1->d != e.spend1) return 10;
        for (int t = 0; t < 20; ++t) {
            auto bad = sreq1;
            bad[(t * 853 + 29) % bad.size()] ^= uint8_t(1u << (t & 7));
            act_tamper_tot++;
            if (act::spend_response(sks[0], bad, act_ctx, e.refund1)) {
                std::fprintf(stderr, "FAIL: ACT accepted tampered spend1 proof (t=%d)\n", t);
                return 23;
            }
            act_tamper_rej++;
        }
        act_tamper_tot++;
        if (act::spend_response(sks[0], sreq1, act_ctx_bad, e.refund1)) {
            std::fprintf(stderr, "FAIL: ACT accepted wrong context\n");
            return 24;
        }
        act_tamper_rej++;
        auto tok2 = std::move(ps1).finalize_spend(pks[0], sresp1->response);
        if (!tok2) return 11;
        auto [ps2, sreq2] = std::move(*tok2).spend_request(pks[0], e.spend2, act_ctx);
        auto sresp2 = act::spend_response(sks[0], sreq2, act_ctx, 0);
        if (!sresp2 || sresp2->d != e.spend2) return 12;
        auto bad2 = sreq2;
        bad2[bad2.size() - 19] ^= 0x02;
        act_tamper_tot++;
        if (act::spend_response(sks[0], bad2, act_ctx, 0)) {
            std::fprintf(stderr, "FAIL: ACT accepted tampered spend2 proof\n");
            return 25;
        }
        act_tamper_rej++;
        act_ok++;
    }
    if (ihat_tamper_rej != ihat_tamper_tot || act_tamper_rej != act_tamper_tot) return 26;

    // 3. Timed IHAT redeem at full N = 64 anchors (MAX_ANCHORS = 64, issuer = 47)
    ihat::AnchorSet aset64(pks);
    std::vector<double> t_ihat_p, t_ihat_v;
    t_ihat_p.reserve(iters);
    t_ihat_v.reserve(iters);
    for (int i = -warmup; i < iters; ++i) {
        auto [pt, ireq] = ihat::issue_request(ctx_iss, ctx_red);
        auto iresp = ihat::issue_response(sks[47], ireq, ctx_iss);
        auto tok = std::move(pt).finalize_issue(pks[47], *iresp);
        double t0 = now_us();
        auto rreq = std::move(*tok).redeem_request(aset64, ctx_iss, ctx_red, cd);
        double t1 = now_us();
        auto nf = ihat::finalize_redeem(aset64, rreq, ctx_iss, ctx_red, cd);
        double t2 = now_us();
        if (!nf) return 7;
        if (i >= 0) {
            t_ihat_p.push_back(t1 - t0);
            t_ihat_v.push_back(t2 - t1);
        }
    }

    // 4. Timed ACT spend_request (client prove) and spend_response (server proof verify + next UOV sign)
    std::vector<double> t_act_p, t_act_sr;
    t_act_p.reserve(iters);
    t_act_sr.reserve(iters);
    for (int i = -warmup; i < iters; ++i) {
        auto [pt, ireq] = act::issue_request(1000, act_ctx);
        auto iresp = act::issue_response(sks[0], ireq, 1000, act_ctx);
        auto tok = std::move(pt).finalize_issue(pks[0], *iresp);
        double t0 = now_us();
        auto [ps, sreq] = std::move(*tok).spend_request(pks[0], 37, act_ctx);
        double t1 = now_us();
        auto sresp = act::spend_response(sks[0], sreq, act_ctx, 5);
        double t2 = now_us();
        if (!sresp) return 13;
        if (i >= 0) {
            t_act_p.push_back(t1 - t0);
            t_act_sr.push_back(t2 - t1);
        }
    }

    std::printf("{\n");
    std::printf("  \"timed_ihat_anchors\": 64,\n");
    std::printf("  \"timed_ihat_issuer_index\": 47,\n");
    std::printf("  \"ihat_proof_bytes\": %zu,\n", ihat::REDEEM_PROOF_BYTES);
    std::printf("  \"ihat_request_bytes\": %zu,\n", ihat::REDEEM_REQUEST_BYTES);
    std::printf("  \"unbound_ihat_proof_bytes\": %zu,\n", ihat::UNBOUND_REDEEM_PROOF_BYTES);
    std::printf("  \"unbound_ihat_request_bytes\": %zu,\n", ihat::UNBOUND_REDEEM_REQUEST_BYTES);
    std::printf("  \"act_proof_bytes\": %zu,\n", act::SPEND_PROOF_BYTES);
    std::printf("  \"act_request_bytes\": %zu,\n", act::SPEND_REQUEST_BYTES);
    std::printf("  \"ihat_honest_pass\": %d,\n", ihat_ok);
    std::printf("  \"ihat_honest_total\": 3,\n");
    std::printf("  \"unbound_ihat_honest_pass\": %d,\n", unbound_ok);
    std::printf("  \"unbound_ihat_honest_total\": 1,\n");
    std::printf("  \"ihat_tamper_reject\": %d,\n", ihat_tamper_rej);
    std::printf("  \"ihat_tamper_total\": %d,\n", ihat_tamper_tot);
    std::printf("  \"act_honest_pass\": %d,\n", act_ok);
    std::printf("  \"act_honest_total\": 4,\n");
    std::printf("  \"act_tamper_reject\": %d,\n", act_tamper_rej);
    std::printf("  \"act_tamper_total\": %d,\n", act_tamper_tot);
    print_arr("ihat_prove_us", t_ihat_p, true);
    print_arr("ihat_verify_us", t_ihat_v, true);
    print_arr("act_prove_us", t_act_p, true);
    print_arr("act_spend_response_us", t_act_sr, false);
    std::printf("}\n");
    return 0;
}
