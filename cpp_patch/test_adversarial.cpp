// Ruthless malicious-prover adversarial security test suite for patched C++23 vole-mole.
// Compiles and executes identically under FAEST-EM-128f (default) and FAEST-EM-128s (-DVOLE_MOLE_EM128S),
// with and without Rivain Configuration 2 CipherPoW (-DVOLE_MOLE_RIVAIN_CIPHERPOW).

#include "vole_mole/act.hpp"
#include "vole_mole/ihat.hpp"
#include "vole_mole/uov.hpp"

#include "act/commit.hpp"
#include "act/seeded.hpp"
#include "act/spend.hpp"
#include "act/token.hpp"
#include "ihat/circuit.hpp"
#include "ihat/commit.hpp"
#include "ihat/redeem.hpp"
#include "ihat/seeded.hpp"
#include "ihat/token.hpp"
#include "ihat/unbound_redeem.hpp"
#include "voleith.hpp"
#include "test.hpp"

#include "aes.hpp"
#include "faest_sig.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

using namespace vole_mole;
using vole_mole::test::filled;
using vole_mole::test::PlainQS;

namespace {

struct Counts {
    size_t act_honest = 0;
    size_t act_forgeries_rejected = 0;
    size_t ihat_honest = 0;
    size_t ihat_forgeries_rejected = 0;
    size_t unbound_honest = 0;
    size_t unbound_forgeries_rejected = 0;
    size_t cipherpow_checks = 0;
    size_t cipherpow_h1_binding_checks = 0;
    size_t wire_mutations_rejected = 0;
};

void require(bool cond, const std::string& msg) {
    if (!cond) {
        std::cerr << "ADVERSARIAL_ASSERT_FAILED: " << msg << "\n";
        std::exit(1);
    }
}

template <typename Relation>
size_t count_unsat(const std::array<uint8_t, detail::WITNESS_BYTES<Relation>>& wit,
                   const typename Relation::instance& inst) {
    static const auto chal2 = filled<Relation::params::CONSTS::QS::CHALLENGE_BYTES>(0x5a);
    PlainQS qs{wit.data(), {}};
    Relation::constraints(&qs, inst, chal2);
    return static_cast<size_t>(std::ranges::count(qs.violated, true));
}

act::SpendRequest forge_act_spend_request(
    const act::detail::SpendRelation::instance& inst,
    const std::array<uint8_t, act::detail::SPEND_WITNESS_BYTES>& wit,
    uint8_t rho_seed) {
    act::SpendRequest req{};
    auto s = std::span(req);
    std::ranges::copy(inst.nf, s.begin());
    for (size_t i = 0; i < act::CREDIT_BYTES; ++i) {
        s[act::NF_BYTES + i] = static_cast<uint8_t>(inst.d >> (8 * i));
    }
    std::ranges::copy(inst.c_next, s.begin() + act::NF_BYTES + act::CREDIT_BYTES);
    auto rho = filled<detail::PROVE_SEED_BYTES<act::detail::SpendRelation>>(rho_seed);
    detail::voleith_prove<act::detail::SpendRelation>(
        s.last<act::SPEND_PROOF_BYTES>(), wit, inst, rho);
    return req;
}

ihat::RedeemRequest forge_ihat_redeem_request(
    const ihat::detail::RedeemRelation::instance& inst,
    const std::array<uint8_t, ihat::detail::REDEEM_WITNESS_BYTES>& wit,
    uint8_t rho_seed) {
    ihat::RedeemRequest req{};
    auto s = std::span(req);
    std::ranges::copy(inst.nf, s.begin());
    auto rho = filled<detail::PROVE_SEED_BYTES<ihat::detail::RedeemRelation>>(rho_seed);
    detail::voleith_prove<ihat::detail::RedeemRelation>(
        s.last<ihat::REDEEM_PROOF_BYTES>(), wit, inst, rho);
    return req;
}

ihat::UnboundRedeemRequest forge_unbound_redeem_request(
    const ihat::detail::UnboundRedeemRelation::instance& inst,
    const std::array<uint8_t, ihat::detail::UNBOUND_REDEEM_WITNESS_BYTES>& wit,
    uint8_t rho_seed) {
    ihat::UnboundRedeemRequest req{};
    auto s = std::span(req);
    std::ranges::copy(inst.nf, s.begin());
    auto rho = filled<detail::PROVE_SEED_BYTES<ihat::detail::UnboundRedeemRelation>>(rho_seed);
    detail::voleith_prove<ihat::detail::UnboundRedeemRelation>(
        s.last<ihat::UNBOUND_REDEEM_PROOF_BYTES>(), wit, inst, rho);
    return req;
}

void run_act_adversarial(Counts& cnt) {
    using namespace act;
    using namespace act::detail;
    constexpr Credits MAXC = std::numeric_limits<Credits>::max();
    const Context ctx = filled<CTX_BYTES>(0x11);
    const uov::SecretKey sk(filled<uov::SECRET_KEY_BYTES>(0x31));
    const uov::PublicKey& pk = sk.expanded_public_key();

    auto make_token = [&](Credits t_init, Credits refund_x, uint8_t tag_byte) -> Token {
        auto ir = issue_request_with_seed(t_init, ctx, filled<SEED_BYTES>(tag_byte));
        auto iresp = issue_response(sk, ir.request, t_init, ctx);
        require(iresp.has_value(), "act issue_response failed");
        auto tok0 = std::move(ir.pending_token).finalize_issue(pk, *iresp);
        require(tok0.has_value(), "act finalize_issue failed");
        auto sr = spend_request_with_seed(std::move(*tok0), pk, 0, ctx,
                                          filled<SEED_BYTES>(uint8_t(tag_byte + 1)));
        auto sresp = spend_response(sk, sr.request, ctx, refund_x);
        require(sresp.has_value(), "act setup spend_response failed");
        auto tok1 = std::move(sr.pending_spend).finalize_spend(pk, sresp->response);
        require(tok1.has_value(), "act setup finalize_spend failed");
        return std::move(*tok1);
    };

    // 1. Honest 65-bit overflow cases (k_64 == k'_64 == 1) MUST verify end-to-end!
    struct Case { Credits t, x, d, exp_t_next; };
    const std::array<Case, 4> honest_cases = {{
        {MAXC, 1, 10, MAXC - 9},
        {MAXC, 10, 20, MAXC - 10},
        {MAXC, MAXC, MAXC, MAXC},
        {(uint64_t{1} << 63) + 7, (uint64_t{1} << 63) + 9, (uint64_t{1} << 63) + 17, (uint64_t{1} << 63) - 1},
    }};
    for (size_t i = 0; i < honest_cases.size(); ++i) {
        const auto& tc = honest_cases[i];
        auto tok = make_token(tc.t, tc.x, uint8_t(0x40 + 4 * i));
        auto sr = spend_request_with_seed(std::move(tok), pk, tc.d, ctx,
                                          filled<SEED_BYTES>(uint8_t(0x60 + i)));
        auto sresp = spend_response(sk, sr.request, ctx, 0);
        require(sresp.has_value(), "honest 65-bit overflow case " + std::to_string(i) + " failed");
        auto tok_next = std::move(sr.pending_spend).finalize_spend(pk, sresp->response);
        require(tok_next.has_value() && tok_next->credit() == tc.exp_t_next, "change mismatch");
        ++cnt.act_honest;
    }

    // 2. Malicious prover: mod-2^64 wraparound credit inflation (k_64 = 0, k'_64 = 1)
    {
        auto tok = make_token(5, 5, 0x80);
        const Credits d_forge = 20;
        const Credits t_next_forge = MAXC - 9; // t' + d == 2^64 + 10 == t + x (mod 2^64)!
        require(uint64_t(5 + 5) == uint64_t(t_next_forge + d_forge), "wrap congruence check");
        const Nullifier nf_next = filled<NF_BYTES>(0xaa);
        const Opening r_next = filled<R_BYTES>(0xbb);
        const Commitment c_next = commit(nf_next, ctx, t_next_forge, r_next);
        SpendState st{TokenAccess::nf(tok), tok.credit(), TokenAccess::r(tok), tok.refund(),
                      TokenAccess::s(tok), nf_next, t_next_forge, r_next};
        auto wit = encode_spend_witness(st, d_forge, ctx);
        SpendRelation::instance inst{pk, st.nf, d_forge, c_next, ctx};
        require(count_unsat<SpendRelation>(wit, inst) > 0, "wraparound must violate QS");
        auto bad_req = forge_act_spend_request(inst, wit, 0x91);
        require(!spend_response(sk, bad_req, ctx, 0).has_value(), "wraparound forgery MUST reject");
        ++cnt.act_forgeries_rejected;
    }

    // 3. Malicious prover: reverse overflow wraparound (k_64 = 1, k'_64 = 0)
    {
        auto tok = make_token(MAXC, 10, 0x84);
        const Credits d_forge = 5;
        const Credits t_next_forge = 4; // t + x = 2^64 + 9, t' + d = 9
        const Nullifier nf_next = filled<NF_BYTES>(0xac);
        const Opening r_next = filled<R_BYTES>(0xbc);
        const Commitment c_next = commit(nf_next, ctx, t_next_forge, r_next);
        SpendState st{TokenAccess::nf(tok), tok.credit(), TokenAccess::r(tok), tok.refund(),
                      TokenAccess::s(tok), nf_next, t_next_forge, r_next};
        auto wit = encode_spend_witness(st, d_forge, ctx);
        SpendRelation::instance inst{pk, st.nf, d_forge, c_next, ctx};
        require(count_unsat<SpendRelation>(wit, inst) > 0, "overflow wrap must violate QS");
        auto bad_req = forge_act_spend_request(inst, wit, 0x92);
        require(!spend_response(sk, bad_req, ctx, 0).has_value(), "overflow forgery MUST reject");
        ++cnt.act_forgeries_rejected;
    }

    // 4. Malicious prover: flip every single byte-boundary carry bit in K1 (0..7) and K2 (0..7)
    {
        auto tok = make_token(0x00ff'ffff'ffff'ffffULL, 100, 0x88);
        const Credits d = 50;
        const Credits t_next = tok.credit() + tok.refund() - d;
        const Nullifier nf_next = filled<NF_BYTES>(0xad);
        const Opening r_next = filled<R_BYTES>(0xbd);
        const Commitment c_next = commit(nf_next, ctx, t_next, r_next);
        SpendState st{TokenAccess::nf(tok), tok.credit(), TokenAccess::r(tok), tok.refund(),
                      TokenAccess::s(tok), nf_next, t_next, r_next};
        const auto honest_wit = encode_spend_witness(st, d, ctx);
        SpendRelation::instance inst{pk, st.nf, d, c_next, ctx};
        require(count_unsat<SpendRelation>(honest_wit, inst) == 0, "honest carry case must satisfy");
        auto ok_req = forge_act_spend_request(inst, honest_wit, 0x93);
        require(spend_response(sk, ok_req, ctx, 0).has_value(), "honest carry proof must verify");
        ++cnt.act_honest;

        for (size_t which = 0; which < 2; ++which) {
            const size_t off = (which == 0) ? SPEND_WIT_OFF_K1 : SPEND_WIT_OFF_K2;
            for (size_t bit = 0; bit < 8; ++bit) {
                auto bad_wit = honest_wit;
                bad_wit[off] ^= static_cast<uint8_t>(1u << bit);
                require(count_unsat<SpendRelation>(bad_wit, inst) > 0, "carry flip must violate QS");
                auto bad_req = forge_act_spend_request(inst, bad_wit, uint8_t(0xa0 + which * 8 + bit));
                require(!spend_response(sk, bad_req, ctx, 0).has_value(), "carry flip MUST reject");
                ++cnt.act_forgeries_rejected;
            }
        }

        // 5. Malicious prover: forged refund inflation (x + 1, t' + 1)
        SpendState st_ref = st;
        st_ref.x += 1;
        st_ref.t_next += 1;
        Commitment c_ref = commit(st_ref.nf_next, ctx, st_ref.t_next, st_ref.r_next);
        auto wit_ref = encode_spend_witness(st_ref, d, ctx);
        SpendRelation::instance inst_ref{pk, st_ref.nf, d, c_ref, ctx};
        require(count_unsat<SpendRelation>(wit_ref, inst_ref) > 0, "refund inflation must violate QS");
        auto bad_ref = forge_act_spend_request(inst_ref, wit_ref, 0xb8);
        require(!spend_response(sk, bad_ref, ctx, 0).has_value(), "refund inflation MUST reject");
        ++cnt.act_forgeries_rejected;
    }
}

void run_ihat_and_unbound_adversarial(Counts& cnt) {
    using namespace ihat;
    using namespace ihat::detail;
    const Context ctx_iss = filled<CTX_BYTES>(0x21);
    const Context ctx_red = filled<CTX_BYTES>(0x22);
    const Context wrong_ctx = filled<CTX_BYTES>(0x23);
    const ChallengeDigest cd = filled<CHALLENGE_DIGEST_BYTES>(0x71);
    const ChallengeDigest wrong_cd = filled<CHALLENGE_DIGEST_BYTES>(0x72);

    // 65 distinct keys: 0..63 for AnchorSet, index 64 is rogue issuer outside AnchorSet!
    std::vector<uov::SecretKey> sks;
    sks.reserve(65);
    for (size_t i = 0; i < 65; ++i) {
        auto b = filled<uov::SECRET_KEY_BYTES>(0x10);
        b[0] = static_cast<uint8_t>(i);
        b[1] = static_cast<uint8_t>(i >> 8);
        sks.emplace_back(b);
    }

    for (const auto [n, issuer] : {std::pair<size_t, size_t>{1, 0}, {2, 1}, {5, 3}, {50, 49}, {64, 63}}) {
        std::vector<AnchorRef> refs;
        refs.reserve(n);
        for (size_t i = 0; i < n; ++i) refs.emplace_back(sks[i].expanded_public_key());
        AnchorSet anchors(refs);

        // --- Bound IHAT ---
        {
            auto ir = issue_request_with_seed(ctx_iss, ctx_red, filled<SEED_BYTES>(uint8_t(0x10 + n)));
            auto iresp = issue_response(sks[issuer], ir.request, ctx_iss);
            require(iresp.has_value(), "ihat issue failed");
            auto tok = std::move(ir.pending_token).finalize_issue(sks[issuer].expanded_public_key(), *iresp);
            require(tok.has_value(), "ihat finalize failed");

            const auto nf = TokenAccess::nf(*tok);
            const auto r = TokenAccess::r(*tok);
            const auto s = TokenAccess::s(*tok);
            const auto honest_wit = encode_redeem_witness(nf, ctx_iss, ctx_red, r, s, issuer);
            RedeemInstance inst{anchors.keys(), nf, ctx_iss, ctx_red, cd};
            require(count_unsat<RedeemRelation>(honest_wit, inst) == 0, "honest bound ihat must satisfy");
            auto ok_req = redeem_request_with_seed(std::move(*tok), anchors, ctx_iss, ctx_red, cd,
                                                   filled<SEED_BYTES>(uint8_t(0x20 + n)));
            auto res = finalize_redeem(anchors, ok_req, ctx_iss, ctx_red, cd);
            require(res.has_value() && *res == nf, "honest bound ihat must verify");
            ++cnt.ihat_honest;

            // Cross-context / wrong-cd / permuted-anchors replay
            require(!finalize_redeem(anchors, ok_req, ctx_iss, wrong_ctx, cd).has_value(), "wrong ctx_red");
            require(!finalize_redeem(anchors, ok_req, ctx_iss, ctx_red, wrong_cd).has_value(), "wrong cd");
            cnt.ihat_forgeries_rejected += 2;
            if (n >= 2) {
                auto perm = refs;
                std::swap(perm[0], perm[n - 1]);
                AnchorSet perm_set(perm);
                require(!finalize_redeem(perm_set, ok_req, ctx_iss, ctx_red, cd).has_value(), "perm anchors");
                ++cnt.ihat_forgeries_rejected;
            }

            // Selector zero-padding malleability (0x40, 0x80, 0xC0) via real malicious prover!
            for (const uint8_t mask : {uint8_t{0x40}, uint8_t{0x80}, uint8_t{0xc0}}) {
                auto bad_wit = honest_wit;
                bad_wit[REDEEM_WIT_OFF_B] |= mask;
                require(count_unsat<RedeemRelation>(bad_wit, inst) > 0, "bound ihat pad must violate QS");
                auto bad_req = forge_ihat_redeem_request(inst, bad_wit, uint8_t(0x30 + mask));
                require(!finalize_redeem(anchors, bad_req, ctx_iss, ctx_red, cd).has_value(),
                        "bound ihat selector pad forgery MUST reject");
                ++cnt.ihat_forgeries_rejected;
            }

            // Out-of-range anchor index (u = n and u = 63 on partial sets)
            if (n < MAX_ANCHORS) {
                for (const size_t bad_u : {n, MAX_ANCHORS - 1}) {
                    auto bad_wit = honest_wit;
                    bad_wit[REDEEM_WIT_OFF_B] = static_cast<uint8_t>(bad_u);
                    require(count_unsat<RedeemRelation>(bad_wit, inst) > 0, "bound ihat oob must violate QS");
                    auto bad_req = forge_ihat_redeem_request(inst, bad_wit, uint8_t(0x50 + bad_u));
                    require(!finalize_redeem(anchors, bad_req, ctx_iss, ctx_red, cd).has_value(),
                            "bound ihat oob forgery MUST reject");
                    ++cnt.ihat_forgeries_rejected;
                }
            }

            // Rogue anchor outside AnchorSet (key 64)
            if (n == 50 || n == 64) {
                auto rir = issue_request_with_seed(ctx_iss, ctx_red, filled<SEED_BYTES>(0xe1));
                auto rresp = issue_response(sks[64], rir.request, ctx_iss);
                auto rtok = std::move(rir.pending_token).finalize_issue(sks[64].expanded_public_key(), *rresp);
                auto rwit = encode_redeem_witness(TokenAccess::nf(*rtok), ctx_iss, ctx_red,
                                                  TokenAccess::r(*rtok), TokenAccess::s(*rtok), 0);
                RedeemInstance rinst{anchors.keys(), TokenAccess::nf(*rtok), ctx_iss, ctx_red, cd};
                require(count_unsat<RedeemRelation>(rwit, rinst) > 0, "rogue bound ihat must violate QS");
                auto bad_req = forge_ihat_redeem_request(rinst, rwit, 0xe2);
                require(!finalize_redeem(anchors, bad_req, ctx_iss, ctx_red, cd).has_value(),
                        "rogue bound ihat MUST reject");
                ++cnt.ihat_forgeries_rejected;
            }
        }

        // --- Unbound IHAT ---
        {
            auto uir = unbound_issue_request_with_seed(ctx_iss, filled<SEED_BYTES>(uint8_t(0x70 + n)));
            auto uresp = unbound_issue_response(sks[issuer], uir.request, ctx_iss);
            require(uresp.has_value(), "unbound issue failed");
            auto utok = std::move(uir.pending_token).finalize_issue(sks[issuer].expanded_public_key(), *uresp);
            require(utok.has_value(), "unbound finalize failed");

            const auto nf_key = TokenAccess::nf_key(*utok);
            const auto r = TokenAccess::r(*utok);
            const auto s = TokenAccess::s(*utok);
            const auto nf = derive(nf_key, ctx_red);
            const auto honest_wit = encode_unbound_redeem_witness(nf_key, ctx_iss, ctx_red, r, s, issuer);
            RedeemInstance inst{anchors.keys(), nf, ctx_iss, ctx_red, cd};
            require(count_unsat<UnboundRedeemRelation>(honest_wit, inst) == 0, "honest unbound must satisfy");
            auto ok_req = unbound_redeem_request_with_seed(*utok, anchors, ctx_iss, ctx_red, cd,
                                                           filled<SEED_BYTES>(uint8_t(0x80 + n)));
            auto res = unbound_finalize_redeem(anchors, ok_req, ctx_iss, ctx_red, cd);
            require(res.has_value() && *res == nf, "honest unbound ihat must verify");
            ++cnt.unbound_honest;

            // Selector zero-padding malleability (0x40, 0x80, 0xC0) via real malicious prover!
            for (const uint8_t mask : {uint8_t{0x40}, uint8_t{0x80}, uint8_t{0xc0}}) {
                auto bad_wit = honest_wit;
                bad_wit[UNBOUND_REDEEM_WIT_OFF_B] |= mask;
                require(count_unsat<UnboundRedeemRelation>(bad_wit, inst) > 0, "unbound pad must violate QS");
                auto bad_req = forge_unbound_redeem_request(inst, bad_wit, uint8_t(0x90 + mask));
                require(!unbound_finalize_redeem(anchors, bad_req, ctx_iss, ctx_red, cd).has_value(),
                        "unbound selector pad forgery MUST reject");
                ++cnt.unbound_forgeries_rejected;
            }

            if (n < MAX_ANCHORS) {
                for (const size_t bad_u : {n, MAX_ANCHORS - 1}) {
                    auto bad_wit = honest_wit;
                    bad_wit[UNBOUND_REDEEM_WIT_OFF_B] = static_cast<uint8_t>(bad_u);
                    require(count_unsat<UnboundRedeemRelation>(bad_wit, inst) > 0, "unbound oob must violate QS");
                    auto bad_req = forge_unbound_redeem_request(inst, bad_wit, uint8_t(0xb0 + bad_u));
                    require(!unbound_finalize_redeem(anchors, bad_req, ctx_iss, ctx_red, cd).has_value(),
                            "unbound oob forgery MUST reject");
                    ++cnt.unbound_forgeries_rejected;
                }
            }
        }
    }
}

void run_cipherpow_and_wire_fuzz(Counts& cnt) {
#ifdef VOLE_MOLE_RIVAIN_CIPHERPOW
    // 1. Domain-separation invariants across 256 random digests
    for (size_t t = 0; t < 256; ++t) {
        std::array<uint8_t, 48> h2{};
        for (size_t j = 0; j < 48; ++j) h2[j] = static_cast<uint8_t>(t * 17 + j * 31);
        faest::block128 k0, k1;
        std::array<uint8_t, 16> p0, p1;
        detail::rivain_derive_keys_prefixes(h2.data(), h2.size(), k0, k1, p0, p1);
        uint8_t kb0[16], kb1[16];
        memcpy(kb0, &k0, 16);
        memcpy(kb1, &k1, 16);
        require((kb0[0] & 1u) == 0u, "k0 key-selector bit must be 0");
        require((kb1[0] & 1u) == 1u, "k1 key-selector bit must be 1");
        require((p0[4] & 1u) == 1u, "p0 plaintext selector bit must be 1");
        require((p1[4] & 1u) == 1u, "p1 plaintext selector bit must be 1");
        require(p0[0] == 0 && p0[1] == 0 && p0[2] == 0 && p0[3] == 0, "p0 counter lane zero");
        require(p1[0] == 0 && p1[1] == 0 && p1[2] == 0 && p1[3] == 0, "p1 counter lane zero");
        ++cnt.cipherpow_checks;
    }

    // 2. 1000/1000 H1(c0 || c1) vs (c0 ^ c1) non-malleability binding checks
    for (uint32_t t = 0; t < 1000; ++t) {
        std::array<uint8_t, 48> h2{};
        h2[0] = static_cast<uint8_t>(t);
        h2[1] = static_cast<uint8_t>(t >> 8);
        uint8_t c0[16], c1[16], c0p[16], c1p[16], d_a[16], d_b[16];
        for (int i = 0; i < 16; ++i) {
            c0[i] = static_cast<uint8_t>(t + i * 7);
            c1[i] = static_cast<uint8_t>(t * 3 + i * 11 + 5);
            uint8_t mask = static_cast<uint8_t>(0xa5 ^ i);
            c0p[i] = c0[i] ^ mask;
            c1p[i] = c1[i] ^ mask; // identical c0 ^ c1!
        }
        constexpr size_t DB = act::detail::SpendParams::delta_bits_v;
        detail::rivain_h1_delta(h2.data(), h2.size(), t, c0, c1, d_a, DB);
        detail::rivain_h1_delta(h2.data(), h2.size(), t, c0p, c1p, d_b, DB);
        require(memcmp(d_a, d_b, 16) != 0, "H1 must bind full c0||c1 not just c0^c1");
        ++cnt.cipherpow_h1_binding_checks;
    }
#endif

    // 3. Dense byte-level wire mutation fuzzing across ACT, bound IHAT, and unbound IHAT
    const act::Context ctx = filled<act::CTX_BYTES>(0x55);
    const ihat::Context ctx_red = filled<ihat::CTX_BYTES>(0x56);
    const ihat::ChallengeDigest cd = filled<ihat::CHALLENGE_DIGEST_BYTES>(0x57);
    const uov::SecretKey sk(filled<uov::SECRET_KEY_BYTES>(0x58));
    const uov::PublicKey& pk = sk.expanded_public_key();

    // ACT wire fuzz (~160 positions covering every section + ctr + delta)
    {
        auto ir = act::detail::issue_request_with_seed(500, ctx, filled<act::detail::SEED_BYTES>(0x12));
        auto iresp = act::issue_response(sk, ir.request, 500, ctx);
        auto tok = std::move(ir.pending_token).finalize_issue(pk, *iresp);
        auto sr = act::detail::spend_request_with_seed(std::move(*tok), pk, 10, ctx,
                                                       filled<act::detail::SEED_BYTES>(0x13));
        require(act::spend_response(sk, sr.request, ctx, 0).has_value(), "act fuzz base ok");
        for (size_t pos = 0; pos < sr.request.size(); pos += 107) {
            auto bad = sr.request;
            bad[pos] ^= static_cast<uint8_t>(1u << (pos % 8));
            require(!act::spend_response(sk, bad, ctx, 0).has_value(),
                    "act mutated byte " + std::to_string(pos) + " MUST reject");
            ++cnt.wire_mutations_rejected;
        }
        // Exhaustively flip last 24 bytes (iv_pre + delta + ctr)!
        for (size_t pos = sr.request.size() - 24; pos < sr.request.size(); ++pos) {
            auto bad = sr.request;
            bad[pos] ^= 0x01;
            require(!act::spend_response(sk, bad, ctx, 0).has_value(),
                    "act tail/ctr/delta byte " + std::to_string(pos) + " MUST reject");
            ++cnt.wire_mutations_rejected;
        }
    }

    // Bound IHAT & Unbound IHAT wire fuzz
    std::vector<uov::SecretKey> sks;
    std::vector<ihat::AnchorRef> refs;
    for (size_t i = 0; i < 8; ++i) {
        auto b = filled<uov::SECRET_KEY_BYTES>(0x60);
        b[0] = static_cast<uint8_t>(i);
        sks.emplace_back(b);
    }
    for (const auto& k : sks) refs.emplace_back(k.expanded_public_key());
    ihat::AnchorSet anchors(refs);
    {
        auto ir = ihat::detail::issue_request_with_seed(ctx, ctx_red, filled<ihat::detail::SEED_BYTES>(0x24));
        auto iresp = ihat::issue_response(sks[5], ir.request, ctx);
        auto tok = std::move(ir.pending_token).finalize_issue(sks[5].expanded_public_key(), *iresp);
        auto req = ihat::detail::redeem_request_with_seed(std::move(*tok), anchors, ctx, ctx_red, cd,
                                                          filled<ihat::detail::SEED_BYTES>(0x25));
        require(ihat::finalize_redeem(anchors, req, ctx, ctx_red, cd).has_value(), "ihat fuzz base ok");
        for (size_t pos = 0; pos < req.size(); pos += 101) {
            auto bad = req;
            bad[pos] ^= static_cast<uint8_t>(1u << (pos % 8));
            require(!ihat::finalize_redeem(anchors, bad, ctx, ctx_red, cd).has_value(),
                    "ihat mutated byte MUST reject");
            ++cnt.wire_mutations_rejected;
        }
    }
    {
        auto ir = ihat::detail::unbound_issue_request_with_seed(ctx, filled<ihat::detail::SEED_BYTES>(0x26));
        auto iresp = ihat::unbound_issue_response(sks[5], ir.request, ctx);
        auto tok = std::move(ir.pending_token).finalize_issue(sks[5].expanded_public_key(), *iresp);
        auto req = ihat::detail::unbound_redeem_request_with_seed(*tok, anchors, ctx, ctx_red, cd,
                                                                  filled<ihat::detail::SEED_BYTES>(0x27));
        require(ihat::unbound_finalize_redeem(anchors, req, ctx, ctx_red, cd).has_value(),
                "unbound fuzz base ok");
        for (size_t pos = 0; pos < req.size(); pos += 137) {
            auto bad = req;
            bad[pos] ^= static_cast<uint8_t>(1u << (pos % 8));
            require(!ihat::unbound_finalize_redeem(anchors, bad, ctx, ctx_red, cd).has_value(),
                    "unbound mutated byte MUST reject");
            ++cnt.wire_mutations_rejected;
        }
    }
}

} // namespace

int main() {
    Counts c{};
    run_act_adversarial(c);
    run_ihat_and_unbound_adversarial(c);
    run_cipherpow_and_wire_fuzz(c);
    std::cout
        << "CPP_ADVERSARIAL_PASS"
        << " mode="
#ifdef VOLE_MOLE_EM128S
        << "em128s"
#else
        << "em128f"
#endif
#ifdef VOLE_MOLE_RIVAIN_CIPHERPOW
        << "+rivain_config2"
#else
        << "+shake"
#endif
        << " act_proof=" << act::SPEND_PROOF_BYTES
        << " ihat_proof=" << ihat::REDEEM_PROOF_BYTES
        << " unbound_proof=" << ihat::UNBOUND_REDEEM_PROOF_BYTES
        << " act=" << c.act_honest << "ok/" << c.act_forgeries_rejected << "rej"
        << " ihat=" << c.ihat_honest << "ok/" << c.ihat_forgeries_rejected << "rej"
        << " unbound=" << c.unbound_honest << "ok/" << c.unbound_forgeries_rejected << "rej"
        << " cipherpow=" << c.cipherpow_checks << "dom/" << c.cipherpow_h1_binding_checks << "h1bind"
        << " wire_mut=" << c.wire_mutations_rejected << "rej\n";
    return 0;
}
