#!/usr/bin/env python3
"""
End-to-end protocol-level GF(2^128) QuickSilver (degree <= 9) prover & verifier harness
for Cloudflare MOLE's degree-9 gadgets:
  1. 6-bit (N <= 64, deg <= 8) and 7-bit (65 <= N <= 128, deg <= 9) binary-tree anchor selector
     coupled to an explicit quadratic UOV-like map P_u(s) = target.
  2. 8-bit carry-lookahead 64-bit credit conservation adder (t + x = t' + d, deg <= 9, 2 B carries).

Implements genuine GF(2^128) VOLE correlations (q_i = v_i ^ (w_i * Delta)), degree-9 QuickSilver
polynomial evaluation on BOTH prover (coefficients a_0..a_9) and verifier (single point B(Delta)),
random GF(2^128) challenge folding chi_j, and masking with deg-9 VOLE masks (u_mask, v_mask, q_mask).
"""
import random
import hashlib

MOD128 = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1
MAX_DEG = 9


def gf128_mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        b >>= 1
        a <<= 1
        if a >> 128:
            a ^= MOD128
    return res


def gf128_pow(a: int, e: int) -> int:
    res = 1
    while e:
        if e & 1:
            res = gf128_mul(res, a)
        a = gf128_mul(a, a)
        e >>= 1
    return res


# ---------- QuickSilver Prover / Verifier value types ----------
class QSProverVal:
    """Polynomial sum_{k=0}^{d} c[k] * X^k where c[d] is the witness value (or constant) and
    in QuickSilver's convention a degree-1 committed bit w has representation (v, w) -> v + w*X
    so evaluating at X = Delta gives v + w*Delta = q!"""
    __slots__ = ("c",)

    def __init__(self, coeffs):
        self.c = list(coeffs)

    @property
    def deg(self):
        return len(self.c) - 1

    def __add__(self, other):
        if isinstance(other, int):
            out = list(self.c)
            out[-1] ^= other
            return QSProverVal(out)
        n = max(len(self.c), len(other.c))
        # Canonical QuickSilver alignment: degree-d wire P(X) = sum_{k=0}^d c[k] X^k has cleartext
        # value at X^d and evaluates to P(Delta) at X = Delta. Lifting from d1 to d shifts by
        # X^(d - d1), preserving cleartext alignment and multiplying the verifier tag by Delta^(d - d1).
        out = [0] * n
        s1 = n - len(self.c)
        s2 = n - len(other.c)
        for i, val in enumerate(self.c):
            out[i + s1] ^= val
        for i, val in enumerate(other.c):
            out[i + s2] ^= val
        return QSProverVal(out)

    def __mul__(self, other):
        if isinstance(other, int):
            return QSProverVal([gf128_mul(x, other) for x in self.c])
        out = [0] * (len(self.c) + len(other.c) - 1)
        for i, a in enumerate(self.c):
            if not a:
                continue
            for j, b in enumerate(other.c):
                if b:
                    out[i + j] ^= gf128_mul(a, b)
        return QSProverVal(out)

    def lift(self, target_deg: int):
        assert target_deg >= self.deg, f"cannot lower degree {self.deg} -> {target_deg}"
        pad = target_deg - self.deg
        return QSProverVal([0] * pad + self.c)


class QSVerifierVal:
    __slots__ = ("val", "deg", "delta_pows")

    def __init__(self, val: int, deg: int, delta_pows):
        self.val = val
        self.deg = deg
        self.delta_pows = delta_pows

    def __add__(self, other):
        if isinstance(other, int):
            return QSVerifierVal(self.val ^ gf128_mul(other, self.delta_pows[self.deg]), self.deg, self.delta_pows)
        d = max(self.deg, other.deg)
        v1 = gf128_mul(self.val, self.delta_pows[d - self.deg]) if d > self.deg else self.val
        v2 = gf128_mul(other.val, self.delta_pows[d - other.deg]) if d > other.deg else other.val
        return QSVerifierVal(v1 ^ v2, d, self.delta_pows)

    def __mul__(self, other):
        if isinstance(other, int):
            return QSVerifierVal(gf128_mul(self.val, other), self.deg, self.delta_pows)
        return QSVerifierVal(gf128_mul(self.val, other.val), self.deg + other.deg, self.delta_pows)

    def lift(self, target_deg: int):
        assert target_deg >= self.deg
        if target_deg == self.deg:
            return self
        return QSVerifierVal(gf128_mul(self.val, self.delta_pows[target_deg - self.deg]), target_deg, self.delta_pows)


class QSProverState:
    def __init__(self, w_bits, v_tags, chi_seed: bytes):
        self.w = w_bits
        self.v = v_tags
        self.chi_seed = chi_seed
        self.c_idx = 0
        self.acc = [0] * (MAX_DEG + 1)

    def wit(self, idx: int) -> QSProverVal:
        return QSProverVal([self.v[idx], self.w[idx]])

    def const(self, bit: int) -> QSProverVal:
        return QSProverVal([bit])

    def _next_chi(self) -> int:
        h = hashlib.shake_128(self.chi_seed + self.c_idx.to_bytes(4, "little")).digest(16)
        self.c_idx += 1
        return int.from_bytes(h, "little")

    def add_constraint(self, poly: QSProverVal):
        assert poly.deg <= MAX_DEG, f"degree {poly.deg} exceeds MAX_DEG={MAX_DEG}"
        lifted = poly.lift(MAX_DEG)
        chi = self._next_chi()
        for k in range(MAX_DEG + 1):
            self.acc[k] ^= gf128_mul(chi, lifted.c[k])

    def finalize(self, mask_a):
        # mask_a[0..MAX_DEG-1] from VOLE masks; honest prover has acc[MAX_DEG] == 0
        proof_a = [self.acc[k] ^ mask_a[k] for k in range(MAX_DEG)]
        return proof_a, self.acc[MAX_DEG]


class QSVerifierState:
    def __init__(self, q_tags, delta: int, chi_seed: bytes):
        self.q = q_tags
        self.delta = delta
        self.delta_pows = [gf128_pow(delta, k) for k in range(MAX_DEG + 1)]
        self.chi_seed = chi_seed
        self.c_idx = 0
        self.acc = 0

    def wit(self, idx: int) -> QSVerifierVal:
        return QSVerifierVal(self.q[idx], 1, self.delta_pows)

    def const(self, bit: int) -> QSVerifierVal:
        return QSVerifierVal(bit, 0, self.delta_pows)

    def _next_chi(self) -> int:
        h = hashlib.shake_128(self.chi_seed + self.c_idx.to_bytes(4, "little")).digest(16)
        self.c_idx += 1
        return int.from_bytes(h, "little")

    def add_constraint(self, val: QSVerifierVal):
        assert val.deg <= MAX_DEG, f"degree {val.deg} exceeds MAX_DEG={MAX_DEG}"
        lifted = val.lift(MAX_DEG)
        chi = self._next_chi()
        self.acc ^= gf128_mul(chi, lifted.val)

    def verify(self, proof_a, mask_b: int) -> bool:
        # Prover sent proof_a[0..MAX_DEG-1] = acc[k] ^ mask_a[k]
        # mask_b = sum_{k=0}^{MAX_DEG-1} mask_a[k] * Delta^k
        # Check: acc ^ mask_b == sum_{k=0}^{MAX_DEG-1} proof_a[k] * Delta^k
        lhs = self.acc ^ mask_b
        rhs = 0
        for k in range(MAX_DEG):
            rhs ^= gf128_mul(proof_a[k], self.delta_pows[k])
        return lhs == rhs


# ---------- Gadget 1: Binary-Tree Anchor Selector (6-bit for N<=64, 7-bit for 65<=N<=128) ----------
def circuit_binary_tree_selector(qs, N: int, target_val: int, anchor_vals, s_dim: int, anchor_quads):
    """Proves over one committed selector byte (8 bits) plus s_dim UOV witness bits:
       1. idx bits b_0..b_{bits-1} are bits; remaining (8 - bits) padding bits equal 0 (deg 1)
       2. Range check: sum_{u=0}^{N-1} L_u(b) = 1 (deg <= bits <= 7)
       3. Signature check: sum_{u=0}^{N-1} L_u(b) * Q_u(s) = target_val (deg <= bits + 2 <= 9)
    """
    bits = 6 if N <= 64 else 7
    assert 1 <= N <= (1 << bits)
    b = [qs.wit(i) for i in range(bits)]
    pad = [qs.wit(i) for i in range(bits, 8)]
    s = [qs.wit(8 + j) for j in range(s_dim)]

    # Bit constraints on b and s, and zero-padding constraints on unused selector bits
    for w in b + s:
        qs.add_constraint(w * w + w)  # w^2 + w = 0 in char 2
    for p in pad:
        qs.add_constraint(p)          # non-malleable zero padding (deg 1)

    # Build Lagrange basis polynomials L_u(b) matching LSB-first bit indexing b[k] = (u >> k) & 1
    layer = [qs.const(1)]
    for k in range(bits - 1, -1, -1):
        nxt = []
        b0 = b[k] + 1
        b1 = b[k]
        for poly in layer:
            nxt.append(poly * b0)
            nxt.append(poly * b1)
        layer = nxt

    # Range constraint: sum_{u=0}^{N-1} L_u(b) + 1 = 0 (deg = bits <= 7)
    range_sum = qs.const(0)
    for u in range(N):
        range_sum = range_sum + layer[u]
    qs.add_constraint(range_sum + 1)

    # Signature constraint: sum_{u=0}^{N-1} L_u(b) * (Q_u(s) + target_val) = 0 (deg = bits + 2 <= 9)
    sig_acc = qs.const(0)
    for u in range(N):
        # Quadratic form Q_u(s) over GF(2^128)
        q_u = qs.const(0)
        for (i, j, coeff) in anchor_quads[u]:
            q_u = q_u + (s[i] * s[j]) * coeff
        sig_acc = sig_acc + layer[u] * q_u
    qs.add_constraint(sig_acc + target_val)


# ---------- Gadget 2: 8-bit Carry-Lookahead 64-bit Adder (t + x = t' + d, deg <= 9) ----------
def circuit_cla_adder_conservation(qs, d_pub: int):
    """Witness layout (208 bits = 26 bytes vs. 320 bits = 40 bytes ripple-carry, saving 14 B):
       0..63:    t
       64..127:  x
       128..191: t_next
       192..199: c1_blk[0..7] (8 byte-boundary carries k_8..k_64 of t + x)
       200..207: c2_blk[0..7] (8 byte-boundary carries k'_8..k'_64 of t_next + d)
    """
    t = [qs.wit(i) for i in range(64)]
    x = [qs.wit(64 + i) for i in range(64)]
    t2 = [qs.wit(128 + i) for i in range(64)]
    c1 = [qs.wit(192 + blk) for blk in range(8)]
    c2 = [qs.wit(200 + blk) for blk in range(8)]

    for w in t + x + t2 + c1 + c2:
        qs.add_constraint(w * w + w)

    def cla_block_sums(a_bits, b_bits_or_pub, c_blk, is_pub_b: bool):
        sums = []
        cin = qs.const(0)
        for blk in range(8):
            c = cin
            for j in range(8):
                idx = 8 * blk + j
                a = a_bits[idx]
                if is_pub_b:
                    b_bit = (b_bits_or_pub >> idx) & 1
                    p = a + b_bit
                    g = a if b_bit else qs.const(0)
                else:
                    b = b_bits_or_pub[idx]
                    p = a + b
                    g = a * b
                sums.append(p + c)
                # Carry recurrence inside each 8-bit block: c_{j+1} = g_j + p_j * c_j.
                # Starting from degree-1 carry-in (blk >= 1), c_1..c_8 reach degrees 2..9 <= MAX_DEG.
                c = g + p * c
            # Check carry out equals committed block carry c_blk[blk] (degree 9!)
            qs.add_constraint(c + c_blk[blk])
            cin = c_blk[blk]
        sums.append(cin)  # 65th sum bit = final carry out c_blk[7]
        return sums

    s1 = cla_block_sums(t, x, c1, is_pub_b=False)
    s2 = cla_block_sums(t2, d_pub, c2, is_pub_b=True)
    for i in range(65):
        qs.add_constraint(s1[i] + s2[i])


def run_vole_qs_protocol(w_bits, circuit_fn, rng, delta):
    n_wit = len(w_bits)
    v_tags = [rng.getrandbits(128) for _ in range(n_wit)]
    q_tags = [v_tags[i] ^ (delta if w_bits[i] else 0) for i in range(n_wit)]
    # Degree-9 VOLE masks
    mask_a = [rng.getrandbits(128) for _ in range(MAX_DEG)]
    mask_b = 0
    dp = 1
    for k in range(MAX_DEG):
        mask_b ^= gf128_mul(mask_a[k], dp)
        dp = gf128_mul(dp, delta)
    chi_seed = rng.randbytes(16)

    prover = QSProverState(w_bits, v_tags, chi_seed)
    circuit_fn(prover)
    proof_a, top_coeff = prover.finalize(mask_a)

    verifier = QSVerifierState(q_tags, delta, chi_seed)
    circuit_fn(verifier)
    ok = verifier.verify(proof_a, mask_b)
    return ok, top_coeff


def run_protocol_checks(sel_trials_per_n: int = 10, cla_trials: int = 50):
    rng = random.Random(20261212)
    delta = rng.getrandbits(128)

    # 1. Test Binary-Tree Selector across N in {10, 64, 65, 128}
    s_dim = 6
    honest_sel = 0
    forged_sel_rej = 0
    for N in [10, 64, 65, 128]:
        bits = 6 if N <= 64 else 7
        pad_bits = [0] * (8 - bits)
        # Random quadratic maps Q_u for each anchor u in 0..N-1
        anchor_quads = []
        for u in range(N):
            terms = [(i, j, rng.getrandbits(128)) for i in range(s_dim) for j in range(i, s_dim)]
            anchor_quads.append(terms)
        for trial in range(sel_trials_per_n):
            u_star = rng.randrange(N)
            s_bits = [rng.getrandbits(1) for _ in range(s_dim)]
            if not any(s_bits):
                s_bits[0] = 1
            target = 0
            for (i, j, coeff) in anchor_quads[u_star]:
                if s_bits[i] & s_bits[j]:
                    target ^= coeff
            b_bits = [(u_star >> k) & 1 for k in range(bits)] + pad_bits
            w = b_bits + s_bits
            ok, top = run_vole_qs_protocol(w, lambda qs: circuit_binary_tree_selector(qs, N, target, None, s_dim, anchor_quads), rng, delta)
            assert ok and top == 0, f"Honest selector failed for N={N}"
            honest_sel += 1

            # Forgery 1: wrong anchor index (u' != u_star)
            u_bad = (u_star + 1) % N
            w_bad = [(u_bad >> k) & 1 for k in range(bits)] + pad_bits + s_bits
            ok_b, top_b = run_vole_qs_protocol(w_bad, lambda qs: circuit_binary_tree_selector(qs, N, target, None, s_dim, anchor_quads), rng, delta)
            assert (not ok_b) and top_b != 0
            forged_sel_rej += 1

            # Forgery 2: out-of-range index u >= N (when N < 2^bits)
            if N < (1 << bits):
                u_oor = N
                w_oor = [(u_oor >> k) & 1 for k in range(bits)] + pad_bits + s_bits
                ok_o, top_o = run_vole_qs_protocol(w_oor, lambda qs: circuit_binary_tree_selector(qs, N, target, None, s_dim, anchor_quads), rng, delta)
                assert (not ok_o) and top_o != 0
                forged_sel_rej += 1

            # Forgery 3: corrupted UOV witness bit
            w_sbad = list(w)
            w_sbad[8] ^= 1
            ok_s, top_s = run_vole_qs_protocol(w_sbad, lambda qs: circuit_binary_tree_selector(qs, N, target, None, s_dim, anchor_quads), rng, delta)
            assert (not ok_s) and top_s != 0
            forged_sel_rej += 1

            # Forgery 4: non-zero padding bits (bit 7 for all N, plus bit 6 for N <= 64)
            for pbit in range(bits, 8):
                w_pbad = list(w)
                w_pbad[pbit] ^= 1
                ok_p, top_p = run_vole_qs_protocol(w_pbad, lambda qs: circuit_binary_tree_selector(qs, N, target, None, s_dim, anchor_quads), rng, delta)
                assert (not ok_p) and top_p != 0
                forged_sel_rej += 1

    print(f"[PASS] GF(2^128) QuickSilver Binary-Tree Selector: {honest_sel}/{honest_sel} honest accept, {forged_sel_rej}/{forged_sel_rej} forged reject (N in {{10,64,65,128}})")

    # 2. Test 8-bit CLA Adder Conservation (t + x = t' + d) over full 64-bit integers
    def block_carries_8(a: int, b: int):
        out = []
        c = 0
        for blk in range(8):
            for j in range(8):
                idx = 8 * blk + j
                ai, bi = (a >> idx) & 1, (b >> idx) & 1
                c = (ai & bi) | (ai & c) | (bi & c)
            out.append(c)
        return out

    honest_add = 0
    forged_add_rej = 0
    edge_cases = [
        (0, 0, 0),
        ((1 << 64) - 1, 1, 0),            # 65-bit overflow boundary!
        ((1 << 64) - 1, (1 << 64) - 1, (1 << 64) - 1),
        (0x00FF_00FF_00FF_00FF, 0x0001_0001_0001_0001, 1),
    ]
    for trial in range(cla_trials):
        if trial < len(edge_cases):
            t_v, x_v, d_v = edge_cases[trial]
            t2_v = t_v + x_v - d_v
            if t2_v >= (1 << 64):
                d_v = t_v + x_v - ((1 << 64) - 1)
                t2_v = (1 << 64) - 1
        else:
            t_v = rng.getrandbits(64)
            x_v = rng.getrandbits(64)
            lo = max(0, t_v + x_v - ((1 << 64) - 1))
            hi = min((1 << 64) - 1, t_v + x_v)
            d_v = rng.randint(lo, hi)
            t2_v = t_v + x_v - d_v
        assert 0 <= t2_v < (1 << 64) and t_v + x_v == t2_v + d_v

        c1_v = block_carries_8(t_v, x_v)
        c2_v = block_carries_8(t2_v, d_v)
        w = (
            [(t_v >> i) & 1 for i in range(64)]
            + [(x_v >> i) & 1 for i in range(64)]
            + [(t2_v >> i) & 1 for i in range(64)]
            + c1_v
            + c2_v
        )
        assert len(w) == 208
        ok, top = run_vole_qs_protocol(w, lambda qs: circuit_cla_adder_conservation(qs, d_v), rng, delta)
        assert ok and top == 0, f"Honest CLA adder failed trial {trial}"
        honest_add += 1

        # Forgery 1: tamper block carry bit
        w_c = list(w)
        w_c[192 + (trial % 8)] ^= 1
        ok_c, top_c = run_vole_qs_protocol(w_c, lambda qs: circuit_cla_adder_conservation(qs, d_v), rng, delta)
        assert (not ok_c) and top_c != 0
        forged_add_rej += 1

        # Forgery 2: cheat credit balance (t2_v + 1 mod 2^64)
        w_b = list(w)
        w_b[128 + (trial % 64)] ^= 1
        ok_b, top_b = run_vole_qs_protocol(w_b, lambda qs: circuit_cla_adder_conservation(qs, d_v), rng, delta)
        assert (not ok_b) and top_b != 0
        forged_add_rej += 1

        # Forgery 3: wrong public spend amount (t2_v with d_v ^ 1)
        ok_d, top_d = run_vole_qs_protocol(w, lambda qs: circuit_cla_adder_conservation(qs, d_v ^ 1), rng, delta)
        assert (not ok_d) and top_d != 0
        forged_add_rej += 1

    # Forgery 4: true mod-2^64 carry-mismatch attack where low 64 sum bits match identically
    # (s1[0..63] == s2[0..63]) and ONLY bit 64 (s1[64] != s2[64]) rejects!
    # Example: t = 2^64 - 1, x = 10 -> t + x = 2^64 + 9 (low64 = 9, k_64 = 1);
    #          t' = 5, d = 4        -> t' + d = 9        (low64 = 9, k'_64 = 0).
    for (t_w, x_w, t2_w, d_w) in [
        ((1 << 64) - 1, 10, 5, 4),
        ((1 << 64) - 1, 1, 0, 0),
        ((1 << 64) - 5, 20, 7, 8),
    ]:
        assert ((t_w + x_w) & ((1 << 64) - 1)) == ((t2_w + d_w) & ((1 << 64) - 1))
        assert (t_w + x_w) == (t2_w + d_w) + (1 << 64)
        c1_w = block_carries_8(t_w, x_w)
        c2_w = block_carries_8(t2_w, d_w)
        assert c1_w[7] == 1 and c2_w[7] == 0
        w_wrap = (
            [(t_w >> i) & 1 for i in range(64)]
            + [(x_w >> i) & 1 for i in range(64)]
            + [(t2_w >> i) & 1 for i in range(64)]
            + c1_w
            + c2_w
        )
        ok_w, top_w = run_vole_qs_protocol(w_wrap, lambda qs: circuit_cla_adder_conservation(qs, d_w), rng, delta)
        assert (not ok_w) and top_w != 0
        forged_add_rej += 1

    print(f"[PASS] GF(2^128) QuickSilver 8-bit CLA Adder:     {honest_add}/{honest_add} honest accept, {forged_add_rej}/{forged_add_rej} forged reject (incl. 65-bit overflow)")
    return {
        "honest_sel": honest_sel,
        "forged_sel_rej": forged_sel_rej,
        "honest_add": honest_add,
        "forged_add_rej": forged_add_rej,
    }


def main():
    import sys
    quick = "--quick" in sys.argv
    run_protocol_checks(
        sel_trials_per_n=3 if quick else 10,
        cla_trials=15 if quick else 50,
    )


if __name__ == "__main__":
    main()
