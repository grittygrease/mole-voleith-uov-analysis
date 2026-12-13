use std::cell::RefCell;
use std::hint::black_box;
use vole_mole::{act, ihat};

struct WasmDetRng {
    state: u64,
}

impl WasmDetRng {
    fn new(seed: u64) -> Self {
        Self { state: seed ^ 0x9e37_79b9_7f4a_7c15 }
    }

    fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl rand_core::TryRng for WasmDetRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_word() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let w = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for WasmDetRng {}

struct BenchState {
    rng: WasmDetRng,
    ctx_iss: ihat::Context,
    cd: ihat::ChallengeDigest,
    ihat_cfg: ihat::RedeemConfig<'static>,
    ihat_token: ihat::Token,
    ihat_req: Vec<u8>,
    ihat_ram_bytes: u32,
    act_sk: act::SecretKey,
    act_token: act::Token,
    act_req: Vec<u8>,
    #[cfg(feature = "patched")]
    beullens_pkc: Box<[u8; ihat::BEULLENS_PUBLIC_KEY_BYTES]>,
    keygen_ctr: u64,
}

thread_local! {
    static STATE: RefCell<Option<BenchState>> = const { RefCell::new(None) };
    #[cfg(all(feature = "patched", feature = "adversarial-prover"))]
    static AUDIT_BUF: RefCell<[u64; 12]> = const { RefCell::new([0u64; 12]) };
}

fn make_seed(tag: u8, ctr: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = tag;
    s[1..9].copy_from_slice(&ctr.to_le_bytes());
    for i in 9..32 {
        s[i] = (i as u8).wrapping_mul(37).wrapping_add(tag);
    }
    s
}

#[unsafe(no_mangle)]
pub extern "C" fn init_bench_state(n_anchors: u32) -> u32 {
    init_bench_state_ex(n_anchors, 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn init_bench_state_ex(n_anchors: u32, shared_seed: u32) -> u32 {
    let n = n_anchors as usize;
    let use_shared = shared_seed != 0;
    let mut rng = WasmDetRng::new(0x5741_534d_0001);
    let ctx_iss: ihat::Context = *b"wasm-ihat-iss-01";
    let ctx_red: ihat::Context = *b"wasm-ihat-red-01";
    let cd: ihat::ChallengeDigest = [0x42; ihat::CHALLENGE_DIGEST_BYTES];
    let issuer = n.saturating_sub(1).min(47);

    #[cfg(feature = "patched")]
    let (issuer_sk_owned, anchors_ref, ihat_ram_bytes) = if use_shared {
        let pk_seed = [0xA5u8; 16];
        let sks: Vec<ihat::SecretKey> =
            (0..n).map(|i| ihat::SecretKey::new_with_pk_seed(&make_seed(0x10, i as u64), &pk_seed)).collect();
        let anchors = ihat::AnchorSet::from_shared_seed_keys(sks.iter().map(|s| s.public_key())).unwrap();
        let ram = anchors.memory_bytes() as u32;
        let anchors_ref: &'static ihat::AnchorSet<'static> = Box::leak(Box::new(anchors));
        let issuer_sk = ihat::SecretKey::new_with_pk_seed(&make_seed(0x10, issuer as u64), &pk_seed);
        (issuer_sk, anchors_ref, ram)
    } else {
        let ihat_anchors_sk: &'static [ihat::SecretKey] = Box::leak(
            (0..n).map(|i| ihat::SecretKey::new(&make_seed(0x10, i as u64))).collect::<Vec<_>>().into_boxed_slice(),
        );
        let anchors = ihat::AnchorSet::new(ihat_anchors_sk.iter().map(|s| s.public_key())).unwrap();
        let ram = anchors.memory_bytes() as u32;
        let anchors_ref: &'static ihat::AnchorSet<'static> = Box::leak(Box::new(anchors));
        let issuer_sk = ihat::SecretKey::new(&make_seed(0x10, issuer as u64));
        (issuer_sk, anchors_ref, ram)
    };

    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    let (issuer_sk_owned, anchors_ref, ihat_ram_bytes) = {
        assert!(!use_shared, "upstream-base does not support shared_seed");
        let ihat_anchors_sk: &'static [ihat::SecretKey] = Box::leak(
            (0..n).map(|i| ihat::SecretKey::new(&make_seed(0x10, i as u64))).collect::<Vec<_>>().into_boxed_slice(),
        );
        let anchors = ihat::AnchorSet::new(ihat_anchors_sk.iter().map(|s| s.public_key())).unwrap();
        let anchors_ref: &'static ihat::AnchorSet<'static> = Box::leak(Box::new(anchors));
        let issuer_sk = ihat::SecretKey::new(&make_seed(0x10, issuer as u64));
        (issuer_sk, anchors_ref, (n * 321_300) as u32)
    };

    let ihat_cfg = ihat::RedeemConfig::new(anchors_ref, ctx_iss, ctx_red, 4).unwrap();

    let (pi, ri) = ihat::issue_request(&ctx_iss, &mut rng);
    let respi = ihat::issue_response(&issuer_sk_owned, &ri, &ctx_iss).unwrap();
    let ihat_token = pi.finalize_issue(issuer_sk_owned.public_key(), &respi).unwrap();
    let ihat_req = ihat_token.redeem_request(&ihat_cfg, &cd, 0, &mut rng).unwrap();
    assert!(ihat::finalize_redeem(&ihat_cfg, &ihat_req, &cd).is_ok());

    let act_sk = act::SecretKey::new(&make_seed(0x20, 0));
    let (pa, ra) = act::issue_request(1000, &ctx_iss, &mut rng).unwrap();
    let respa = act::issue_response(&act_sk, &ra, 1000, &ctx_iss).unwrap();
    let act_token = pa.finalize_issue(act_sk.public_key(), &respa).unwrap();
    let (_, act_req) = act_token.spend_request(act_sk.public_key(), 10, &ctx_iss, &cd, &mut rng).unwrap();
    assert!(act::spend_response(&act_sk, &act_req, &ctx_iss, &cd, 0).is_ok());

    #[cfg(feature = "patched")]
    let (_, beullens_pkc, _) = ihat::SecretKey::new_beullens_compressed(&make_seed(0x30, 0)).unwrap();

    STATE.with(|slot| {
        *slot.borrow_mut() = Some(BenchState {
            rng,
            ctx_iss,
            cd,
            ihat_cfg,
            ihat_token,
            ihat_req,
            ihat_ram_bytes,
            act_sk,
            act_token,
            act_req,
            #[cfg(feature = "patched")]
            beullens_pkc,
            keygen_ctr: 1,
        });
    });
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn get_ihat_ram_bytes() -> u32 {
    STATE.with(|slot| slot.borrow().as_ref().unwrap().ihat_ram_bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn get_ihat_request_bytes() -> u32 {
    STATE.with(|slot| slot.borrow().as_ref().unwrap().ihat_req.len() as u32)
}

#[unsafe(no_mangle)]
pub extern "C" fn get_act_request_bytes() -> u32 {
    STATE.with(|slot| slot.borrow().as_ref().unwrap().act_req.len() as u32)
}

#[unsafe(no_mangle)]
pub extern "C" fn get_uov_pk_bytes() -> u32 {
    ihat::PUBLIC_KEY_BYTES as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn get_beullens_pkc_bytes() -> u32 {
    #[cfg(feature = "patched")]
    {
        ihat::BEULLENS_PUBLIC_KEY_BYTES as u32
    }
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn get_beullens_sk_bytes() -> u32 {
    #[cfg(feature = "patched")]
    {
        ihat::BEULLENS_SECRET_KEY_BYTES as u32
    }
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_ihat_redeem_prove() -> u32 {
    STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let st = guard.as_mut().unwrap();
        let req = st.ihat_token.redeem_request(&st.ihat_cfg, &st.cd, 0, &mut st.rng).unwrap();
        let len = req.len() as u32;
        st.ihat_req = black_box(req);
        len
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_ihat_redeem_verify() -> u32 {
    STATE.with(|slot| {
        let guard = slot.borrow();
        let st = guard.as_ref().unwrap();
        let nf = ihat::finalize_redeem(&st.ihat_cfg, black_box(&st.ihat_req), &st.cd).unwrap();
        black_box(nf[0]) as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_act_spend_prove() -> u32 {
    STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let st = guard.as_mut().unwrap();
        let (_, req) = st.act_token.spend_request(st.act_sk.public_key(), 10, &st.ctx_iss, &st.cd, &mut st.rng).unwrap();
        let len = req.len() as u32;
        st.act_req = black_box(req);
        len
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_act_spend_verify() -> u32 {
    STATE.with(|slot| {
        let guard = slot.borrow();
        let st = guard.as_ref().unwrap();
        let resp = act::spend_response(&st.act_sk, black_box(&st.act_req), &st.ctx_iss, &st.cd, 0).unwrap();
        black_box(resp.response[0]) as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_uov_std_keygen() -> u32 {
    STATE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let st = guard.as_mut().unwrap();
        let seed = make_seed(0x40, st.keygen_ctr);
        st.keygen_ctr += 1;
        let sk = ihat::SecretKey::new(&seed);
        black_box(sk.public_key().as_bytes()[0]) as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_uov_beullens_keygen() -> u32 {
    #[cfg(feature = "patched")]
    {
        STATE.with(|slot| {
            let mut guard = slot.borrow_mut();
            let st = guard.as_mut().unwrap();
            let seed = make_seed(0x50, st.keygen_ctr);
            st.keygen_ctr += 1;
            let (sk, _, _) = ihat::SecretKey::new_beullens_compressed(&seed).unwrap();
            black_box(sk.public_key().as_bytes()[0]) as u32
        })
    }
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_uov_beullens_expand() -> u32 {
    #[cfg(feature = "patched")]
    {
        STATE.with(|slot| {
            let guard = slot.borrow();
            let st = guard.as_ref().unwrap();
            let pk = ihat::PublicKey::from_beullens_compressed(black_box(&*st.beullens_pkc));
            black_box(pk.as_bytes()[0]) as u32
        })
    }
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    {
        0
    }
}

#[cfg(all(feature = "patched", feature = "adversarial-prover"))]
#[unsafe(no_mangle)]
pub extern "C" fn run_adversarial_suite(beullens_keys: u32) -> *const u64 {
    let c = vole_mole::adversarial::run_all_adversarial_checks(beullens_keys);
    AUDIT_BUF.with(|buf| {
        let mut b = buf.borrow_mut();
        b[0] = c.beullens_keys_checked as u64;
        b[1] = c.beullens_restarts as u64;
        b[2] = c.beullens_tampers_rejected as u64;
        b[3] = c.act_honest_passed as u64;
        b[4] = c.act_forgeries_rejected as u64;
        b[5] = c.ihat_honest_passed as u64;
        b[6] = c.ihat_forgeries_rejected as u64;
        b[7] = c.cipherpow_prg_calls_audited;
        b[8] = c.cipherpow_grind_calls_audited;
        b[9] = c.cipherpow_h1_binding_checks as u64;
        b[10] = c.cipherpow_attacks_rejected as u64;
        b[11] = c.wire_mutations_rejected as u64;
        b.as_ptr()
    })
}
