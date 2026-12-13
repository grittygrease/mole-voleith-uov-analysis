use std::hint::black_box;
use std::time::Instant;
use vole_mole::{act, ihat};

#[cfg(target_os = "macos")]
mod macos_qos {
    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        fn clock_gettime_nsec_np(clock_id: i32) -> u64;
    }
    const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
    const CLOCK_THREAD_CPUTIME_ID: i32 = 16;

    pub fn request_pcore_qos() {
        unsafe {
            let _ = pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
        }
    }

    pub fn thread_time_ns() -> u64 {
        unsafe { clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) }
    }
}

#[cfg(not(target_os = "macos"))]
mod macos_qos {
    pub fn request_pcore_qos() {}
    pub fn thread_time_ns() -> u64 {
        0
    }
}

struct BenchRng(u64);
impl BenchRng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }
    fn next_word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}
impl rand_core::TryRng for BenchRng {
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
impl rand_core::TryCryptoRng for BenchRng {}

fn make_seed(tag: u8, ctr: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = tag;
    s[1..9].copy_from_slice(&ctr.to_le_bytes());
    for i in 9..32 {
        s[i] = (i as u8).wrapping_mul(37).wrapping_add(tag);
    }
    s
}

fn time_us<F: FnMut()>(mut f: F, warmup: usize, iters: usize) -> Vec<f64> {
    for _ in 0..warmup {
        f();
    }
    let mut out = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0_ns = macos_qos::thread_time_ns();
        let t0_wall = Instant::now();
        f();
        let us = if t0_ns > 0 {
            let dt = macos_qos::thread_time_ns().saturating_sub(t0_ns);
            (dt as f64) / 1000.0
        } else {
            t0_wall.elapsed().as_secs_f64() * 1e6
        };
        out.push((us * 100.0).round() / 100.0);
    }
    out
}

fn fmt_arr(v: &[f64]) -> String {
    let inner: Vec<String> = v.iter().map(|x| format!("{x:.2}")).collect();
    format!("[{}]", inner.join(","))
}

fn main() {
    macos_qos::request_pcore_qos();
    let args: Vec<String> = std::env::args().collect();
    let iters: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(15);
    let warmup: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
    let bench_keygen: bool = args.get(3).map(|s| s == "1").unwrap_or(false);
    let shared_seed: bool = args.get(4).map(|s| s == "1").unwrap_or(false);
    let n_anchors: usize = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(64);
    let issuer = n_anchors.saturating_sub(1).min(47);

    let mut rng = BenchRng::new(0x5255_5354_0001);
    let ctx_iss: ihat::Context = *b"rust-ihat-iss-01";
    let ctx_red: ihat::Context = *b"rust-ihat-red-01";
    let cd: ihat::ChallengeDigest = [0x42; ihat::CHALLENGE_DIGEST_BYTES];

    #[cfg(feature = "patched")]
    let (sks, anchors, ihat_ram_bytes, anchor_expand_us) = if shared_seed {
        let pk_seed = [0xA5u8; 16];
        let sks: Vec<ihat::SecretKey> =
            (0..n_anchors).map(|i| ihat::SecretKey::new_with_pk_seed(&make_seed(0x10, i as u64), &pk_seed)).collect();
        let raw_p3s: Vec<[u8; 46575]> = sks.iter().map(|s| *s.public_key().p3_bytes()).collect();
        let t0_ns = macos_qos::thread_time_ns();
        let t0_wall = Instant::now();
        let anchors = ihat::AnchorSet::from_shared_seed_p3s(&pk_seed, raw_p3s.iter()).unwrap();
        let expand_us = if t0_ns > 0 {
            macos_qos::thread_time_ns().saturating_sub(t0_ns) as f64 / 1000.0
        } else {
            t0_wall.elapsed().as_secs_f64() * 1e6
        };
        let ram = anchors.memory_bytes();
        (sks, anchors, ram, (expand_us * 100.0).round() / 100.0)
    } else {
        let sks: Vec<ihat::SecretKey> =
            (0..n_anchors).map(|i| ihat::SecretKey::new(&make_seed(0x10, i as u64))).collect();
        let raw_pks: Vec<[u8; ihat::PUBLIC_KEY_BYTES]> = sks.iter().map(|s| *s.public_key().as_bytes()).collect();
        let t0_ns = macos_qos::thread_time_ns();
        let t0_wall = Instant::now();
        let expanded: Vec<ihat::PublicKey> = raw_pks.iter().map(ihat::PublicKey::new).collect();
        let anchors_tmp = ihat::AnchorSet::new(expanded.iter()).unwrap();
        let expand_us = if t0_ns > 0 {
            macos_qos::thread_time_ns().saturating_sub(t0_ns) as f64 / 1000.0
        } else {
            t0_wall.elapsed().as_secs_f64() * 1e6
        };
        let ram = anchors_tmp.memory_bytes();
        drop(anchors_tmp);
        drop(expanded);
        let sks_ref: &'static [ihat::SecretKey] = Box::leak(sks.into_boxed_slice());
        let anchors = ihat::AnchorSet::new(sks_ref.iter().map(|s| s.public_key())).unwrap();
        (Vec::new(), anchors, ram, (expand_us * 100.0).round() / 100.0)
    };

    #[cfg(feature = "patched")]
    let issuer_sk_holder: Vec<ihat::SecretKey> = if shared_seed {
        sks
    } else {
        // Re-derive only the single issuer key cleanly for issue_response.
        vec![ihat::SecretKey::new(&make_seed(0x10, issuer as u64))]
    };
    #[cfg(feature = "patched")]
    let issuer_sk = if shared_seed { &issuer_sk_holder[issuer] } else { &issuer_sk_holder[0] };

    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    assert!(!shared_seed, "upstream-base does not support shared_seed");
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    let (issuer_sk_owned, anchors, ihat_ram_bytes, anchor_expand_us) = {
        let sks: Vec<ihat::SecretKey> =
            (0..n_anchors).map(|i| ihat::SecretKey::new(&make_seed(0x10, i as u64))).collect();
        let raw_pks: Vec<[u8; ihat::PUBLIC_KEY_BYTES]> = sks.iter().map(|s| *s.public_key().as_bytes()).collect();
        let t0_ns = macos_qos::thread_time_ns();
        let t0_wall = Instant::now();
        let expanded: Vec<ihat::PublicKey> = raw_pks.iter().map(ihat::PublicKey::new).collect();
        let anchors_tmp = ihat::AnchorSet::new(expanded.iter()).unwrap();
        let expand_us = if t0_ns > 0 {
            macos_qos::thread_time_ns().saturating_sub(t0_ns) as f64 / 1000.0
        } else {
            t0_wall.elapsed().as_secs_f64() * 1e6
        };
        let _ = black_box(anchors_tmp.len());
        drop(anchors_tmp);
        drop(expanded);
        let sks_ref: &'static [ihat::SecretKey] = Box::leak(sks.into_boxed_slice());
        let anchors = ihat::AnchorSet::new(sks_ref.iter().map(|s| s.public_key())).unwrap();
        // ov-Ip expanded public key = 45 * 119 * 120 / 2 = 321,300 bytes per anchor.
        (ihat::SecretKey::new(&make_seed(0x10, issuer as u64)), anchors, n_anchors * 321_300, (expand_us * 100.0).round() / 100.0)
    };
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    let issuer_sk = &issuer_sk_owned;

    let cfg = ihat::RedeemConfig::new(&anchors, ctx_iss, ctx_red, 4).unwrap();

    let (pi, ri) = ihat::issue_request(&ctx_iss, &mut rng);
    let respi = ihat::issue_response(issuer_sk, &ri, &ctx_iss).unwrap();
    let ihat_tok = pi.finalize_issue(issuer_sk.public_key(), &respi).unwrap();
    let mut ihat_req = ihat_tok.redeem_request(&cfg, &cd, 0, &mut rng).unwrap();
    assert!(ihat::finalize_redeem(&cfg, &ihat_req, &cd).is_ok());

    let act_sk = act::SecretKey::new(&make_seed(0x20, 0));
    let (pa, ra) = act::issue_request(1000, &ctx_iss, &mut rng).unwrap();
    let respa = act::issue_response(&act_sk, &ra, 1000, &ctx_iss).unwrap();
    let act_tok = pa.finalize_issue(act_sk.public_key(), &respa).unwrap();
    let (_, mut act_req) = act_tok.spend_request(act_sk.public_key(), 10, &ctx_iss, &cd, &mut rng).unwrap();
    assert!(act::spend_response(&act_sk, &act_req, &ctx_iss, &cd, 0).is_ok());

    let ihat_prove = time_us(
        || {
            ihat_req = black_box(ihat_tok.redeem_request(&cfg, &cd, 0, &mut rng).unwrap());
        },
        warmup,
        iters,
    );
    let ihat_verify = time_us(
        || {
            let nf = ihat::finalize_redeem(&cfg, black_box(&ihat_req), &cd).unwrap();
            let _ = black_box(nf);
        },
        warmup,
        iters,
    );
    let act_prove = time_us(
        || {
            let (_, req) = act_tok.spend_request(act_sk.public_key(), 10, &ctx_iss, &cd, &mut rng).unwrap();
            act_req = black_box(req);
        },
        warmup,
        iters,
    );
    let act_verify = time_us(
        || {
            let resp = act::spend_response(&act_sk, black_box(&act_req), &ctx_iss, &cd, 0).unwrap();
            let _ = black_box(resp);
        },
        warmup,
        iters,
    );

    #[cfg(feature = "patched")]
    let (beullens_pkc_bytes, beullens_sk_bytes) =
        (ihat::BEULLENS_PUBLIC_KEY_BYTES, ihat::BEULLENS_SECRET_KEY_BYTES);
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    let (beullens_pkc_bytes, beullens_sk_bytes) = (0usize, 0usize);

    #[cfg(feature = "patched")]
    let (uov_std_kg, uov_b_kg, uov_b_exp) = if bench_keygen {
        let mut c1 = 100u64;
        let std_kg = time_us(
            || {
                let s = make_seed(0x41, c1);
                c1 += 1;
                let sk = ihat::SecretKey::new(&s);
                let _ = black_box(sk.public_key().as_bytes()[0]);
            },
            1,
            10,
        );
        let mut c2 = 100u64;
        let b_kg = time_us(
            || {
                let s = make_seed(0x42, c2);
                c2 += 1;
                let (sk, _, _) = ihat::SecretKey::new_beullens_compressed(&s).unwrap();
                let _ = black_box(sk.public_key().as_bytes()[0]);
            },
            1,
            10,
        );
        let (_, pkc, _) = ihat::SecretKey::new_beullens_compressed(&make_seed(0x43, 0)).unwrap();
        let b_exp = time_us(
            || {
                let pk = ihat::PublicKey::from_beullens_compressed(black_box(&*pkc));
                let _ = black_box(pk.as_bytes()[0]);
            },
            2,
            15,
        );
        (Some(std_kg), Some(b_kg), Some(b_exp))
    } else {
        (None, None, None)
    };
    #[cfg(all(feature = "upstream-base", not(feature = "patched")))]
    let (uov_std_kg, uov_b_kg, uov_b_exp): (Option<Vec<f64>>, Option<Vec<f64>>, Option<Vec<f64>>) = {
        let _ = bench_keygen;
        (None, None, None)
    };

    print!(
        "{{\"timed_ihat_anchors\":{},\"shared_seed\":{},\"ihat_ram_bytes\":{},\"anchor_expand_us\":{:.2},\"ihat_request_bytes\":{},\"act_request_bytes\":{},\"uov_pk_bytes\":{},\"beullens_pkc_bytes\":{},\"beullens_sk_bytes\":{},\"ihat_redeem_prove\":{},\"ihat_redeem_verify\":{},\"act_spend_prove\":{},\"act_spend_verify\":{}",
        n_anchors,
        shared_seed,
        ihat_ram_bytes,
        anchor_expand_us,
        ihat_req.len(),
        act_req.len(),
        ihat::PUBLIC_KEY_BYTES,
        beullens_pkc_bytes,
        beullens_sk_bytes,
        fmt_arr(&ihat_prove),
        fmt_arr(&ihat_verify),
        fmt_arr(&act_prove),
        fmt_arr(&act_verify),
    );
    if let (Some(skg), Some(bkg), Some(bexp)) = (uov_std_kg, uov_b_kg, uov_b_exp) {
        print!(
            ",\"uov_std_keygen\":{},\"uov_beullens_keygen\":{},\"uov_beullens_expand\":{}",
            fmt_arr(&skg),
            fmt_arr(&bkg),
            fmt_arr(&bexp),
        );
    }
    println!("}}");
}
