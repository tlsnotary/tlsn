use crate::{sha256, state_to_bytes};
use rand::{RngExt, SeedableRng, rngs::StdRng};

pub(crate) const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub(crate) fn prf_ms(
    pms: impl AsRef<[u8]>,
    client_random: [u8; 32],
    server_random: [u8; 32],
) -> [u8; 48] {
    let mut seed = client_random.to_vec();
    seed.extend_from_slice(&server_random);
    prf_ms_inner(pms.as_ref(), b"master secret", &seed)
}

pub(crate) fn prf_ems_ms(pms: impl AsRef<[u8]>, session_hash: [u8; 32]) -> [u8; 48] {
    prf_ms_inner(pms.as_ref(), b"extended master secret", &session_hash)
}

fn prf_ms_inner(pms: &[u8], label: &[u8], seed: &[u8]) -> [u8; 48] {
    let mut label_start_seed = label.to_vec();
    label_start_seed.extend_from_slice(seed);

    phash(pms.to_vec(), &label_start_seed, 2)[..48]
        .try_into()
        .unwrap()
}

pub(crate) fn prf_keys(
    ms: [u8; 48],
    client_random: [u8; 32],
    server_random: [u8; 32],
) -> [Vec<u8>; 4] {
    let mut label_start_seed = b"key expansion".to_vec();
    label_start_seed.extend_from_slice(&server_random);
    label_start_seed.extend_from_slice(&client_random);

    let mut session_keys = phash(ms.to_vec(), &label_start_seed, 2)[..40].to_vec();

    let server_iv = session_keys.split_off(36);
    let client_iv = session_keys.split_off(32);
    let server_write_key = session_keys.split_off(16);
    let client_write_key = session_keys;

    [client_write_key, server_write_key, client_iv, server_iv]
}

pub(crate) fn prf_cf_vd(ms: [u8; 48], hanshake_hash: [u8; 32]) -> Vec<u8> {
    let mut label_start_seed = b"client finished".to_vec();
    label_start_seed.extend_from_slice(&hanshake_hash);

    phash(ms.to_vec(), &label_start_seed, 1)[..12].to_vec()
}

pub(crate) fn prf_sf_vd(ms: [u8; 48], hanshake_hash: [u8; 32]) -> Vec<u8> {
    let mut label_start_seed = b"server finished".to_vec();
    label_start_seed.extend_from_slice(&hanshake_hash);

    phash(ms.to_vec(), &label_start_seed, 1)[..12].to_vec()
}

pub(crate) fn phash(key: Vec<u8>, seed: &[u8], iterations: usize) -> Vec<u8> {
    // A() is defined as:
    //
    // A(0) = seed
    // A(i) = HMAC_hash(secret, A(i-1))
    let mut a_cache: Vec<_> = Vec::with_capacity(iterations + 1);
    a_cache.push(seed.to_vec());

    for i in 0..iterations {
        let a_i = hmac_sha256(key.clone(), &a_cache[i]);
        a_cache.push(a_i.to_vec());
    }

    // HMAC_hash(secret, A(i) + seed)
    let mut output: Vec<_> = Vec::with_capacity(iterations * 32);
    for i in 0..iterations {
        let mut a_i_seed = a_cache[i + 1].clone();
        a_i_seed.extend_from_slice(seed);

        let hash = hmac_sha256(key.clone(), &a_i_seed);
        output.extend_from_slice(&hash);
    }

    output
}

/// Cleartext reference for [`KeySchedule13`](crate::KeySchedule13), built on
/// RustCrypto `hmac`/`sha2` to stay independent of the helpers above.
pub(crate) mod tls13 {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256};

    /// All node values from `handshake_secret` down to the application
    /// traffic keys.
    pub(crate) struct KeySchedule13Values {
        pub(crate) c_hs: [u8; 32],
        pub(crate) s_hs: [u8; 32],
        pub(crate) derived: [u8; 32],
        pub(crate) master: [u8; 32],
        pub(crate) c_ap: [u8; 32],
        pub(crate) s_ap: [u8; 32],
        pub(crate) client_write_key: [u8; 16],
        pub(crate) server_write_key: [u8; 16],
        pub(crate) client_iv: [u8; 12],
        pub(crate) server_iv: [u8; 12],
    }

    /// Evaluates the key schedule from `handshake_secret` and the two
    /// transcript hashes.
    pub(crate) fn key_schedule13(hs: [u8; 32], h2: [u8; 32], h3: [u8; 32]) -> KeySchedule13Values {
        let empty_hash: [u8; 32] = Sha256::digest([]).into();

        let c_hs = hkdf_expand_label(&hs, b"c hs traffic", &h2, 32);
        let s_hs = hkdf_expand_label(&hs, b"s hs traffic", &h2, 32);
        let derived = hkdf_expand_label(&hs, b"derived", &empty_hash, 32);

        // MS = HKDF-Extract(salt = derived, ikm = 0^32).
        let master = hmac(&derived, &[0_u8; 32]).to_vec();

        let c_ap = hkdf_expand_label(&master, b"c ap traffic", &h3, 32);
        let s_ap = hkdf_expand_label(&master, b"s ap traffic", &h3, 32);

        let client_write_key = hkdf_expand_label(&c_ap, b"key", &[], 16);
        let client_iv = hkdf_expand_label(&c_ap, b"iv", &[], 12);
        let server_write_key = hkdf_expand_label(&s_ap, b"key", &[], 16);
        let server_iv = hkdf_expand_label(&s_ap, b"iv", &[], 12);

        KeySchedule13Values {
            c_hs: c_hs.try_into().unwrap(),
            s_hs: s_hs.try_into().unwrap(),
            derived: derived.try_into().unwrap(),
            master: master.try_into().unwrap(),
            c_ap: c_ap.try_into().unwrap(),
            s_ap: s_ap.try_into().unwrap(),
            client_write_key: client_write_key.try_into().unwrap(),
            server_write_key: server_write_key.try_into().unwrap(),
            client_iv: client_iv.try_into().unwrap(),
            server_iv: server_iv.try_into().unwrap(),
        }
    }

    /// `HKDF-Expand-Label` (RFC 8446) for `len <= 32`: a single HMAC block
    /// `HMAC(secret, HkdfLabel || 0x01)` truncated to `len`.
    pub(crate) fn hkdf_expand_label(
        secret: &[u8],
        label: &[u8],
        ctx: &[u8],
        len: usize,
    ) -> Vec<u8> {
        assert!(len <= 32);

        let mut msg = (len as u16).to_be_bytes().to_vec();
        msg.push((b"tls13 ".len() + label.len()) as u8);
        msg.extend_from_slice(b"tls13 ");
        msg.extend_from_slice(label);
        msg.push(ctx.len() as u8);
        msg.extend_from_slice(ctx);
        msg.push(0x01);

        hmac(secret, &msg)[..len].to_vec()
    }

    fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac accepts any key length");
        mac.update(msg);
        mac.finalize().into_bytes().into()
    }
}

pub(crate) fn hmac_sha256(key: Vec<u8>, msg: &[u8]) -> [u8; 32] {
    let outer_partial = compute_outer_partial(key.clone());
    let inner_local = compute_inner_local(key, msg);

    let hmac = sha256(outer_partial, 64, &state_to_bytes(inner_local));
    state_to_bytes(hmac)
}

pub(crate) fn compute_outer_partial(mut key: Vec<u8>) -> [u32; 8] {
    assert!(key.len() <= 64);

    key.resize(64, 0_u8);
    let key_padded: [u8; 64] = key
        .into_iter()
        .map(|b| b ^ 0x5c)
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();

    compress_256(SHA256_IV, &key_padded)
}

pub(crate) fn compute_inner_local(mut key: Vec<u8>, msg: &[u8]) -> [u32; 8] {
    assert!(key.len() <= 64);

    key.resize(64, 0_u8);
    let key_padded: [u8; 64] = key
        .into_iter()
        .map(|b| b ^ 0x36)
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();

    let state = compress_256(SHA256_IV, &key_padded);
    sha256(state, 64, msg)
}

pub(crate) fn compress_256(mut state: [u32; 8], msg: &[u8]) -> [u32; 8] {
    use sha2::{
        block_api::compress256,
        digest::{
            array::Array,
            block_buffer::{BlockBuffer, Eager},
            consts::U64,
        },
    };

    let mut buffer = BlockBuffer::<U64, Eager>::default();
    buffer.digest_blocks(msg, |b| {
        compress256(&mut state, Array::cast_slice_to_core(b))
    });
    state
}

// Borrowed from Rustls for testing
// https://github.com/rustls/rustls/blob/main/rustls/src/tls12/prf.rs
mod ring_prf {
    use ring::{hmac, hmac::HMAC_SHA256};

    fn concat_sign(key: &hmac::Key, a: &[u8], b: &[u8]) -> hmac::Tag {
        let mut ctx = hmac::Context::with_key(key);
        ctx.update(a);
        ctx.update(b);
        ctx.sign()
    }

    fn p(out: &mut [u8], secret: &[u8], seed: &[u8]) {
        let hmac_key = hmac::Key::new(HMAC_SHA256, secret);

        // A(1)
        let mut current_a = hmac::sign(&hmac_key, seed);
        let chunk_size = HMAC_SHA256.digest_algorithm().output_len();
        for chunk in out.chunks_mut(chunk_size) {
            // P_hash[i] = HMAC_hash(secret, A(i) + seed)
            let p_term = concat_sign(&hmac_key, current_a.as_ref(), seed);
            chunk.copy_from_slice(&p_term.as_ref()[..chunk.len()]);

            // A(i+1) = HMAC_hash(secret, A(i))
            current_a = hmac::sign(&hmac_key, current_a.as_ref());
        }
    }

    fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut ret = Vec::new();
        ret.extend_from_slice(a);
        ret.extend_from_slice(b);
        ret
    }

    pub(crate) fn prf(out: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
        let joined_seed = concat(label, seed);
        p(out, secret, &joined_seed);
    }
}

#[test]
fn test_prf_reference_ms() {
    use ring_prf::prf as prf_ref;

    let mut rng = StdRng::from_seed([1; 32]);

    let pms: [u8; 32] = rng.random();
    let label: &[u8] = b"master secret";
    let client_random: [u8; 32] = rng.random();
    let server_random: [u8; 32] = rng.random();
    let mut seed = Vec::from(client_random);
    seed.extend_from_slice(&server_random);

    let ms = prf_ms(pms, client_random, server_random);

    let mut expected_ms: [u8; 48] = [0; 48];
    prf_ref(&mut expected_ms, &pms, label, &seed);

    assert_eq!(ms, expected_ms);
}

#[test]
fn test_prf_reference_ems_ms() {
    use ring_prf::prf as prf_ref;

    let mut rng = StdRng::from_seed([5; 32]);

    let pms: [u8; 32] = rng.random();
    let session_hash: [u8; 32] = rng.random();

    let ms = prf_ems_ms(pms, session_hash);

    let mut expected_ms: [u8; 48] = [0; 48];
    prf_ref(
        &mut expected_ms,
        &pms,
        b"extended master secret",
        &session_hash,
    );

    assert_eq!(ms, expected_ms);
}

#[test]
fn test_prf_reference_ke() {
    use ring_prf::prf as prf_ref;

    let mut rng = StdRng::from_seed([2; 32]);

    let ms: [u8; 48] = rng.random();
    let label: &[u8] = b"key expansion";
    let client_random: [u8; 32] = rng.random();
    let server_random: [u8; 32] = rng.random();
    let mut seed = Vec::from(server_random);
    seed.extend_from_slice(&client_random);

    let keys = prf_keys(ms, client_random, server_random);
    let keys: Vec<u8> = keys.into_iter().flatten().collect();

    let mut expected_keys: [u8; 40] = [0; 40];
    prf_ref(&mut expected_keys, &ms, label, &seed);

    assert_eq!(keys, expected_keys);
}

#[test]
fn test_prf_reference_cf() {
    use ring_prf::prf as prf_ref;

    let mut rng = StdRng::from_seed([3; 32]);

    let ms: [u8; 48] = rng.random();
    let label: &[u8] = b"client finished";
    let handshake_hash: [u8; 32] = rng.random();

    let cf_vd = prf_cf_vd(ms, handshake_hash);

    let mut expected_cf_vd: [u8; 12] = [0; 12];
    prf_ref(&mut expected_cf_vd, &ms, label, &handshake_hash);

    assert_eq!(cf_vd, expected_cf_vd);
}

#[test]
fn test_prf_reference_sf() {
    use ring_prf::prf as prf_ref;

    let mut rng = StdRng::from_seed([4; 32]);

    let ms: [u8; 48] = rng.random();
    let label: &[u8] = b"server finished";
    let handshake_hash: [u8; 32] = rng.random();

    let sf_vd = prf_sf_vd(ms, handshake_hash);

    let mut expected_sf_vd: [u8; 12] = [0; 12];
    prf_ref(&mut expected_sf_vd, &ms, label, &handshake_hash);

    assert_eq!(sf_vd, expected_sf_vd);
}
