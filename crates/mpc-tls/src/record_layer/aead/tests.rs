use super::*;
use crate::{Role, record_layer::TagData};
use aes_gcm::{Aes128Gcm, KeyInit, aead::AeadInOut};
use mpz_common::Context;
use mpz_common::{Task, context::test_st_context};
use mpz_core::Block;
use mpz_ideal_vm::IdealVm;
use mpz_memory_core::binary::Binary;
use mpz_memory_core::binary::U8;
use mpz_share_conversion::ideal::ideal_share_convert;
use mpz_vm_core::{Vm, prelude::*};
use rand::{SeedableRng, rngs::StdRng};
use rstest::*;
use std::future::ready;
use tls_core::{
    cipher::{make_tls12_aad, make_tls13_aad},
    msgs::enums::{ContentType, ProtocolVersion},
};

static SHORT_MSG: &[u8] = b"hello world";
static LONG_MSG: &[u8] = b"this message exceeds one block in length";

#[derive(Clone, Copy)]
struct Vars {
    key: Array<U8, 16>,
    iv: Array<U8, 4>,
}

#[rstest]
#[case::short(SHORT_MSG, 1)]
#[case::long(LONG_MSG, 1)]
#[case::short_multiple(SHORT_MSG, 3)]
#[case::long_multiple(LONG_MSG, 3)]
#[tokio::test]
async fn test_aes_gcm_encrypt(#[case] msg: &[u8], #[case] count: usize) {
    let (mut ctx_0, mut ctx_1) = test_st_context(8);

    let key = [42u8; 16];
    let iv = [0u8; 4];

    let ((mut vm_0, vars_0), (mut vm_1, vars_1)) = create_vm(key, iv);
    let (mut leader, mut follower) = create_pair(vars_0, vars_1);

    leader.alloc(&mut vm_0, count, 256).unwrap();
    follower.alloc(&mut vm_1, count, 256).unwrap();

    run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;

    tokio::try_join!(leader.setup(&mut ctx_0), follower.setup(&mut ctx_1)).unwrap();

    for i in 0u64..count as u64 {
        let explicit_nonce = i.to_be_bytes().to_vec();
        let (msg_0, ct_0) = leader
            .apply_keystream(&mut vm_0, explicit_nonce.clone(), msg.len())
            .unwrap();
        let (msg_1, ct_1) = follower
            .apply_keystream(&mut vm_1, explicit_nonce.clone(), msg.len())
            .unwrap();

        vm_0.assign(msg_0, msg.to_vec()).unwrap();
        vm_0.commit(msg_0).unwrap();

        vm_1.commit(msg_1).unwrap();

        let ct_0 = vm_0.decode(ct_0).unwrap();
        let ct_1 = vm_1.decode(ct_1).unwrap();

        run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;

        let ct_0 = ct_0.await.unwrap();
        let ct_1 = ct_1.await.unwrap();

        let (expected, _) = expected(&key, &iv, &explicit_nonce, msg, &[]);
        assert_eq!(ct_0, expected);
        assert_eq!(ct_1, expected);
    }
}

#[rstest]
#[case::short(SHORT_MSG, 1)]
#[case::long(LONG_MSG, 1)]
#[case::short_multiple(SHORT_MSG, 3)]
#[case::long_multiple(LONG_MSG, 3)]
#[tokio::test]
async fn test_aes_gcm_decrypt(#[case] msg: &[u8], #[case] count: usize) {
    let (mut ctx_0, mut ctx_1) = test_st_context(8);

    let key = [42u8; 16];
    let iv = [0u8; 4];

    let ((mut vm_0, vars_0), (mut vm_1, vars_1)) = create_vm(key, iv);
    let (mut leader, mut follower) = create_pair(vars_0, vars_1);

    leader.alloc(&mut vm_0, count, 256).unwrap();
    follower.alloc(&mut vm_1, count, 256).unwrap();

    run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;

    tokio::try_join!(leader.setup(&mut ctx_0), follower.setup(&mut ctx_1)).unwrap();

    for i in 0u64..count as u64 {
        let explicit_nonce = i.to_be_bytes().to_vec();
        let (ct, _) = expected(&key, &iv, &explicit_nonce, msg, &[]);

        let (ct_0, msg_0) = leader
            .apply_keystream(&mut vm_0, explicit_nonce.clone(), ct.len())
            .unwrap();
        let (ct_1, msg_1) = follower
            .apply_keystream(&mut vm_1, explicit_nonce.clone(), ct.len())
            .unwrap();

        vm_0.assign(ct_0, ct.clone()).unwrap();
        vm_0.commit(ct_0).unwrap();

        vm_1.commit(ct_1).unwrap();

        let msg_0 = vm_0.decode(msg_0).unwrap();
        let msg_1 = vm_1.decode(msg_1).unwrap();

        run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;

        let msg_0 = msg_0.await.unwrap();
        let msg_1 = msg_1.await.unwrap();

        assert_eq!(&msg_0, msg);
        assert_eq!(&msg_1, msg);
    }
}

/// Computes the AES-GCM tag through the record path with GHASH
/// preprocessing sized to the exact record length.
///
/// `MpcAesGcm::alloc` derives the GHASH exponent count from the record
/// length via `powers_for_len`. `compute_tags` assembles the GHASH input
/// with `build_ghash_data` (one AAD block plus one length block), so the
/// lengths below are chosen where that input exactly or nearly fills the
/// derived bound, and the combined tag is compared against the reference
/// implementation.
#[tokio::test]
async fn test_aes_gcm_tag_at_tight_ghash_bound() {
    // Lengths where the GHASH input (`ceil(len/16) + 2` blocks) exactly or
    // nearly fills `powers_for_len(len)`.
    for len in [16usize, 32, 33, 48] {
        let (mut ctx_0, mut ctx_1) = test_st_context(8);

        let key = [42u8; 16];
        let iv = [0u8; 4];

        let ((mut vm_0, vars_0), (mut vm_1, vars_1)) = create_vm(key, iv);
        let (mut leader, mut follower) = create_pair(vars_0, vars_1);

        // Allocate with the record length so `powers_for_len(len)` is
        // minimal.
        leader.alloc(&mut vm_0, 1, len).unwrap();
        follower.alloc(&mut vm_1, 1, len).unwrap();

        run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;
        tokio::try_join!(leader.setup(&mut ctx_0), follower.setup(&mut ctx_1)).unwrap();

        let msg = vec![7u8; len];
        let explicit_nonce = 0u64.to_be_bytes().to_vec();

        let (msg_0, ct_0) = leader
            .apply_keystream(&mut vm_0, explicit_nonce.clone(), len)
            .unwrap();
        let (msg_1, ct_1) = follower
            .apply_keystream(&mut vm_1, explicit_nonce.clone(), len)
            .unwrap();

        vm_0.assign(msg_0, msg.clone()).unwrap();
        vm_0.commit(msg_0).unwrap();
        vm_1.commit(msg_1).unwrap();

        let ct_0 = vm_0.decode(ct_0).unwrap();
        let ct_1 = vm_1.decode(ct_1).unwrap();

        run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;

        let ct = ct_0.await.unwrap();
        assert_eq!(ct, ct_1.await.unwrap());

        // A real TLS record AAD is 13 bytes, i.e. one padded block.
        let aad = make_tls12_aad(
            0,
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_3,
            len,
        )
        .to_vec();
        let data = vec![TagData {
            nonce_public: explicit_nonce.clone(),
            aad: aad.clone(),
        }];

        let leader_tags = leader
            .compute_tags(
                &mut vm_0,
                vec![ready(Ok::<_, AeadError>(ct.clone()))],
                data.clone(),
            )
            .unwrap();
        let follower_tags = follower
            .compute_tags(&mut vm_1, vec![ready(Ok::<_, AeadError>(ct.clone()))], data)
            .unwrap();

        // The shared j0 depends on VM operations scheduled by
        // `compute_tags`, so execute the VM before driving the tag tasks.
        // `IdealVm` executes locally, so no interleaving is required.
        let (leader_tags, _) = tokio::join!(
            async {
                vm_0.execute_all(&mut ctx_0).await.unwrap();
                leader_tags.run(&mut ctx_0).await.unwrap()
            },
            async {
                vm_1.execute_all(&mut ctx_1).await.unwrap();
                follower_tags.run(&mut ctx_1).await.unwrap()
            }
        );
        let tags = leader_tags.expect("leader should receive the combined tag");

        let (_expected_ct, expected_tag) = expected(&key, &iv, &explicit_nonce, &msg, &aad);
        assert_eq!(tags[0], expected_tag, "tag mismatch for len {len}");
    }
}

/// A ciphertext that needs one more block than the configured bound admits
/// is rejected with an error rather than folded into a wrong tag share.
#[tokio::test]
async fn test_aes_gcm_tag_rejects_ciphertext_over_ghash_bound() {
    // `powers_for_len(32) == 4`, i.e. two ciphertext blocks plus the AAD
    // and length blocks. A 33-byte ciphertext needs three ciphertext
    // blocks (five total), so it must be rejected.
    let len = 32usize;

    let (mut ctx_0, mut ctx_1) = test_st_context(8);

    let key = [42u8; 16];
    let iv = [0u8; 4];

    let ((mut vm_0, vars_0), (mut vm_1, vars_1)) = create_vm(key, iv);
    let (mut leader, mut follower) = create_pair(vars_0, vars_1);

    leader.alloc(&mut vm_0, 1, len).unwrap();
    follower.alloc(&mut vm_1, 1, len).unwrap();

    run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;
    tokio::try_join!(leader.setup(&mut ctx_0), follower.setup(&mut ctx_1)).unwrap();

    let explicit_nonce = 0u64.to_be_bytes().to_vec();
    let aad = make_tls12_aad(
        0,
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_3,
        len + 1,
    )
    .to_vec();
    let data = vec![TagData {
        nonce_public: explicit_nonce.clone(),
        aad,
    }];

    let over_limit = vec![0u8; len + 1];
    let leader_tags = leader
        .compute_tags(
            &mut vm_0,
            vec![ready(Ok::<_, AeadError>(over_limit.clone()))],
            data.clone(),
        )
        .unwrap();
    let follower_tags = follower
        .compute_tags(&mut vm_1, vec![ready(Ok::<_, AeadError>(over_limit))], data)
        .unwrap();

    let (leader_res, follower_res) = tokio::join!(
        async {
            vm_0.execute_all(&mut ctx_0).await.unwrap();
            leader_tags.run(&mut ctx_0).await
        },
        async {
            vm_1.execute_all(&mut ctx_1).await.unwrap();
            follower_tags.run(&mut ctx_1).await
        }
    );

    assert!(
        leader_res.is_err(),
        "over-limit ciphertext must be rejected"
    );
    assert!(
        follower_res.is_err(),
        "over-limit ciphertext must be rejected"
    );
}

#[derive(Clone, Copy)]
struct Vars13 {
    key: Array<U8, 16>,
    iv: Array<U8, 12>,
}

fn create_vm13(
    key: [u8; 16],
    iv: [u8; 12],
) -> ((impl Vm<Binary>, Vars13), (impl Vm<Binary>, Vars13)) {
    let mut vm_0 = IdealVm::new();
    let mut vm_1 = IdealVm::new();

    let key_ref_0 = vm_0.alloc::<Array<U8, 16>>().unwrap();
    vm_0.mark_public(key_ref_0).unwrap();
    vm_0.assign(key_ref_0, key).unwrap();
    vm_0.commit(key_ref_0).unwrap();

    let key_ref_1 = vm_1.alloc::<Array<U8, 16>>().unwrap();
    vm_1.mark_public(key_ref_1).unwrap();
    vm_1.assign(key_ref_1, key).unwrap();
    vm_1.commit(key_ref_1).unwrap();

    let iv_ref_0 = vm_0.alloc::<Array<U8, 12>>().unwrap();
    vm_0.mark_public(iv_ref_0).unwrap();
    vm_0.assign(iv_ref_0, iv).unwrap();
    vm_0.commit(iv_ref_0).unwrap();

    let iv_ref_1 = vm_1.alloc::<Array<U8, 12>>().unwrap();
    vm_1.mark_public(iv_ref_1).unwrap();
    vm_1.assign(iv_ref_1, iv).unwrap();
    vm_1.commit(iv_ref_1).unwrap();

    (
        (
            vm_0,
            Vars13 {
                key: key_ref_0,
                iv: iv_ref_0,
            },
        ),
        (
            vm_1,
            Vars13 {
                key: key_ref_1,
                iv: iv_ref_1,
            },
        ),
    )
}

fn create_pair13(vars_0: Vars13, vars_1: Vars13) -> (MpcAesGcm, MpcAesGcm) {
    let mut rng = StdRng::seed_from_u64(0);
    let (c_0, c_1) = ideal_share_convert(Block::random(&mut rng));
    let mut leader = MpcAesGcm::new(c_0, Role::Leader);
    let mut follower = MpcAesGcm::new(c_1, Role::Follower);

    leader.set_key(vars_0.key);
    leader.set_iv13(vars_0.iv);

    follower.set_key(vars_1.key);
    follower.set_iv13(vars_1.iv);

    (leader, follower)
}

#[tokio::test]
async fn test_aes_gcm_encrypt_tls13() {
    let (mut ctx_0, mut ctx_1) = test_st_context(8);

    let key = [42u8; 16];
    let iv = [0x11u8; 12];
    let seq: u64 = 3;

    let ((mut vm_0, vars_0), (mut vm_1, vars_1)) = create_vm13(key, iv);
    let (mut leader, mut follower) = create_pair13(vars_0, vars_1);

    let len = 32usize;
    leader.alloc(&mut vm_0, 1, len).unwrap();
    follower.alloc(&mut vm_1, 1, len).unwrap();

    run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;
    tokio::try_join!(leader.setup(&mut ctx_0), follower.setup(&mut ctx_1)).unwrap();

    let mut seq_pad = vec![0u8; 4];
    seq_pad.extend_from_slice(&seq.to_be_bytes());

    let msg = vec![7u8; len];
    let (msg_0, ct_0) = leader
        .apply_keystream(&mut vm_0, seq_pad.clone(), len)
        .unwrap();
    let (msg_1, ct_1) = follower
        .apply_keystream(&mut vm_1, seq_pad.clone(), len)
        .unwrap();

    vm_0.assign(msg_0, msg.clone()).unwrap();
    vm_0.commit(msg_0).unwrap();
    vm_1.commit(msg_1).unwrap();

    let ct_0 = vm_0.decode(ct_0).unwrap();
    let ct_1 = vm_1.decode(ct_1).unwrap();

    run_vms(&mut vm_0, &mut ctx_0, &mut vm_1, &mut ctx_1).await;

    let ct = ct_0.await.unwrap();
    assert_eq!(ct, ct_1.await.unwrap());

    // A TLS 1.3 record authenticates the wire length, including the tag.
    let aad = make_tls13_aad(len + 16).to_vec();
    let data = vec![TagData {
        nonce_public: seq_pad.clone(),
        aad: aad.clone(),
    }];

    let leader_tags = leader
        .compute_tags(
            &mut vm_0,
            vec![ready(Ok::<_, AeadError>(ct.clone()))],
            data.clone(),
        )
        .unwrap();
    let follower_tags = follower
        .compute_tags(&mut vm_1, vec![ready(Ok::<_, AeadError>(ct.clone()))], data)
        .unwrap();

    let (leader_tags, _) = tokio::join!(
        async {
            vm_0.execute_all(&mut ctx_0).await.unwrap();
            leader_tags.run(&mut ctx_0).await.unwrap()
        },
        async {
            vm_1.execute_all(&mut ctx_1).await.unwrap();
            follower_tags.run(&mut ctx_1).await.unwrap()
        }
    );
    let tags = leader_tags.expect("leader should receive the combined tag");

    let mut nonce = iv;
    for (nonce, pad) in nonce.iter_mut().zip(&seq_pad) {
        *nonce ^= pad;
    }
    let mut expected_ct = msg.clone();
    let expected_tag = Aes128Gcm::new(&key.into())
        .encrypt_inout_detached(&nonce.into(), &aad, expected_ct.as_mut_slice().into())
        .unwrap();

    assert_eq!(ct, expected_ct);
    assert_eq!(tags[0], expected_tag.to_vec());
}

fn create_vm(key: [u8; 16], iv: [u8; 4]) -> ((impl Vm<Binary>, Vars), (impl Vm<Binary>, Vars)) {
    let mut vm_0 = IdealVm::new();
    let mut vm_1 = IdealVm::new();

    let key_ref_0 = vm_0.alloc::<Array<U8, 16>>().unwrap();
    vm_0.mark_public(key_ref_0).unwrap();
    vm_0.assign(key_ref_0, key).unwrap();
    vm_0.commit(key_ref_0).unwrap();

    let key_ref_1 = vm_1.alloc::<Array<U8, 16>>().unwrap();
    vm_1.mark_public(key_ref_1).unwrap();
    vm_1.assign(key_ref_1, key).unwrap();
    vm_1.commit(key_ref_1).unwrap();

    let iv_ref_0 = vm_0.alloc::<Array<U8, 4>>().unwrap();
    vm_0.mark_public(iv_ref_0).unwrap();
    vm_0.assign(iv_ref_0, iv).unwrap();
    vm_0.commit(iv_ref_0).unwrap();

    let iv_ref_1 = vm_1.alloc::<Array<U8, 4>>().unwrap();
    vm_1.mark_public(iv_ref_1).unwrap();
    vm_1.assign(iv_ref_1, iv).unwrap();
    vm_1.commit(iv_ref_1).unwrap();

    (
        (
            vm_0,
            Vars {
                key: key_ref_0,
                iv: iv_ref_0,
            },
        ),
        (
            vm_1,
            Vars {
                key: key_ref_1,
                iv: iv_ref_1,
            },
        ),
    )
}

fn create_pair(vars_0: Vars, vars_1: Vars) -> (MpcAesGcm, MpcAesGcm) {
    let mut rng = StdRng::seed_from_u64(0);
    let (c_0, c_1) = ideal_share_convert(Block::random(&mut rng));
    let mut leader = MpcAesGcm::new(c_0, Role::Leader);
    let mut follower = MpcAesGcm::new(c_1, Role::Follower);

    leader.set_key(vars_0.key);
    leader.set_iv(vars_0.iv);

    follower.set_key(vars_1.key);
    follower.set_iv(vars_1.iv);

    (leader, follower)
}

async fn run_vms(
    vm_0: &mut (dyn Vm<Binary> + Send),
    ctx_0: &mut Context,
    vm_1: &mut (dyn Vm<Binary> + Send),
    ctx_1: &mut Context,
) {
    tokio::join!(
        async {
            vm_0.execute_all(ctx_0).await.unwrap();
        },
        async {
            vm_1.execute_all(ctx_1).await.unwrap();
        }
    );
}

fn expected(
    key: &[u8],
    iv: &[u8],
    explicit_nonce: &[u8],
    msg: &[u8],
    aad: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let key: [u8; 16] = key.try_into().unwrap();
    let aes = Aes128Gcm::new(&key.into());

    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(iv);
    nonce[4..].copy_from_slice(explicit_nonce);

    let mut payload = msg.to_vec();
    let tag = aes
        .encrypt_inout_detached(&nonce.into(), aad, payload.as_mut_slice().into())
        .unwrap();

    (payload, tag.to_vec())
}
