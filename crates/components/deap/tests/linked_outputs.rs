//! Tests that DEAP surfaces the garbling VM's explicit-output invariants.
//!
//! The garbling VM requires an explicitly allocated output to be consumed as
//! an input before its producer is submitted, and refuses to decode one. DEAP
//! does not re-implement these checks: it forwards the call to the MPC VM and
//! surfaces its error. These tests pin that, and that a rejected call leaves
//! both VMs consistent so the supported order still completes.

use mpz_circuits::AES128;
use mpz_common::context::test_st_context;
use mpz_core::Block;
use mpz_garble::protocol::semihonest::{Evaluator, Garbler};
use mpz_ideal_vm::IdealVm;
use mpz_ot::ideal::cot::{IdealCOTReceiver, IdealCOTSender, ideal_cot};
use mpz_vm_core::{
    Call,
    memory::{Array, binary::U8, correlated::Delta},
    prelude::*,
};
use tlsn_deap::{Deap, Role};

type LeaderVm = Deap<Garbler<IdealCOTSender>, IdealVm>;
type FollowerVm = Deap<Evaluator<IdealCOTReceiver>, IdealVm>;

fn pair() -> (
    LeaderVm,
    FollowerVm,
    mpz_common::Context,
    mpz_common::Context,
) {
    let (ctx_a, ctx_b) = test_st_context(8);

    let delta = Delta::new(Block::new([7u8; 16]));
    let (cot_send, cot_recv) = ideal_cot(delta.into_inner());

    let leader = Deap::new(
        Role::Leader,
        Garbler::new(cot_send, [0u8; 16], delta),
        IdealVm::new(),
    );
    let follower = Deap::new(Role::Follower, Evaluator::new(cot_recv), IdealVm::new());

    (leader, follower, ctx_a, ctx_b)
}

#[tokio::test]
async fn deap_surfaces_garbling_output_invariants() {
    let (mut leader, mut follower, mut ctx_a, mut ctx_b) = pair();

    let (ct_leader, ct_follower) = futures::join!(
        async {
            let key: Array<U8, 16> = leader.alloc().unwrap();
            let msg: Array<U8, 16> = leader.alloc().unwrap();
            let boundary: Array<U8, 16> = leader.alloc_output().unwrap();

            leader.mark_private(key).unwrap();
            leader.mark_blind(msg).unwrap();
            leader.assign(key, [42u8; 16]).unwrap();
            leader.commit(key).unwrap();
            leader.commit(msg).unwrap();

            let producer = || {
                Call::builder(AES128.clone())
                    .arg(key)
                    .arg(msg)
                    .build()
                    .unwrap()
            };

            // Producing an output which was not consumed first is rejected by
            // the garbling VM. DEAP forwards the call and surfaces the error
            // rather than accepting it on the ZK VM only.
            let err = leader.call_into(producer(), boundary).unwrap_err();
            assert!(err.to_string().contains("not pending"), "{err}");

            // Explicitly allocated outputs are not decodable.
            let err = leader.decode(boundary).unwrap_err();
            assert!(err.to_string().contains("cannot be decoded"), "{err}");

            // The supported order: consume the output before producing it.
            let ct: Array<U8, 16> = leader
                .call(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(boundary)
                        .build()
                        .unwrap(),
                )
                .unwrap();
            leader.call_into(producer(), boundary).unwrap();

            let ct = leader.decode(ct).unwrap();

            // Linked outputs must be preprocessed before execution.
            leader.preprocess(&mut ctx_a).await.unwrap();
            leader.flush(&mut ctx_a).await.unwrap();
            leader.execute(&mut ctx_a).await.unwrap();
            leader.flush(&mut ctx_a).await.unwrap();
            leader.finalize(&mut ctx_a).await.unwrap();

            ct.await.unwrap()
        },
        async {
            let key: Array<U8, 16> = follower.alloc().unwrap();
            let msg: Array<U8, 16> = follower.alloc().unwrap();
            let boundary: Array<U8, 16> = follower.alloc_output().unwrap();

            follower.mark_blind(key).unwrap();
            follower.mark_private(msg).unwrap();
            follower.assign(msg, [69u8; 16]).unwrap();
            follower.commit(key).unwrap();
            follower.commit(msg).unwrap();

            let producer = || {
                Call::builder(AES128.clone())
                    .arg(key)
                    .arg(msg)
                    .build()
                    .unwrap()
            };

            let err = follower.call_into(producer(), boundary).unwrap_err();
            assert!(err.to_string().contains("not pending"), "{err}");

            let err = follower.decode(boundary).unwrap_err();
            assert!(err.to_string().contains("cannot be decoded"), "{err}");

            let ct: Array<U8, 16> = follower
                .call(
                    Call::builder(AES128.clone())
                        .arg(key)
                        .arg(boundary)
                        .build()
                        .unwrap(),
                )
                .unwrap();
            follower.call_into(producer(), boundary).unwrap();

            let ct = follower.decode(ct).unwrap();

            // Linked outputs must be preprocessed before execution.
            follower.preprocess(&mut ctx_b).await.unwrap();
            follower.flush(&mut ctx_b).await.unwrap();
            follower.execute(&mut ctx_b).await.unwrap();
            follower.flush(&mut ctx_b).await.unwrap();
            follower.finalize(&mut ctx_b).await.unwrap();

            ct.await.unwrap()
        }
    );

    // Both sides recovered from the rejected calls and agree on the result.
    assert_eq!(ct_leader, ct_follower);
}

#[tokio::test]
async fn deap_rejects_duplicate_producer() {
    let (mut leader, mut follower, _ctx_a, _ctx_b) = pair();

    let key: Array<U8, 16> = leader.alloc().unwrap();
    let msg: Array<U8, 16> = leader.alloc().unwrap();
    let boundary: Array<U8, 16> = leader.alloc_output().unwrap();

    leader.mark_private(key).unwrap();
    leader.mark_blind(msg).unwrap();

    let follower_key: Array<U8, 16> = follower.alloc().unwrap();
    let follower_msg: Array<U8, 16> = follower.alloc().unwrap();
    let follower_boundary: Array<U8, 16> = follower.alloc_output().unwrap();

    follower.mark_blind(follower_key).unwrap();
    follower.mark_private(follower_msg).unwrap();

    let aes = || {
        Call::builder(AES128.clone())
            .arg(key)
            .arg(boundary)
            .build()
            .unwrap()
    };

    // Consume the output so its producer is accepted.
    let _ct: Array<U8, 16> = leader.call(aes()).unwrap();

    let follower_aes = || {
        Call::builder(AES128.clone())
            .arg(follower_key)
            .arg(follower_boundary)
            .build()
            .unwrap()
    };
    let _ct: Array<U8, 16> = follower.call(follower_aes()).unwrap();

    let producer = || {
        Call::builder(AES128.clone())
            .arg(key)
            .arg(msg)
            .build()
            .unwrap()
    };
    leader.call_into(producer(), boundary).unwrap();

    let err = leader.call_into(producer(), boundary).unwrap_err();
    assert!(err.to_string().contains("already has a producer"), "{err}");

    let follower_producer = || {
        Call::builder(AES128.clone())
            .arg(follower_key)
            .arg(follower_msg)
            .build()
            .unwrap()
    };
    follower
        .call_into(follower_producer(), follower_boundary)
        .unwrap();

    let err = follower
        .call_into(follower_producer(), follower_boundary)
        .unwrap_err();
    assert!(err.to_string().contains("already has a producer"), "{err}");
}
