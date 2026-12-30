//! The AES-128 block cipher.

mod core;
mod error;
mod tls12;
mod tls13;

pub use core::Aes128;
pub use error::AesError;
pub use tls12::{Aes128Tls12, ExplicitNonce};
pub use tls13::{Aes128Tls13, SeqPad};
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cipher, NonceInput};
    use mpz_common::context::test_st_context;
    use mpz_ideal_vm::IdealVm;
    use mpz_memory_core::{
        Array, MemoryExt, Vector, ViewExt,
        binary::{Binary, U8},
    };
    use mpz_vm_core::{Execute, Vm};

    #[tokio::test]
    async fn test_aes_ctr() {
        let key = [42_u8; 16];
        let iv = [3_u8; 4];
        let nonce = [5_u8; 8];
        let start_counter = 3u32;

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let mut aes_gen = setup_ctr(key, iv, &mut gen_vm);
        let mut aes_ev = setup_ctr(key, iv, &mut ev);

        let msg = vec![42u8; 128];

        let keystream_gen = aes_gen.alloc_keystream(&mut gen_vm, msg.len()).unwrap();
        let keystream_ev = aes_ev.alloc_keystream(&mut ev, msg.len()).unwrap();

        let msg_ref_gen: Vector<U8> = gen_vm.alloc_vec(msg.len()).unwrap();
        gen_vm.mark_public(msg_ref_gen).unwrap();
        gen_vm.assign(msg_ref_gen, msg.clone()).unwrap();
        gen_vm.commit(msg_ref_gen).unwrap();

        let msg_ref_ev: Vector<U8> = ev.alloc_vec(msg.len()).unwrap();
        ev.mark_public(msg_ref_ev).unwrap();
        ev.assign(msg_ref_ev, msg.clone()).unwrap();
        ev.commit(msg_ref_ev).unwrap();

        let mut ctr = start_counter..;
        keystream_gen
            .assign(&mut gen_vm, nonce, move || {
                ctr.next().unwrap().to_be_bytes()
            })
            .unwrap();
        let mut ctr = start_counter..;
        keystream_ev
            .assign(&mut ev, nonce, move || ctr.next().unwrap().to_be_bytes())
            .unwrap();

        let cipher_out_gen = keystream_gen.apply(&mut gen_vm, msg_ref_gen).unwrap();
        let cipher_out_ev = keystream_ev.apply(&mut ev, msg_ref_ev).unwrap();

        let (ct_gen, ct_ev) = tokio::try_join!(
            async {
                let out = gen_vm.decode(cipher_out_gen).unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                out.await
            },
            async {
                let out = ev.decode(cipher_out_ev).unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                out.await
            }
        )
        .unwrap();

        assert_eq!(ct_gen, ct_ev);

        let expected = aes_apply_keystream(key, iv, nonce, start_counter as usize, msg);
        assert_eq!(ct_gen, expected);
    }

    #[tokio::test]
    async fn test_aes_ecb() {
        let key = [1_u8; 16];
        let input = [5_u8; 16];

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let mut aes_gen = setup_block(key, &mut gen_vm);
        let mut aes_ev = setup_block(key, &mut ev);

        let block_ref_gen: Array<U8, 16> = gen_vm.alloc().unwrap();
        gen_vm.mark_public(block_ref_gen).unwrap();
        gen_vm.assign(block_ref_gen, input).unwrap();
        gen_vm.commit(block_ref_gen).unwrap();

        let block_ref_ev: Array<U8, 16> = ev.alloc().unwrap();
        ev.mark_public(block_ref_ev).unwrap();
        ev.assign(block_ref_ev, input).unwrap();
        ev.commit(block_ref_ev).unwrap();

        let block_gen = aes_gen.alloc_block(&mut gen_vm, block_ref_gen).unwrap();
        let block_ev = aes_ev.alloc_block(&mut ev, block_ref_ev).unwrap();

        let (ciphertext_gen, ciphetext_ev) = tokio::try_join!(
            async {
                let out = gen_vm.decode(block_gen).unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                out.await
            },
            async {
                let out = ev.decode(block_ev).unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                out.await
            }
        )
        .unwrap();

        assert_eq!(ciphertext_gen, ciphetext_ev);

        let expected = aes128(key, input);
        assert_eq!(ciphertext_gen, expected);
    }

    #[tokio::test]
    async fn test_aes_ctr_tls13() {
        let key = [42_u8; 16];
        let iv12 = [7_u8; 12];
        let seq = 5u64;
        let start_counter = 2u32;

        let seq_pad = tls13_seq_pad(seq);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let mut aes_gen = setup_ctr_tls13(key, iv12, &mut gen_vm);
        let mut aes_ev = setup_ctr_tls13(key, iv12, &mut ev);

        let msg = vec![42u8; 128];

        let keystream_gen = aes_gen.alloc_keystream(&mut gen_vm, msg.len()).unwrap();
        let keystream_ev = aes_ev.alloc_keystream(&mut ev, msg.len()).unwrap();

        let msg_ref_gen: Vector<U8> = gen_vm.alloc_vec(msg.len()).unwrap();
        gen_vm.mark_public(msg_ref_gen).unwrap();
        gen_vm.assign(msg_ref_gen, msg.clone()).unwrap();
        gen_vm.commit(msg_ref_gen).unwrap();

        let msg_ref_ev: Vector<U8> = ev.alloc_vec(msg.len()).unwrap();
        ev.mark_public(msg_ref_ev).unwrap();
        ev.assign(msg_ref_ev, msg.clone()).unwrap();
        ev.commit(msg_ref_ev).unwrap();

        let mut ctr = start_counter..;
        keystream_gen
            .assign(&mut gen_vm, seq_pad, move || {
                ctr.next().unwrap().to_be_bytes()
            })
            .unwrap();
        let mut ctr = start_counter..;
        keystream_ev
            .assign(&mut ev, seq_pad, move || ctr.next().unwrap().to_be_bytes())
            .unwrap();

        let cipher_out_gen = keystream_gen.apply(&mut gen_vm, msg_ref_gen).unwrap();
        let cipher_out_ev = keystream_ev.apply(&mut ev, msg_ref_ev).unwrap();

        let (ct_gen, ct_ev) = tokio::try_join!(
            async {
                let out = gen_vm.decode(cipher_out_gen).unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                out.await
            },
            async {
                let out = ev.decode(cipher_out_ev).unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                out.await
            }
        )
        .unwrap();

        assert_eq!(ct_gen, ct_ev);

        let expected = aes_apply_keystream_tls13(key, iv12, seq_pad, start_counter as usize, msg);
        assert_eq!(ct_gen, expected);
    }

    #[tokio::test]
    async fn test_aes_j0_tls13() {
        let key = [9_u8; 16];
        let iv12 = [3_u8; 12];
        let seq = 7u64;

        let seq_pad = tls13_seq_pad(seq);

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let mut aes_gen = setup_ctr_tls13(key, iv12, &mut gen_vm);
        let mut aes_ev = setup_ctr_tls13(key, iv12, &mut ev);

        let block_gen = aes_gen.alloc_ctr_block(&mut gen_vm).unwrap();
        let block_ev = aes_ev.alloc_ctr_block(&mut ev).unwrap();

        // J0 for the tag uses counter = 1.
        let counter = 1u32.to_be_bytes();

        block_gen.nonce.assign(&mut gen_vm, seq_pad).unwrap();
        gen_vm.assign(block_gen.counter, counter).unwrap();
        gen_vm.commit(block_gen.counter).unwrap();

        block_ev.nonce.assign(&mut ev, seq_pad).unwrap();
        ev.assign(block_ev.counter, counter).unwrap();
        ev.commit(block_ev.counter).unwrap();

        let (j0_gen, j0_ev) = tokio::try_join!(
            async {
                let out = gen_vm.decode(block_gen.output).unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                out.await
            },
            async {
                let out = ev.decode(block_ev.output).unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                out.await
            }
        )
        .unwrap();

        assert_eq!(j0_gen, j0_ev);

        // Software J0 = AES_K(nonce || 0x00000001), nonce = iv12 XOR seq_pad.
        let mut j0_input = [0u8; 16];
        for i in 0..12 {
            j0_input[i] = iv12[i] ^ seq_pad[i];
        }
        j0_input[12..16].copy_from_slice(&counter);
        let expected = aes128(key, j0_input);
        assert_eq!(j0_gen, expected);
    }

    /// Known-answer test against AES-128-GCM "Test Case 3" (McGrew & Viega GCM
    /// spec, NIST proposed-modes appendix B).
    ///
    /// GCM's CTR keystream starts at counter 2, so the TLS 1.3 keystream with
    /// `start_counter = 2` and `nonce = IV` must turn `P` into `C`. We set
    /// `iv13 = IV XOR seq_pad` so the circuit recomputes `nonce = IV`.
    #[tokio::test]
    async fn test_aes_ctr_tls13_kat() {
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }

        let key: [u8; 16] = unhex("feffe9928665731c6d6a8f9467308308")
            .try_into()
            .unwrap();
        let gcm_iv: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
        let plaintext = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let ciphertext = unhex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        );
        let start_counter = 2u32;

        // Pick an arbitrary sequence number and derive iv13 so that
        // iv13 XOR seq_pad == gcm_iv (the published GCM nonce).
        let seq = 0x0102_0304_0506_0708u64;
        let seq_pad = tls13_seq_pad(seq);
        let mut iv13 = [0u8; 12];
        for i in 0..12 {
            iv13[i] = gcm_iv[i] ^ seq_pad[i];
        }

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let mut aes_gen = setup_ctr_tls13(key, iv13, &mut gen_vm);
        let mut aes_ev = setup_ctr_tls13(key, iv13, &mut ev);

        let keystream_gen = aes_gen
            .alloc_keystream(&mut gen_vm, plaintext.len())
            .unwrap();
        let keystream_ev = aes_ev.alloc_keystream(&mut ev, plaintext.len()).unwrap();

        let pt_ref_gen: Vector<U8> = gen_vm.alloc_vec(plaintext.len()).unwrap();
        gen_vm.mark_public(pt_ref_gen).unwrap();
        gen_vm.assign(pt_ref_gen, plaintext.clone()).unwrap();
        gen_vm.commit(pt_ref_gen).unwrap();

        let pt_ref_ev: Vector<U8> = ev.alloc_vec(plaintext.len()).unwrap();
        ev.mark_public(pt_ref_ev).unwrap();
        ev.assign(pt_ref_ev, plaintext.clone()).unwrap();
        ev.commit(pt_ref_ev).unwrap();

        let mut ctr = start_counter..;
        keystream_gen
            .assign(&mut gen_vm, seq_pad, move || {
                ctr.next().unwrap().to_be_bytes()
            })
            .unwrap();
        let mut ctr = start_counter..;
        keystream_ev
            .assign(&mut ev, seq_pad, move || ctr.next().unwrap().to_be_bytes())
            .unwrap();

        let ct_gen = keystream_gen.apply(&mut gen_vm, pt_ref_gen).unwrap();
        let ct_ev = keystream_ev.apply(&mut ev, pt_ref_ev).unwrap();

        let (out_gen, out_ev) = tokio::try_join!(
            async {
                let out = gen_vm.decode(ct_gen).unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                out.await
            },
            async {
                let out = ev.decode(ct_ev).unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                out.await
            }
        )
        .unwrap();

        assert_eq!(out_gen, out_ev);
        assert_eq!(out_gen, ciphertext);
    }

    fn setup_ctr_tls13(key: [u8; 16], iv: [u8; 12], vm: &mut dyn Vm<Binary>) -> Aes128Tls13 {
        let key_ref: Array<U8, 16> = vm.alloc().unwrap();
        vm.mark_public(key_ref).unwrap();
        vm.assign(key_ref, key).unwrap();
        vm.commit(key_ref).unwrap();

        let iv_ref: Array<U8, 12> = vm.alloc().unwrap();
        vm.mark_public(iv_ref).unwrap();
        vm.assign(iv_ref, iv).unwrap();
        vm.commit(iv_ref).unwrap();

        let mut aes = Aes128Tls13::default();

        aes.set_key(key_ref);
        aes.set_iv(iv_ref);

        aes
    }

    // Builds the TLS 1.3 sequence-number pad `0x00_00_00_00 || seq.to_be_bytes()`.
    fn tls13_seq_pad(seq: u64) -> [u8; 12] {
        let mut seq_pad = [0u8; 12];
        seq_pad[4..12].copy_from_slice(&seq.to_be_bytes());
        seq_pad
    }

    fn aes_apply_keystream_tls13(
        key: [u8; 16],
        iv: [u8; 12],
        seq_pad: [u8; 12],
        start_ctr: usize,
        msg: Vec<u8>,
    ) -> Vec<u8> {
        use ::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
        use aes::Aes128;
        use ctr::Ctr32BE;

        // TLS 1.3 AEAD nonce: write_iv XOR (0^4 || seq_be64). The 16-byte CTR
        // counter block is `nonce(12) || 0x00000000`; `try_seek` advances to
        // the requested block.
        let mut full_iv = [0u8; 16];
        for i in 0..12 {
            full_iv[i] = iv[i] ^ seq_pad[i];
        }

        let mut cipher = Ctr32BE::<Aes128>::new(&key.into(), &full_iv.into());
        let mut out = msg.clone();

        cipher
            .try_seek(start_ctr * 16)
            .expect("start counter is less than keystream length");
        cipher.apply_keystream(&mut out);

        out
    }

    fn setup_ctr(key: [u8; 16], iv: [u8; 4], vm: &mut dyn Vm<Binary>) -> Aes128Tls12 {
        let key_ref: Array<U8, 16> = vm.alloc().unwrap();
        vm.mark_public(key_ref).unwrap();
        vm.assign(key_ref, key).unwrap();
        vm.commit(key_ref).unwrap();

        let iv_ref: Array<U8, 4> = vm.alloc().unwrap();
        vm.mark_public(iv_ref).unwrap();
        vm.assign(iv_ref, iv).unwrap();
        vm.commit(iv_ref).unwrap();

        let mut aes = Aes128Tls12::default();

        aes.set_key(key_ref);
        aes.set_iv(iv_ref);

        aes
    }

    fn setup_block(key: [u8; 16], vm: &mut dyn Vm<Binary>) -> Aes128 {
        let key_ref: Array<U8, 16> = vm.alloc().unwrap();
        vm.mark_public(key_ref).unwrap();
        vm.assign(key_ref, key).unwrap();
        vm.commit(key_ref).unwrap();

        let mut aes = Aes128::default();
        aes.set_key(key_ref);

        aes
    }

    fn aes_apply_keystream(
        key: [u8; 16],
        iv: [u8; 4],
        explicit_nonce: [u8; 8],
        start_ctr: usize,
        msg: Vec<u8>,
    ) -> Vec<u8> {
        use ::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
        use aes::Aes128;
        use ctr::Ctr32BE;

        let mut full_iv = [0u8; 16];
        full_iv[0..4].copy_from_slice(&iv);
        full_iv[4..12].copy_from_slice(&explicit_nonce);

        let mut cipher = Ctr32BE::<Aes128>::new(&key.into(), &full_iv.into());
        let mut out = msg.clone();

        cipher
            .try_seek(start_ctr * 16)
            .expect("start counter is less than keystream length");
        cipher.apply_keystream(&mut out);

        out
    }

    fn aes128(key: [u8; 16], msg: [u8; 16]) -> [u8; 16] {
        use ::aes::Aes128 as TestAes128;
        use ::cipher::{BlockCipherEncrypt, KeyInit};

        let mut msg = msg.into();
        let cipher = TestAes128::new(&key.into());
        cipher.encrypt_block(&mut msg);
        msg.into()
    }
    #[test]
    fn cipher_requires_key_and_iv_and_exposes_accessors() {
        let mut vm = IdealVm::new();
        let key: Array<U8, 16> = vm.alloc().unwrap();
        let iv4: Array<U8, 4> = vm.alloc().unwrap();
        let iv12: Array<U8, 12> = vm.alloc().unwrap();

        // TLS 1.2: allocation fails without an IV; setting the key alone is not
        // sufficient. Getters expose configured references.
        let mut tls12 = Aes128Tls12::default();
        assert!(tls12.key().is_none());
        assert!(tls12.iv().is_none());
        assert!(tls12.alloc_keystream(&mut vm, 16).is_err());
        assert!(tls12.alloc_ctr_block(&mut vm).is_err());

        tls12.set_key(key);
        assert_eq!(tls12.key().copied(), Some(key));
        assert!(tls12.alloc_keystream(&mut vm, 16).is_err());

        tls12.set_iv(iv4);
        assert_eq!(tls12.iv().copied(), Some(iv4));

        // TLS 1.3 mirrors the same contract with a 12-byte IV.
        let mut tls13 = Aes128Tls13::default();
        assert!(tls13.key().is_none());
        assert!(tls13.iv().is_none());
        assert!(tls13.alloc_keystream(&mut vm, 16).is_err());
        assert!(tls13.alloc_ctr_block(&mut vm).is_err());

        tls13.set_key(key);
        assert_eq!(tls13.key().copied(), Some(key));
        assert!(tls13.alloc_keystream(&mut vm, 16).is_err());

        tls13.set_iv(iv12);
        assert_eq!(tls13.iv().copied(), Some(iv12));

        // Setting an IV without a key fails once allocation tries to use it.
        let mut no_key = Aes128Tls13::default();
        no_key.set_iv(iv12);
        assert!(no_key.alloc_keystream(&mut vm, 16).is_err());
    }
}
