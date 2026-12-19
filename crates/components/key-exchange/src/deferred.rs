//! Key exchange construction deferred until the curve is known.

use std::collections::BTreeMap;

use async_trait::async_trait;
use mpz_common::{Context, Flush};
use mpz_core::Block;
use mpz_memory_core::{
    Array,
    binary::{Binary, U8},
};
use mpz_ot::rcot::{
    RCOTReceiver, RCOTSender,
    shared::{SharedRCOTReceiver, SharedRCOTSender},
};
use mpz_vm_core::Vm;

use crate::{Curve, KeyExchange, KeyExchangeError, MpcKeyExchange, PublicKey, Role};

/// A curve-agnostic key exchange implementation.
type BoxedKeyExchange = Box<dyn KeyExchange<Key = PublicKey> + Send + Sync + 'static>;

/// Key exchanges pre-built for each configured curve.
///
/// The curve is only selected when [`KeyExchange::set_server_key`] is called.
/// Until then, [`KeyExchange::setup`] prepares every configured curve so that
/// only VM resources remain to be allocated online.
pub struct PendingKeyExchange {
    /// Keyed by curve, iterated in canonical (P-256, P-384, ...) order.
    ///
    /// The ordering is protocol-relevant: when several curves are set up
    /// concurrently, each curve must occupy the same mux lane on both parties.
    exchanges: BTreeMap<Curve, BoxedKeyExchange>,
    selected: Option<Curve>,
    prepared: bool,
}

impl PendingKeyExchange {
    /// Creates a key exchange for every configured curve.
    ///
    /// One one-shot RCOT clone is created per curve and direction.
    pub fn new<TS, TR>(
        role: Role,
        curves: impl IntoIterator<Item = Curve>,
        cot_send: &SharedRCOTSender<TS, Block>,
        cot_recv: &SharedRCOTReceiver<TR, bool, Block>,
    ) -> Self
    where
        TS: RCOTSender<Block> + Flush + Send + Sync + 'static,
        TR: RCOTReceiver<bool, Block> + Flush + Send + Sync + 'static,
    {
        let mut exchanges = BTreeMap::new();

        for curve in curves {
            assert!(
                !exchanges.contains_key(&curve),
                "duplicate key exchange curve configured: {curve:?}"
            );

            exchanges.insert(curve, prepare_curve(role, curve, cot_send, cot_recv));
        }

        Self {
            exchanges,
            selected: None,
            prepared: false,
        }
    }

    /// Selects a configured curve before the server key is known.
    ///
    /// This is used when the protocol must advertise a key share before the
    /// peer selects a group (for example TLS 1.3 ClientHello).
    pub fn select_curve(&mut self, curve: Curve) -> Result<(), KeyExchangeError> {
        if !self.exchanges.contains_key(&curve) {
            return Err(KeyExchangeError::state(
                "key exchange curve is not configured",
            ));
        }

        if let Some(selected) = self.selected
            && selected != curve
        {
            return Err(KeyExchangeError::state(
                "key exchange curve is already selected",
            ));
        }

        self.selected = Some(curve);
        Ok(())
    }

    fn inner(
        &self,
    ) -> Result<&(dyn KeyExchange<Key = PublicKey> + Send + Sync + 'static), KeyExchangeError> {
        let curve = self
            .selected
            .ok_or_else(|| KeyExchangeError::state("key exchange curve is not selected"))?;

        self.exchanges
            .get(&curve)
            .map(|ke| ke.as_ref())
            .ok_or_else(|| KeyExchangeError::state("key exchange curve is not configured"))
    }

    fn inner_mut(
        &mut self,
    ) -> Result<&mut (dyn KeyExchange<Key = PublicKey> + Send + Sync + 'static), KeyExchangeError>
    {
        let curve = self
            .selected
            .ok_or_else(|| KeyExchangeError::state("key exchange curve is not selected"))?;

        self.exchanges
            .get_mut(&curve)
            .map(|ke| ke.as_mut())
            .ok_or_else(|| KeyExchangeError::state("key exchange curve is not configured"))
    }
}

fn prepare_curve<TS, TR>(
    role: Role,
    curve: Curve,
    cot_send: &SharedRCOTSender<TS, Block>,
    cot_recv: &SharedRCOTReceiver<TR, bool, Block>,
) -> BoxedKeyExchange
where
    TS: RCOTSender<Block> + Flush + Send + Sync + 'static,
    TR: RCOTReceiver<bool, Block> + Flush + Send + Sync + 'static,
{
    match curve {
        Curve::P256 => prepare::<mpz_fields::p256::P256, _, _>(role, curve, cot_send, cot_recv),
        Curve::P384 => prepare::<mpz_fields::p384::P384, _, _>(role, curve, cot_send, cot_recv),
    }
}

fn prepare<F, TS, TR>(
    role: Role,
    curve: Curve,
    cot_send: &SharedRCOTSender<TS, Block>,
    cot_recv: &SharedRCOTReceiver<TR, bool, Block>,
) -> Box<dyn KeyExchange<Key = PublicKey> + Send + Sync>
where
    F: crate::KeyExchangeField + serio::Serialize + serio::Deserialize,
    rand::distr::StandardUniform: rand::prelude::Distribution<F>,
    TS: RCOTSender<Block> + Flush + Send + Sync + 'static,
    TR: RCOTReceiver<bool, Block> + Flush + Send + Sync + 'static,
{
    let budget = key_exchange_cot_budget(curve);
    let cot_send = cot_send.clone_single_flush(budget);
    let cot_recv = cot_recv.clone_single_flush(budget);

    MpcKeyExchange::<F, (), ()>::from_cot(role, cot_send, cot_recv)
}

/// Returns the RCOT budget required by one key-exchange COT direction.
///
/// Each converter performs two additive-to-multiplicative and one
/// multiplicative-to-additive conversion, i.e. three field elements.
fn key_exchange_cot_budget(curve: Curve) -> usize {
    3 * curve.byte_size() * 8
}

#[async_trait]
impl KeyExchange for PendingKeyExchange {
    type Key = PublicKey;

    fn alloc_mpc(&mut self) -> Result<(), KeyExchangeError> {
        for ke in self.exchanges.values_mut() {
            ke.alloc_mpc()?;
        }

        Ok(())
    }

    fn alloc_vm(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        pms_out: Array<U8, 64>,
    ) -> Result<(), KeyExchangeError> {
        self.inner_mut()?.alloc_vm(vm, pms_out)
    }

    fn set_server_key(&mut self, server_key: PublicKey) -> Result<(), KeyExchangeError> {
        let curve = server_key.curve();

        if let Some(selected) = self.selected
            && selected != curve
        {
            return Err(KeyExchangeError::state(
                "key exchange curve is already selected",
            ));
        }

        let selected = self
            .exchanges
            .get_mut(&curve)
            .ok_or_else(|| KeyExchangeError::state("key exchange curve is not configured"))?;

        self.selected = Some(curve);

        selected.set_server_key(server_key)
    }

    fn server_key(&self) -> Option<PublicKey> {
        self.inner().ok().and_then(|ke| ke.server_key())
    }

    fn local_key(&self) -> Result<PublicKey, KeyExchangeError> {
        self.inner()?.local_key()
    }

    fn client_key(&self) -> Result<PublicKey, KeyExchangeError> {
        self.inner()?.client_key()
    }

    fn client_keys(&self) -> Result<Vec<PublicKey>, KeyExchangeError> {
        self.exchanges.values().map(|ke| ke.client_key()).collect()
    }

    async fn setup(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError> {
        if self.prepared {
            return Ok(());
        }

        if self.selected.is_some() {
            self.inner_mut()?.setup(ctx).await?;
            self.prepared = true;
            return Ok(());
        }

        // The curve is not known yet, so set up every candidate. Their one-shot
        // COTs share a barrier, so this must run concurrently. `BTreeMap`
        // iterates in canonical curve order (P-256, P-384, ...), independent of
        // the configured order, so both parties use matching mux lanes.
        let entries: Vec<(Curve, BoxedKeyExchange)> =
            std::mem::take(&mut self.exchanges).into_iter().collect();

        let entries = match entries.len() {
            0 => Vec::new(),
            1 => {
                let (curve, mut ke) = entries.into_iter().next().expect("length checked above");
                ke.setup(ctx).await?;
                vec![(curve, ke)]
            }
            2 => {
                let mut entries = entries.into_iter();
                let (curve_a, mut a) = entries.next().expect("length checked above");
                let (curve_b, mut b) = entries.next().expect("length checked above");

                let (a, b) = ctx
                    .try_join(
                        move |ctx| {
                            Box::pin(async move {
                                a.setup(ctx).await?;
                                Ok::<_, KeyExchangeError>((curve_a, a))
                            })
                        },
                        move |ctx| {
                            Box::pin(async move {
                                b.setup(ctx).await?;
                                Ok::<_, KeyExchangeError>((curve_b, b))
                            })
                        },
                    )
                    .await??;

                vec![a, b]
            }
            3 => {
                let mut entries = entries.into_iter();
                let (curve_a, mut a) = entries.next().expect("length checked above");
                let (curve_b, mut b) = entries.next().expect("length checked above");
                let (curve_c, mut c) = entries.next().expect("length checked above");

                let (a, b, c) = ctx
                    .try_join3(
                        move |ctx| {
                            Box::pin(async move {
                                a.setup(ctx).await?;
                                Ok::<_, KeyExchangeError>((curve_a, a))
                            })
                        },
                        move |ctx| {
                            Box::pin(async move {
                                b.setup(ctx).await?;
                                Ok::<_, KeyExchangeError>((curve_b, b))
                            })
                        },
                        move |ctx| {
                            Box::pin(async move {
                                c.setup(ctx).await?;
                                Ok::<_, KeyExchangeError>((curve_c, c))
                            })
                        },
                    )
                    .await??;

                vec![a, b, c]
            }
            n => {
                self.exchanges = entries.into_iter().collect();
                return Err(KeyExchangeError::state(format!(
                    "at most 3 key exchange curves can be configured, got {n}"
                )));
            }
        };

        self.exchanges = entries.into_iter().collect();
        self.prepared = true;

        Ok(())
    }

    async fn compute_shares(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError> {
        self.inner_mut()?.compute_shares(ctx).await
    }

    fn assign(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), KeyExchangeError> {
        self.inner_mut()?.assign(vm)
    }

    async fn finalize(&mut self) -> Result<(), KeyExchangeError> {
        self.inner_mut()?.finalize().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyExchangeField;
    use mpz_common::context::test_st_context;
    use mpz_ot::ideal::rcot::{IdealRCOTReceiver, IdealRCOTSender, ideal_rcot};
    use rand::{SeedableRng, rngs::StdRng};

    fn test_cots() -> (
        SharedRCOTSender<IdealRCOTSender, Block>,
        SharedRCOTReceiver<IdealRCOTReceiver, bool, Block>,
    ) {
        let mut rng = StdRng::seed_from_u64(0);
        let (send, recv) = ideal_rcot(Block::random(&mut rng), Block::random(&mut rng));
        (SharedRCOTSender::new(send), SharedRCOTReceiver::new(recv))
    }

    fn public_key<F: KeyExchangeField>(curve: Curve) -> PublicKey {
        let secret = F::random_secret();
        PublicKey::new(curve, F::key_to_sec1(&F::public_key(&secret)))
    }

    #[test]
    #[should_panic(expected = "duplicate key exchange curve configured: P384")]
    fn test_pending_key_exchange_rejects_duplicate_curves() {
        let (send, recv) = test_cots();
        let _ = PendingKeyExchange::new(Role::Follower, [Curve::P384, Curve::P384], &send, &recv);
    }

    #[tokio::test]
    async fn test_pending_key_exchange_selection_errors() {
        let (send, recv) = test_cots();
        let mut ke = PendingKeyExchange::new(Role::Leader, [Curve::P256], &send, &recv);

        let p256_key = public_key::<mpz_fields::p256::P256>(Curve::P256);
        let p384_key = public_key::<mpz_fields::p384::P384>(Curve::P384);

        // Selecting a curve which was not configured is rejected.
        let err = ke.set_server_key(p384_key.clone()).unwrap_err();
        assert!(err.to_string().contains("not configured"));
        assert!(ke.server_key().is_none());
        assert!(ke.client_key().is_err());

        // Operations requiring a selected curve fail before selection.
        let (mut ctx, _) = test_st_context(8);
        let err = ke.compute_shares(&mut ctx).await.unwrap_err();
        assert!(err.to_string().contains("not selected"));

        // Allocating MPC resources prepares every configured curve and does
        // not require a curve selection yet.
        ke.alloc_mpc().unwrap();

        ke.set_server_key(p256_key).unwrap();
        assert_eq!(ke.server_key().unwrap().curve(), Curve::P256);

        // Once selected, a different curve cannot be selected.
        let err = ke.set_server_key(p384_key).unwrap_err();
        assert!(err.to_string().contains("already selected"));
        assert_eq!(ke.server_key().unwrap().curve(), Curve::P256);
    }

    #[tokio::test]
    async fn test_pending_key_exchange_select_curve() {
        let (send, recv) = test_cots();
        let mut ke =
            PendingKeyExchange::new(Role::Leader, [Curve::P256, Curve::P384], &send, &recv);

        // Selecting a curve that was not configured is rejected.
        let mut single = PendingKeyExchange::new(Role::Leader, [Curve::P256], &send, &recv);
        let err = single.select_curve(Curve::P384).unwrap_err();
        assert!(err.to_string().contains("not configured"));

        // Selection before the server key is known succeeds and is idempotent.
        ke.select_curve(Curve::P384).unwrap();
        ke.select_curve(Curve::P384).unwrap();

        // A conflicting selection is rejected.
        let err = ke.select_curve(Curve::P256).unwrap_err();
        assert!(err.to_string().contains("already selected"));

        // The selected curve is the one used by compute_shares/alloc_vm paths;
        // a mismatched server key is rejected by set_server_key.
        let p256_key = public_key::<mpz_fields::p256::P256>(Curve::P256);
        let err = ke.set_server_key(p256_key).unwrap_err();
        assert!(err.to_string().contains("already selected"));
    }
}
