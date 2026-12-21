use anyhow::Result;

use harness_core::bench::{Bench, VerifierMetrics};
use tlsn::{
    Session,
    config::verifier::VerifierConfig,
    verifier::VerifierCommitStart,
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_server_fixture_certs::CA_CERT_DER;

use crate::{IoProvider, spawn};

pub async fn bench_verifier(
    provider: &IoProvider,
    _config: &Bench,
    memory_profiling: bool,
) -> Result<VerifierMetrics> {
    let io = provider.provide_proto_io().await?;

    if memory_profiling {
        crate::memory::reset();
    }

    let mut session = Session::new(io);

    let verifier = session.new_verifier(
        VerifierConfig::builder()
            .root_store(RootCertStore {
                roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
            })
            .build()?,
    )?;

    let (session, handle) = session.split();

    _ = spawn(session);

    let verifier = match verifier.commit().await? {
        VerifierCommitStart::Mpc(verifier) => verifier.accept().await?.run().await?,
        VerifierCommitStart::Proxy(verifier) => {
            let server_io = provider.provide_server_io().await?;
            verifier.accept().await?.run(server_io).await?
        }
    };

    let (_, verifier) = verifier.verify().await?.accept().await?;
    verifier.close().await?;
    handle.close();

    let heap_max_bytes = memory_profiling.then(crate::memory::max_bytes);

    Ok(VerifierMetrics { heap_max_bytes })
}
