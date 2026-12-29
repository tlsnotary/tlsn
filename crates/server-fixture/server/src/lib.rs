use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::{Query, State},
    response::Html,
    routing::get,
};
use tower_http::trace::TraceLayer;

use futures::{AsyncRead, AsyncWrite, channel::oneshot};
use futures_rustls::{
    TlsAcceptor,
    pki_types::{CertificateDer, PrivateKeyDer},
    rustls::{
        NamedGroup, RootCertStore, ServerConfig,
        server::WebPkiClientVerifier,
        version::{TLS12, TLS13},
    },
};
use hyper::{
    Request, StatusCode,
    body::{Bytes, Incoming},
    server::conn::http1,
};
use hyper_util::rt::TokioIo;

use serde_json::Value;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tower_service::Service;

use axum::extract::FromRequest;
use hyper::header;

use tlsn_server_fixture_certs::*;
use tracing::info;

/// Re-exported so callers can name [`bind_with_versions`]'s argument type
/// without depending on `futures-rustls` directly.
pub use futures_rustls::rustls::SupportedProtocolVersion;

pub const DEFAULT_FIXTURE_PORT: u16 = 3000;

struct AppState {
    shutdown: Option<oneshot::Sender<()>>,
}

fn app(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { "Hello, World!" }))
        .route("/bytes", get(bytes))
        .route("/formats/json", get(json))
        .route("/formats/html", get(html))
        .route("/protected", get(protected_route))
        .route("/elster", get(elster_route))
        .layer(TraceLayer::new_for_http())
        .with_state(Arc::new(Mutex::new(state)))
}

/// TLS versions the fixture server offers, in order of preference. The proxy
/// client offers both, so the server's set drives the negotiated version.
pub const BOTH_VERSIONS: &[&SupportedProtocolVersion] = &[&TLS13, &TLS12];
/// Forces a 1.3 negotiation against a both-offering client.
pub const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&TLS13];
/// Forces a 1.2 negotiation against a both-offering client.
pub const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&TLS12];

/// Bind the server to the given socket, offering both TLS 1.3 and 1.2.
pub async fn bind<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    socket: T,
) -> anyhow::Result<()> {
    bind_with_versions_and_kx_group(socket, BOTH_VERSIONS, None).await
}

/// Bind the server to the given socket, optionally restricting the key
/// exchange group offered by the server.
pub async fn bind_with_kx_group<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    socket: T,
    kx_group: Option<NamedGroup>,
) -> anyhow::Result<()> {
    bind_with_versions_and_kx_group(socket, BOTH_VERSIONS, kx_group).await
}

/// Bind the server to the given socket, pinning the offered TLS protocol
/// versions.
///
/// Use [`BOTH_VERSIONS`] / [`TLS13_ONLY`] / [`TLS12_ONLY`] (or any slice of
/// [`futures_rustls::rustls::version`] constants) to control which version is
/// negotiated when the proxy client offers both.
pub async fn bind_with_versions<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    socket: T,
    versions: &[&'static SupportedProtocolVersion],
) -> anyhow::Result<()> {
    bind_with_versions_and_kx_group(socket, versions, None).await
}

/// Bind the server and require TLS-layer client authentication, pinning the
/// offered TLS protocol versions.
pub async fn bind_with_versions_and_client_auth<
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
>(
    socket: T,
    versions: &[&'static SupportedProtocolVersion],
) -> anyhow::Result<()> {
    bind_with_versions_and_kx_group_and_client_auth_with_cert(
        socket,
        versions,
        None,
        true,
        SERVER_CERT_DER,
        SERVER_KEY_DER,
    )
    .await
}

/// Bind the server with the given protocol versions and a custom PKCS#8
/// private key and certificate.
pub async fn bind_with_versions_and_cert<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    socket: T,
    versions: &[&'static SupportedProtocolVersion],
    cert_der: &[u8],
    key_der: &[u8],
) -> anyhow::Result<()> {
    bind_with_versions_and_kx_group_and_client_auth_with_cert(
        socket, versions, None, false, cert_der, key_der,
    )
    .await
}

async fn bind_with_versions_and_kx_group<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    socket: T,
    versions: &[&'static SupportedProtocolVersion],
    kx_group: Option<NamedGroup>,
) -> anyhow::Result<()> {
    bind_with_versions_and_kx_group_and_client_auth(socket, versions, kx_group, false).await
}

async fn bind_with_versions_and_kx_group_and_client_auth<
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
>(
    socket: T,
    versions: &[&'static SupportedProtocolVersion],
    kx_group: Option<NamedGroup>,
    client_auth: bool,
) -> anyhow::Result<()> {
    bind_with_versions_and_kx_group_and_client_auth_with_cert(
        socket,
        versions,
        kx_group,
        client_auth,
        SERVER_CERT_DER,
        SERVER_KEY_DER,
    )
    .await
}

async fn bind_with_versions_and_kx_group_and_client_auth_with_cert<
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
>(
    socket: T,
    versions: &[&'static SupportedProtocolVersion],
    kx_group: Option<NamedGroup>,
    client_auth: bool,
    cert_der: &[u8],
    key_der: &[u8],
) -> anyhow::Result<()> {
    let key = PrivateKeyDer::Pkcs8(key_der.to_vec().into());
    let cert = CertificateDer::from(cert_der.to_vec());

    let builder = match kx_group {
        Some(kx_group) => {
            let mut provider = futures_rustls::rustls::crypto::ring::default_provider();
            provider.kx_groups.retain(|group| group.name() == kx_group);
            ServerConfig::builder_with_provider(provider.into())
                .with_protocol_versions(versions)
                .unwrap()
        }
        None => ServerConfig::builder_with_protocol_versions(versions),
    };

    let config = if client_auth {
        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(CA_CERT_DER)).unwrap();
        let client_cert_verifier = WebPkiClientVerifier::builder(root_store.into())
            .build()
            .unwrap();
        builder
            .with_client_cert_verifier(client_cert_verifier)
            .with_single_cert(vec![cert], key)
            .unwrap()
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap()
    };

    let acceptor = TlsAcceptor::from(Arc::new(config));

    let conn = acceptor.accept(socket).await?;

    let io = TokioIo::new(conn.compat());

    let (sender, receiver) = oneshot::channel();
    let state = AppState {
        shutdown: Some(sender),
    };
    let tower_service = app(state);

    let hyper_service = hyper::service::service_fn(move |request: Request<Incoming>| {
        tower_service.clone().call(request)
    });

    tokio::select! {
        _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(io, hyper_service) => {},
        _ = receiver => {},
    }

    Ok(())
}

async fn bytes(
    State(state): State<Arc<Mutex<AppState>>>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Bytes, StatusCode> {
    info!("Handling /bytes with params: {:?}", params);

    let size = params
        .get("size")
        .and_then(|size| size.parse::<usize>().ok())
        .unwrap_or(1);

    if params.contains_key("shutdown") {
        _ = state.lock().unwrap().shutdown.take().unwrap().send(());
    }

    Ok(Bytes::from(vec![0x42u8; size]))
}

/// parse the JSON data from the file content
fn get_json_value(filecontent: &str) -> Result<Json<Value>, StatusCode> {
    Ok(Json(serde_json::from_str(filecontent).map_err(|e| {
        eprintln!("Failed to parse JSON data: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?))
}

async fn json(
    State(state): State<Arc<Mutex<AppState>>>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    info!("Handling /json with params: {:?}", params);

    let size = params
        .get("size")
        .and_then(|size| size.parse::<usize>().ok())
        .unwrap_or(1);

    if params.contains_key("shutdown") {
        _ = state.lock().unwrap().shutdown.take().unwrap().send(());
    }

    match size {
        1 => get_json_value(include_str!("data/1kb.json")),
        4 => get_json_value(include_str!("data/4kb.json")),
        8 => get_json_value(include_str!("data/8kb.json")),
        _ => Err(StatusCode::NOT_FOUND),
    }
}

async fn html(
    State(state): State<Arc<Mutex<AppState>>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<&'static str> {
    info!("Handling /html with params: {:?}", params);

    if params.contains_key("shutdown") {
        _ = state.lock().unwrap().shutdown.take().unwrap().send(());
    }

    Html(include_str!("data/4kb.html"))
}

struct AuthenticatedUser;

impl<B> FromRequest<B> for AuthenticatedUser
where
    B: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request(
        req: axum::extract::Request,
        _state: &B,
    ) -> Result<Self, Self::Rejection> {
        // Expected token (hardcoded for simplicity in the demo)
        let expected_token = "random_auth_token";

        let auth_header = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());

        if let Some(auth_token) = auth_header {
            let token = auth_token.trim_start_matches("Bearer ");
            if token == expected_token {
                return Ok(AuthenticatedUser);
            }
        }

        Err((StatusCode::UNAUTHORIZED, "Invalid or missing token"))
    }
}

async fn protected_route(_: AuthenticatedUser) -> Result<Json<Value>, StatusCode> {
    info!("Handling /protected");

    get_json_value(include_str!("data/protected_data.json"))
}

async fn elster_route(_: AuthenticatedUser) -> Result<Json<Value>, StatusCode> {
    info!("Handling /elster");

    get_json_value(include_str!("data/elster.json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{self, Request, StatusCode},
    };
    use futures_rustls::TlsConnector;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tokio_util::compat::TokioAsyncReadCompatExt;
    use tower::ServiceExt;

    fn get_app() -> Router {
        let (sender, _) = oneshot::channel();
        let state = AppState {
            shutdown: Some(sender),
        };
        app(state)
    }

    #[tokio::test]
    async fn hello_world() {
        let response = get_app()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"Hello, World!");
    }

    async fn negotiated_version(
        versions: &'static [&'static SupportedProtocolVersion],
    ) -> futures_rustls::rustls::ProtocolVersion {
        let (client_socket, server_socket) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let _ = bind_with_versions(server_socket.compat(), versions).await;
        });

        let mut roots = futures_rustls::rustls::RootCertStore::empty();
        roots
            .add(futures_rustls::pki_types::CertificateDer::from(
                CA_CERT_DER.to_vec(),
            ))
            .unwrap();
        let config = Arc::new(
            futures_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(config);
        let domain = futures_rustls::pki_types::ServerName::try_from(SERVER_DOMAIN)
            .unwrap()
            .to_owned();

        let stream = connector
            .connect(domain, client_socket.compat())
            .await
            .unwrap();
        let version = stream.get_ref().1.protocol_version().unwrap();
        drop(stream);

        let _ = server.await;
        version
    }

    #[tokio::test]
    async fn bind_with_versions_tls13_only() {
        assert_eq!(
            negotiated_version(TLS13_ONLY).await,
            futures_rustls::rustls::ProtocolVersion::TLSv1_3
        );
    }

    #[tokio::test]
    async fn bind_with_versions_tls12_only() {
        assert_eq!(
            negotiated_version(TLS12_ONLY).await,
            futures_rustls::rustls::ProtocolVersion::TLSv1_2
        );
    }

    #[tokio::test]
    async fn bind_with_both_versions_prefers_tls13() {
        assert_eq!(
            negotiated_version(BOTH_VERSIONS).await,
            futures_rustls::rustls::ProtocolVersion::TLSv1_3
        );
    }

    #[tokio::test]
    async fn json() {
        let response = get_app()
            .oneshot(
                Request::builder()
                    .method(http::Method::GET)
                    .uri("/formats/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body.get("id").unwrap().as_number().unwrap().as_u64(),
            Some(1234567890)
        );
    }
}
