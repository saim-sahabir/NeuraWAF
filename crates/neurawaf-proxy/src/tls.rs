use std::fs::File;
use std::future::Future;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, Context};
use axum::extract::ConnectInfo;
use axum::Router;
use hyper::body::Incoming;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{debug, warn};

/// Builds a `rustls::ServerConfig` from PEM certificate chain and private key files,
/// enabling HTTP/2 and HTTP/1.1 ALPN negotiation.
pub fn build_tls_acceptor(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> anyhow::Result<TlsAcceptor> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let cert_ref = cert_path.as_ref();
    let key_ref = key_path.as_ref();

    let cert_file = File::open(cert_ref)
        .with_context(|| format!("failed to open TLS certificate '{}'", cert_ref.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse PEM certificates '{}'", cert_ref.display()))?;

    if certs.is_empty() {
        return Err(anyhow!(
            "no PEM certificates found in '{}'",
            cert_ref.display()
        ));
    }

    let key_file = File::open(key_ref)
        .with_context(|| format!("failed to open TLS private key '{}'", key_ref.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| format!("failed to parse PEM private key '{}'", key_ref.display()))?
        .ok_or_else(|| anyhow!("no PEM private key found in '{}'", key_ref.display()))?;

    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to select TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to configure rustls ServerConfig")?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Serves an Axum `Router` over native HTTPS/TLS (HTTP/1.1 + HTTP/2) while injecting
/// `ConnectInfo<SocketAddr>` into every request and honoring graceful shutdown.
pub async fn serve_tls<F>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "Failed to accept TCP connection");
                        continue;
                    }
                };

                let acceptor = acceptor.clone();
                let app = router.clone();

                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(tcp_stream).await {
                        Ok(stream) => stream,
                        Err(err) => {
                            debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                            return;
                        }
                    };

                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                        let mut app = app.clone();
                        req.extensions_mut().insert(ConnectInfo(peer_addr));
                        async move { app.call(req).await }
                    });

                    if let Err(err) = AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await
                    {
                        debug!(peer = %peer_addr, error = %err, "HTTPS connection closed with error");
                    }
                });
            }
        }
    }

    Ok(())
}
