//! An in-process HTTP/2 apiserver for exercising politeia's shared
//! connection. Every non-watch request answers a document that parses as a
//! Lease GET, a PUT and a LIST alike; a `watch=true` request gets one event
//! and is held open. A connection can be blackholed (the peer vanishes
//! without closing the socket) or killed with GOAWAY, and new dials can be
//! made to hang.

#![allow(dead_code)]

use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use hyper::http::{Request, Response};
use politeia::HyperApiClient;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    time::Instant,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

const DOCUMENT: &str = r#"{"metadata":{"resourceVersion":"1"},"items":[]}"#;

/// Moves the paused clock forward `d` in small steps, yielding between them
/// so loopback I/O and TLS handshakes complete in near-zero virtual time. The
/// runtime auto-advancing an idle clock would instead jump past in-flight
/// socket I/O and time out dials that were about to succeed.
pub async fn advance(d: std::time::Duration) {
    advance_paced(d, std::time::Duration::ZERO).await
}

pub async fn advance_paced(d: std::time::Duration, min_real: std::time::Duration) {
    const STEP: std::time::Duration = std::time::Duration::from_millis(100);
    let t = std::time::Instant::now();
    for _ in 0..d.as_millis() / STEP.as_millis() {
        let before = Instant::now();
        let real = std::time::Instant::now();
        tokio::time::advance(STEP).await;
        let after_adv = Instant::now();
        for _ in 0..STEP_YIELDS {
            tokio::task::yield_now().await;
        }
        while real.elapsed() < min_real {
            tokio::task::yield_now().await;
        }
        let after = Instant::now();
        if after_adv - before != STEP || after != after_adv {
            eprintln!(
                "DIAG clock jump: step {:?} adv {:?} after-yields {:?}",
                STEP,
                after_adv - before,
                after - after_adv
            );
        }
    }
    eprintln!(
        "DIAG advance {d:?} took {:?} real (pace {min_real:?})",
        t.elapsed()
    );
}

const STEP_YIELDS: usize = 100;

pub struct Server {
    pub port: u16,
    pub st: Arc<State>,
    kill: tokio::sync::watch::Sender<u64>,
    ca: rustls::pki_types::CertificateDer<'static>,
}

#[derive(Default)]
pub struct State {
    /// Arrival time of every PUT, i.e. every Lease write peers can observe.
    pub puts: Mutex<Vec<Instant>>,
    /// Method and path of every request received.
    pub requests: Mutex<Vec<(hyper::Method, String)>>,
    /// `watch=true` requests received.
    pub watches: AtomicUsize,
    /// Handshaken connections accepted so far.
    accepted: AtomicUsize,
    /// Connections with an index below this are blackholed.
    cutoff: AtomicUsize,
    /// The next N dials get a TCP accept and then silence.
    pub stall_dials: AtomicUsize,
    /// Bytes of events a watch pushes after its first event.
    pub flood: AtomicUsize,
}

/// Swallows reads and writes of a blackholed connection without closing it.
struct Blackhole {
    inner: TlsStream<TcpStream>,
    index: usize,
    st: Arc<State>,
}

impl Blackhole {
    fn dead(&self) -> bool {
        self.index < self.st.cutoff.load(Ordering::SeqCst)
    }
}

impl AsyncRead for Blackhole {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.dead() {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Blackhole {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.dead() {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.dead() {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.dead() {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Server {
    pub async fn start() -> Self {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "fake-apiserver-ca");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::default();
        leaf.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();

        // The client side installs the process-default crypto provider.
        let ca = ca_cert.der().clone();
        let _ = politeia::build_ca_only_tls_connector(std::slice::from_ref(&ca)).unwrap();
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = Arc::new(State::default());
        let kill = tokio::sync::watch::channel(0).0;
        tokio::spawn({
            let st = st.clone();
            let kill = kill.clone();
            async move {
                loop {
                    let (tcp, _) = listener.accept().await.unwrap();
                    if st.stall_dials.load(Ordering::SeqCst) > 0 {
                        st.stall_dials.fetch_sub(1, Ordering::SeqCst);
                        tokio::spawn(async move {
                            let _tcp = tcp;
                            std::future::pending::<()>().await
                        });
                        continue;
                    }
                    let index = st.accepted.fetch_add(1, Ordering::SeqCst);
                    let (acceptor, st, rx) = (acceptor.clone(), st.clone(), kill.subscribe());
                    tokio::spawn(async move {
                        if let Ok(inner) = acceptor.accept(tcp).await {
                            serve(
                                Blackhole {
                                    inner,
                                    index,
                                    st: st.clone(),
                                },
                                st,
                                rx,
                            )
                            .await;
                        }
                    });
                }
            }
        });
        Self { port, st, kill, ca }
    }

    pub fn client(&self) -> HyperApiClient {
        let connector =
            politeia::build_ca_only_tls_connector(std::slice::from_ref(&self.ca)).unwrap();
        HyperApiClient::new(
            format!("https://127.0.0.1:{}", self.port),
            connector.into(),
            None,
        )
    }

    /// Every connection open now stops reading and writing but stays open;
    /// connections accepted later are healthy.
    pub fn blackhole_open_connections(&self) {
        let n = self.st.accepted.load(Ordering::SeqCst);
        self.st.cutoff.store(n, Ordering::SeqCst);
    }

    /// Ends every open connection with GOAWAY.
    pub fn goaway_open_connections(&self) {
        self.kill.send_modify(|n| *n += 1);
    }
}

async fn serve(io: Blackhole, st: Arc<State>, mut kill: tokio::sync::watch::Receiver<u64>) {
    let Ok(mut conn) = h2::server::handshake(io).await else {
        return;
    };
    loop {
        tokio::select! {
            next = conn.accept() => match next {
                Some(Ok((req, respond))) => {
                    tokio::spawn(handle(req, respond, st.clone()));
                }
                _ => return,
            },
            _ = kill.changed() => {
                conn.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                let _ = std::future::poll_fn(|cx| conn.poll_closed(cx)).await;
                return;
            }
        }
    }
}

async fn handle(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    st: Arc<State>,
) {
    st.requests
        .lock()
        .unwrap()
        .push((req.method().clone(), req.uri().path().to_owned()));
    eprintln!(
        "DIAG req {} {} virt {:?} real {:?}",
        req.method(),
        req.uri().path().rsplit('/').next().unwrap(),
        Instant::now(),
        {
            static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            START.get_or_init(std::time::Instant::now).elapsed()
        }
    );
    let put = req.method() == hyper::Method::PUT;
    let watch = req.uri().query().is_some_and(|q| q.contains("watch=true"));
    let mut body = req.into_body();
    while let Some(Ok(chunk)) = body.data().await {
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    if put {
        st.puts.lock().unwrap().push(Instant::now());
    }
    let Ok(mut tx) = respond.send_response(Response::new(()), false) else {
        return;
    };
    if !watch {
        let _ = tx.send_data(Bytes::from_static(DOCUMENT.as_bytes()), true);
        return;
    }
    st.watches.fetch_add(1, Ordering::SeqCst);
    let event = |pad: usize| {
        let pad = "x".repeat(pad);
        Bytes::from(format!(
            "{{\"type\":\"ADDED\",\"object\":{{\"metadata\":{{\"name\":\"n\",\"annotations\":{{\"pad\":\"{pad}\"}}}}}}}}\n"
        ))
    };
    if !send_flow_controlled(&mut tx, event(0)).await {
        return;
    }
    let mut remaining = st.flood.load(Ordering::SeqCst);
    while remaining > 0 {
        let chunk = event(64 * 1024);
        remaining = remaining.saturating_sub(chunk.len());
        if !send_flow_controlled(&mut tx, chunk).await {
            return;
        }
    }
    std::future::pending::<()>().await
}

async fn send_flow_controlled(tx: &mut h2::SendStream<Bytes>, mut data: Bytes) -> bool {
    while !data.is_empty() {
        tx.reserve_capacity(data.len());
        let Some(Ok(cap)) = std::future::poll_fn(|cx| tx.poll_capacity(cx)).await else {
            return false;
        };
        if tx
            .send_data(data.split_to(cap.min(data.len())), false)
            .is_err()
        {
            return false;
        }
    }
    true
}
