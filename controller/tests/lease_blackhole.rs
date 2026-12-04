//! Lease renewal over politeia's shared HTTP/2 connection when the network
//! eats that connection without closing it. The clock is paused and stepped
//! by `support::advance`; sockets and TLS are real loopback.

mod support;

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use beep_controller::{
    event::NodeEvents,
    lease::{renew_lease, run_lease_loop, LEASE_DURATION},
};
use hyper::Method;
use politeia::HyperApiClient;
use tokio::time::Instant;

/// The controller binary's own renew loop, run against the test server.
async fn renew_forever(client: Arc<HyperApiClient>) {
    let (events, _rx) = NodeEvents::new("node-a");
    let _ = run_lease_loop(
        &client,
        || Some(vec![Ipv4Addr::new(10, 0, 0, 1).into()]),
        "kube-system",
        "node-a",
        &events,
    )
    .await;
}

fn max_gap(puts: &[Instant]) -> Duration {
    puts.windows(2).map(|w| w[1] - w[0]).max().unwrap()
}

// A peer prunes a node whose Lease has not been written for LEASE_DURATION.
// politeia only notices a dead connection when its 30s-interval PING goes
// unanswered for 10s, and the renew in flight is bounded only by politeia's
// 30s request timeout, so a blackhole right after a renew leaves no write for
// 10s + 30s (stuck GET) + 10s (sleep) = 50s: a live node is pruned. This pins
// the current behaviour; it must fail, and be inverted, once renewal no longer
// depends on the shared connection's PING detection.
#[tokio::test(start_paused = true)]
async fn blackholed_shared_connection_stalls_lease_renewal_past_the_lease_duration() {
    let server = support::Server::start().await;
    let renewals = tokio::spawn(renew_forever(Arc::new(server.client())));

    support::advance(Duration::from_secs(1)).await;
    server.blackhole_open_connections();
    support::advance(Duration::from_secs(120)).await;
    renewals.abort();

    let gap = max_gap(&server.st.puts.lock().unwrap());
    assert!(
        gap >= LEASE_DURATION,
        "Lease went unwritten for only {gap:?}; if renewal now survives a blackholed \
         connection within LEASE_DURATION, invert this test"
    );
    assert_eq!(
        gap,
        Duration::from_secs(50),
        "10s renew interval + 30s request timeout + 10s sleep before the retry on a new connection"
    );
}

// While the pooled connection is dead, every request that has to dial goes
// through politeia's single `opening` mutex, which is held across the whole
// connect (10s budget). A Lease renewal that arrives behind two watch
// reconnects against a slow apiserver waits out their dials first.
#[tokio::test(start_paused = true)]
async fn lease_renewal_queues_behind_other_requests_dialling_a_stalled_apiserver() {
    let server = support::Server::start().await;
    let client = Arc::new(server.client());
    server
        .st
        .stall_dials
        .store(2, std::sync::atomic::Ordering::SeqCst);

    for _ in 0..2 {
        let client = client.clone();
        tokio::spawn(async move { client.request(Method::GET, "/api/v1/nodes", None).await });
        support::advance(Duration::from_millis(100)).await;
    }
    let start = Instant::now();
    let renewal = tokio::spawn({
        let client = client.clone();
        async move {
            let ips = [Ipv4Addr::new(10, 0, 0, 1).into()];
            renew_lease(&client, "kube-system", "node-a", &ips)
                .await
                .unwrap();
            Instant::now()
        }
    });
    support::advance(Duration::from_secs(40)).await;

    let waited = renewal.await.unwrap() - start;
    assert!(
        waited >= Duration::from_secs(19),
        "Lease renewal took only {waited:?}; the stalled dials ahead of it no longer \
         serialise it, so this test should be inverted"
    );
    assert!(waited < Duration::from_secs(30));
}
