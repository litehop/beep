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
// A blackhole right after a renew leaves the next GET stuck; the 5s Lease
// request timeout fires at 10s + 5s, evicts the dead connection, and the retry
// after the 2s post-failure pause dials fresh: 10 + 5 + 2 = 17s without a
// write, well inside LEASE_DURATION. Without the per-request timeout the stuck
// GET waits politeia's 30s default and the gap is 47s, so a live node is
// pruned.
#[tokio::test(start_paused = true)]
async fn blackholed_shared_connection_does_not_stall_lease_renewal_past_the_lease_duration() {
    let server = support::Server::start().await;
    let renewals = tokio::spawn(renew_forever(Arc::new(server.client())));

    support::advance(Duration::from_secs(1)).await;
    server.blackhole_open_connections();
    support::advance(Duration::from_secs(120)).await;
    renewals.abort();

    let gap = max_gap(&server.st.puts.lock().unwrap());
    assert!(
        gap < LEASE_DURATION - Duration::from_secs(10),
        "Lease went unwritten for {gap:?} under a blackholed connection; peers prune a \
         node after {LEASE_DURATION:?}, so this must stay well inside it"
    );
    assert_eq!(
        gap,
        Duration::from_secs(17),
        "10s renew interval + 5s Lease request timeout + 2s pause before the retry on a new connection"
    );
}

// Each failed renewal can burn 5s (a stuck request), and peers prune after
// LEASE_DURATION. If the pause after a failure were the full 10s renew
// interval, two failures in a row would leave a gap of 10+5+10+5+10 = 40s and
// a live node would be pruned. The blackhole kills the first attempt and a
// stalled dial kills the retry; with the short pause the third attempt lands
// 10 + 5 + 2 + 5 + 2 = 24s after the last write.
#[tokio::test(start_paused = true)]
async fn two_consecutive_failed_renewals_still_renew_well_inside_the_lease_duration() {
    let server = support::Server::start().await;
    let renewals = tokio::spawn(renew_forever(Arc::new(server.client())));

    support::advance(Duration::from_secs(1)).await;
    server.blackhole_open_connections();
    support::advance(Duration::from_secs(15)).await;
    server
        .st
        .stall_dials
        .store(1, std::sync::atomic::Ordering::SeqCst);
    support::advance(Duration::from_secs(120)).await;
    renewals.abort();

    let gap = max_gap(&server.st.puts.lock().unwrap());
    assert!(
        gap < LEASE_DURATION - Duration::from_secs(10),
        "Lease went unwritten for {gap:?} across two failed renewals; peers prune a node after \
         {LEASE_DURATION:?}, so a failed renewal must be retried sooner than the 10s renew interval"
    );
}

// While the pooled connection is dead, every request that has to dial goes
// through politeia's single `opening` mutex, which is held across the whole
// connect (10s budget). The Lease request's 5s timeout also covers the wait
// for that mutex, so a renewal that arrives behind two watch reconnects
// against a slow apiserver fails fast at 5s instead of being held for ~20s;
// the renew loop then retries rather than sitting silent past LEASE_DURATION.
#[tokio::test(start_paused = true)]
async fn lease_renewal_queued_behind_stalled_dials_gives_up_at_the_request_timeout() {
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
            let result = renew_lease(&client, "kube-system", "node-a", &ips).await;
            (result, Instant::now())
        }
    });
    support::advance(Duration::from_secs(40)).await;

    let (result, end) = renewal.await.unwrap();
    let err = result.expect_err("the renewal is stuck behind the stalled dials past its deadline");
    assert!(format!("{err:#}").contains("timed out"), "{err:#}");
    let waited = end - start;
    assert!(
        (Duration::from_secs(5)..Duration::from_secs(6)).contains(&waited),
        "a Lease renewal held by other requests' dials must give up at the 5s Lease request \
         timeout (plus clock-step slack), took {waited:?}"
    );
}
