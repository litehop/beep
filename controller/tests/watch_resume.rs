//! politeia ends a watch with `Err` when its connection is torn down with
//! GOAWAY; the controller must reconnect rather than leave the dataplane
//! maps frozen at the last event it saw.

mod support;

use std::{sync::atomic::Ordering, time::Duration};

use beep_controller::{event::NodeEvents, watch::run_list_watch};

#[tokio::test(start_paused = true)]
async fn watch_loop_resumes_after_the_shared_connection_is_ended_with_goaway() {
    let server = support::Server::start().await;
    let client = server.client();
    let (events, _events_rx) = NodeEvents::new("node-a");
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();

    let watch = run_list_watch(
        &client,
        "/api/v1/nodes",
        |event| {
            let _ = seen_tx.send(event);
        },
        |_| Ok(()),
        &events,
    );
    let scenario = async {
        support::advance(Duration::from_secs(1)).await;
        assert!(
            seen.try_recv().is_ok(),
            "no event before the connection was cut"
        );
        assert_eq!(server.st.watches.load(Ordering::SeqCst), 1);

        server.goaway_open_connections();
        support::advance(Duration::from_secs(10)).await;

        assert_eq!(
            server.st.watches.load(Ordering::SeqCst),
            2,
            "the watch loop did not reconnect, so node and endpoint changes would stop \
             reaching the dataplane"
        );
        assert!(
            seen.try_recv().is_ok(),
            "the reconnected watch delivered no event"
        );
    };
    tokio::select! {
        r = watch => panic!("run_list_watch returned: {r:?}"),
        () = scenario => {}
    }
}
