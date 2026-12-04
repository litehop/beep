//! Request cost of publishing a Service's ingress, counted at a fake apiserver.

mod support;

use std::net::{IpAddr, Ipv4Addr};

use beep_controller::status::{ensure_node_ingress, ConditionSync};
use hyper::Method;
use serde_json::{json, Value};

const NODE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

fn service_with_ingress(ips: &[&str]) -> Value {
    let ingress: Vec<Value> = ips.iter().map(|ip| json!({ "ip": ip })).collect();
    json!({
        "metadata": {"name": "web", "namespace": "default", "resourceVersion": "7"},
        "status": {"loadBalancer": {"ingress": ingress}},
    })
}

async fn publish(server: &support::Server, seed: Value) {
    ensure_node_ingress(
        &server.client(),
        "default",
        "web",
        &[NODE_IP],
        &[NODE_IP],
        Some(seed),
        ConditionSync {
            fronted: true,
            notices: &[],
            node: "node-a",
        },
    )
    .await
    .unwrap();
}

fn methods(server: &support::Server) -> Vec<Method> {
    server
        .st
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(m, _)| m.clone())
        .collect()
}

// Every node's PATCH comes back to all N nodes as a MODIFIED watch event; if
// each of those GETs the Service again to learn what the event already said,
// one Service change costs O(N^2) apiserver reads.
#[tokio::test]
async fn watch_event_already_showing_our_ingress_costs_no_apiserver_request() {
    let server = support::Server::start().await;
    publish(&server, service_with_ingress(&["10.0.0.1", "10.0.0.2"])).await;
    assert_eq!(methods(&server), Vec::<Method>::new());
}

// The early-out must not swallow a real change: an event whose ingress lacks
// this node's address still gets published, with no GET first.
#[tokio::test]
async fn watch_event_missing_our_ingress_is_published_without_a_get() {
    let server = support::Server::start().await;
    publish(&server, service_with_ingress(&["10.0.0.2"])).await;
    assert_eq!(methods(&server), vec![Method::PATCH]);
}
