use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::{Barrier, Semaphore};

use super::run;
use crate::model::{PortStatus, ScanMode, ScanResult};

#[test]
fn incomplete_batch_preserves_collected_results_in_requested_order() {
    let mut first = result(target(22));
    first.banner = Some(vec![0xff, b'A']);
    let allocation = first.banner.as_ref().unwrap().as_ptr();
    let failure =
        super::finish_results(vec![Some(first), None, Some(result(target(443)))]).unwrap_err();

    assert_eq!(failure.error, "A scan result is missing");
    assert_eq!(
        failure
            .results
            .iter()
            .map(|result| result.port)
            .collect::<Vec<_>>(),
        [22, 443]
    );
    assert_eq!(
        failure.results[0].banner.as_ref().unwrap().as_ptr(),
        allocation
    );
    assert_eq!(
        failure.results[0].banner.as_deref(),
        Some(&[0xff, b'A'][..])
    );
}

fn target(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn result(target: SocketAddr) -> ScanResult {
    ScanResult {
        port: target.port(),
        method: ScanMode::Tcp,
        transport: ScanMode::Tcp,
        status: PortStatus::Open,
        service: None,
        elapsed: Duration::ZERO,
        error: None,
        observation: None,
        banner: None,
        service_information: None,
        rpc_mappings: None,
        http_response: None,
        probe_evidence: None,
    }
}

#[tokio::test]
async fn probes_overlap_without_exceeding_the_worker_limit() {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(3));
    let targets: Vec<_> = (1..=6).map(target).collect();
    let mut completed = Vec::new();
    let results = run(
        &targets,
        3,
        ScanMode::Tcp,
        |target| {
            let active = active.clone();
            let peak = peak.clone();
            let barrier = barrier.clone();
            async move {
                let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(count, Ordering::SeqCst);
                barrier.wait().await;
                active.fetch_sub(1, Ordering::SeqCst);
                result(target)
            }
        },
        |count, _| completed.push(count),
    )
    .await
    .unwrap();
    assert_eq!(peak.load(Ordering::SeqCst), 3);
    assert_eq!(results.len(), 6);
    assert_eq!(completed, [1, 2, 3, 4, 5, 6]);
}

#[tokio::test]
async fn reports_completion_immediately_but_returns_requested_order_and_duplicates() {
    let release = Arc::new(Semaphore::new(0));
    let targets = [target(80), target(22), target(80)];
    let mut completion_order = Vec::new();
    let results = run(
        &targets,
        2,
        ScanMode::Tcp,
        |target| {
            let release = release.clone();
            async move {
                if target.port() == 80 {
                    tokio::time::timeout(Duration::from_secs(3), release.acquire())
                        .await
                        .unwrap()
                        .unwrap()
                        .forget();
                }
                result(target)
            }
        },
        |_, result| {
            completion_order.push(result.port);
            if result.port == 22 {
                release.add_permits(2);
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(completion_order[0], 22);
    assert_eq!(
        results.iter().map(|result| result.port).collect::<Vec<_>>(),
        [80, 22, 80]
    );
    assert!(
        results
            .iter()
            .all(|result| result.status == PortStatus::Open)
    );
}

#[tokio::test]
async fn one_worker_is_sequential_and_a_panicking_probe_keeps_other_results() {
    let targets = [target(80), target(22), target(443)];
    let mut order = Vec::new();
    let results = run(
        &targets,
        1,
        ScanMode::Tcp,
        |target| async move {
            if target.port() == 22 {
                panic!("simulated probe failure");
            }
            result(target)
        },
        |_, result| order.push(result.port),
    )
    .await
    .unwrap();
    assert_eq!(order, [80, 22, 443]);
    assert_eq!(results[0].status, PortStatus::Open);
    assert_eq!(results[1].status, PortStatus::Unknown);
    assert!(results[1].error.as_deref().unwrap().contains("failed"));
    assert_eq!(results[2].status, PortStatus::Open);
}

#[tokio::test]
async fn zero_workers_is_rejected_and_empty_inputs_need_no_workers() {
    assert!(
        run(
            &[target(80)],
            0,
            ScanMode::Tcp,
            |_| async { panic!("no probe expected") },
            |_, _| {}
        )
        .await
        .is_err()
    );
    assert!(
        run(
            &[],
            256,
            ScanMode::Tcp,
            |_| async { panic!("no probe expected") },
            |_, _| {}
        )
        .await
        .unwrap()
        .is_empty()
    );
}

#[tokio::test]
async fn ack_worker_keeps_tcp_transport_and_other_results_when_a_task_fails() {
    let targets = [target(80), target(22), target(443)];
    let mut completed = 0;
    let results = run(
        &targets,
        2,
        ScanMode::Ack,
        |target| async move {
            if target.port() == 22 {
                panic!("fixture ACK task failure");
            }
            ScanResult::new(
                target.port(),
                ScanMode::Ack,
                PortStatus::Unfiltered,
                Duration::ZERO,
            )
        },
        |count, _| completed = count,
    )
    .await
    .unwrap();
    assert_eq!(completed, 3);
    assert_eq!(
        results.iter().map(|result| result.port).collect::<Vec<_>>(),
        [80, 22, 443]
    );
    assert!(
        results
            .iter()
            .all(|result| result.transport == ScanMode::Tcp)
    );
    assert!(results.iter().all(|result| result.method == ScanMode::Ack));
    assert_eq!(results[0].status, PortStatus::Unfiltered);
    assert_eq!(results[1].status, PortStatus::Unknown);
    assert!(
        results[1]
            .error
            .as_deref()
            .unwrap()
            .contains("Probe task failed")
    );
    assert_eq!(results[2].status, PortStatus::Unfiltered);
}

#[tokio::test]
async fn failed_tasks_keep_the_requested_method_and_derived_transport_for_every_mode() {
    for (method, transport) in [
        (ScanMode::Tcp, ScanMode::Tcp),
        (ScanMode::Udp, ScanMode::Udp),
        (ScanMode::Syn, ScanMode::Tcp),
        (ScanMode::Ack, ScanMode::Tcp),
        (ScanMode::Fin, ScanMode::Tcp),
    ] {
        let results = run(
            &[target(1883)],
            1,
            method,
            |_| async { panic!("fixture failed probe") },
            |completed, result| {
                assert_eq!(completed, 1);
                assert_eq!(result.method, method);
                assert_eq!(result.transport, transport);
            },
        )
        .await
        .unwrap();

        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result.port, 1883);
        assert_eq!(result.method, method);
        assert_eq!(result.transport, transport);
        assert_eq!(result.status, PortStatus::Unknown);
        assert_eq!(
            result.error.as_deref(),
            Some("Probe task failed; port state is undetermined")
        );
    }
}
