//! FIN entry-point validation that returns before creating sockets or sending packets.

use super::scan_port;
use crate::model::{PortStatus, ScanMode};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

#[tokio::test]
async fn unsupported_target_preserves_fin_method_without_claiming_a_remote_state() {
    let target = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0));
    let started = Instant::now();
    let result = scan_port(target, Duration::from_secs(1)).await;

    assert_eq!(result.port, 443);
    assert_eq!(result.method, ScanMode::Fin);
    assert_eq!(result.transport, ScanMode::Tcp);
    assert_eq!(result.status, PortStatus::Unknown);
    assert!(result.elapsed <= started.elapsed());
    assert_eq!(
        result.error.as_deref(),
        Some("FIN probing supports IPv4 only; IPv6 is not supported")
    );
    assert!(result.observation.is_none());
    assert!(result.service.is_none());
    assert!(result.banner.is_none());
    assert!(result.service_information.is_none());
    assert!(result.rpc_mappings.is_none());
}
