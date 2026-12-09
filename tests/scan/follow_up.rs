use super::execute;
use crate::model::active_probe::ProbeKind;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Instant;

#[tokio::test]
async fn every_registered_operation_rejects_an_expired_deadline_before_socket_work() {
    for kind in ProbeKind::ALL {
        let error = execute(
            kind,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 9000),
            Instant::now(),
        )
        .await
        .unwrap_err();
        assert_eq!(error, "Probe deadline reached");
    }
}
