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

#[test]
fn registry_metadata_names_and_kinds_are_complete_and_unique() {
    use super::{definition, registered};
    let probes = registered();
    assert_eq!(probes.len(), ProbeKind::ALL.len());
    let mut names = std::collections::HashSet::new();
    for kind in ProbeKind::ALL {
        let matches = probes
            .iter()
            .filter(|probe| probe.kind() == kind)
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 1);
        let metadata = matches[0].definition();
        assert_eq!(metadata.kind, kind);
        assert!(names.insert(kind.name()));
        assert_eq!(ProbeKind::from_name(kind.name()), Some(kind));
        assert!(!metadata.description.is_empty());
        assert!(!metadata.operation.is_empty());
        assert_eq!(definition(kind).label, metadata.label);
    }
}

#[tokio::test(start_paused = true)]
async fn shared_executor_bounds_any_trait_implementation_by_the_same_deadline() {
    use super::{ProbeContext, ProbeFuture, ServiceProbe};
    struct PendingProbe;
    impl ServiceProbe for PendingProbe {
        fn kind(&self) -> ProbeKind {
            ProbeKind::TcpBanner
        }
        fn run(&self, _: ProbeContext) -> ProbeFuture<'_> {
            Box::pin(std::future::pending())
        }
    }
    let context = ProbeContext {
        endpoint: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 9000),
        deadline: Instant::now() + std::time::Duration::from_secs(1),
    };
    let result = super::execute_with(&PendingProbe, context).await;
    assert_eq!(result.unwrap_err(), "Probe deadline reached");
}
