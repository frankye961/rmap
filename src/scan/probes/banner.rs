use super::{ProbeContext, ProbeFuture, ServiceProbe};
use crate::model::active_probe::ProbeKind;
use crate::model::service_probe::ServiceProbeOutcome;
use crate::scan::{identify, probe, tcp};
use std::net::SocketAddr;
use std::time::Instant;

pub(super) struct TcpGreeting;
impl ServiceProbe for TcpGreeting {
    fn kind(&self) -> ProbeKind {
        ProbeKind::TcpBanner
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(async move {
            Ok(banner(context.endpoint.into(), context.deadline)
                .await
                .into())
        })
    }
}

async fn banner(target: SocketAddr, deadline: Instant) -> ServiceProbeOutcome {
    let started = Instant::now();
    let mut evidence = probe::evidence("tcp_banner");
    let result = async {
        let stream = probe::connect(target, deadline.into()).await?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("Banner deadline reached")?;
        let (reason, bytes) = tcp::read_banner(stream, remaining).await;
        evidence.response = bytes.unwrap_or_default();
        let information = identify::identify_service(&evidence.response);
        if !reason.is_empty() {
            evidence.error = Some(reason);
        }
        Ok(information)
    }
    .await;
    let information = match result {
        Ok(info) => info,
        Err(error) => {
            evidence.error = Some(error);
            None
        }
    };
    evidence.elapsed = started.elapsed();
    ServiceProbeOutcome {
        rpc_mappings: None,
        information,
        evidence,
    }
}
