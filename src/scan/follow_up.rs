//! Fixed protocol operations exposed to AI; no arbitrary payloads, commands, or scope expansion.
use super::{http, identify, kafka, mqtt, probe, tcp};
use crate::model::active_probe::{ProbeKind, ProbeResponse};
use crate::model::service_probe::ServiceProbeOutcome;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::Instant;

pub(crate) async fn execute(
    kind: ProbeKind,
    target: SocketAddrV4,
    deadline: Instant,
) -> Result<ProbeResponse, String> {
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or("Probe deadline reached")?;
    let work = async {
        match kind {
            ProbeKind::HttpHead => http::execute_http_head(target, deadline)
                .await
                .map(ProbeResponse::from),
            ProbeKind::MqttConnect => Ok(mqtt::probe(target.into(), timeout).await.into()),
            ProbeKind::KafkaApiVersions => Ok(kafka::probe(target.into(), timeout).await.into()),
            ProbeKind::TcpBanner => Ok(banner(target.into(), deadline).await.into()),
        }
    };
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), work)
        .await
        .map_err(|_| "Probe deadline reached")?;
    if Instant::now() >= deadline {
        return Err("Probe deadline reached".into());
    }
    result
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
        information,
        evidence,
    }
}

#[cfg(test)]
#[path = "../../tests/scan/follow_up.rs"]
mod tests;
