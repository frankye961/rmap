//! Fixed service-probe contract and registry, independent of AI providers and protocol parsers.
use crate::model::active_probe::{ProbeKind, ProbeResponse};
use std::future::Future;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::time::{Duration, Instant};

mod banner;
mod catalog;
mod http;
mod messaging;
mod rpc;
mod smb;
pub use catalog::{ProbeDefinition, definition};

pub type ProbeFuture<'a> = Pin<Box<dyn Future<Output = Result<ProbeResponse, String>> + Send + 'a>>;

#[derive(Clone, Copy)]
pub struct ProbeContext {
    pub endpoint: SocketAddrV4,
    pub deadline: Instant,
}
impl ProbeContext {
    pub fn remaining(self) -> Result<Duration, String> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| "Probe deadline reached".into())
    }
}

/// Implement this contract for each native operation. Scope/budget authorization stays outside it.
pub trait ServiceProbe: Sync {
    fn kind(&self) -> ProbeKind;
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_>;
    fn definition(&self) -> &'static ProbeDefinition {
        definition(self.kind())
    }
}

static PROBES: [&dyn ServiceProbe; 9] = [
    &http::HttpHead,
    &http::HttpsHead,
    &banner::TcpGreeting,
    &messaging::MqttConnect,
    &messaging::KafkaApiVersions,
    &rpc::PortmapperNull,
    &rpc::PortmapperDump,
    &rpc::NfsNull,
    &smb::SmbNegotiate,
];

pub fn registered() -> &'static [&'static dyn ServiceProbe] {
    &PROBES
}

pub fn lookup(kind: ProbeKind) -> &'static dyn ServiceProbe {
    PROBES
        .iter()
        .copied()
        .find(|probe| probe.kind() == kind)
        .expect("Every supported probe kind is registered")
}

/// Apply the same absolute deadline to every registered native implementation.
pub async fn execute(
    kind: ProbeKind,
    endpoint: SocketAddrV4,
    deadline: Instant,
) -> Result<ProbeResponse, String> {
    execute_with(lookup(kind), ProbeContext { endpoint, deadline }).await
}

async fn execute_with(
    probe: &dyn ServiceProbe,
    context: ProbeContext,
) -> Result<ProbeResponse, String> {
    context.remaining()?;
    let result = tokio::time::timeout_at(context.deadline.into(), probe.run(context))
        .await
        .map_err(|_| "Probe deadline reached")?;
    context.remaining()?;
    result
}

#[cfg(test)]
#[path = "../../../tests/scan/follow_up.rs"]
mod tests;
