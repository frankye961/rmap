//! Adapt existing RPC encoders/parsers; advertised registrations never expand scan scope.
use super::{ProbeContext, ProbeFuture, ServiceProbe};
use crate::mapper::service_information::map_portmapper_dump_service;
use crate::model::active_probe::{ProbeKind, ProbeResponse};
use crate::model::rpc::RpcMapping;
use crate::model::service_information::ServiceInformation;
use crate::scan::{nfs, probe, rpc};
use std::time::Instant;

type ParsedReply = (ServiceInformation, Option<Vec<RpcMapping>>);
pub(super) struct PortmapperNull;
pub(super) struct PortmapperDump;
pub(super) struct NfsNull;

impl ServiceProbe for PortmapperNull {
    fn kind(&self) -> ProbeKind {
        ProbeKind::PortmapperNull
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(exchange(context, self.kind()))
    }
}
impl ServiceProbe for PortmapperDump {
    fn kind(&self) -> ProbeKind {
        ProbeKind::PortmapperDump
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(exchange(context, self.kind()))
    }
}
impl ServiceProbe for NfsNull {
    fn kind(&self) -> ProbeKind {
        ProbeKind::NfsNull
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(exchange(context, self.kind()))
    }
}

async fn exchange(context: ProbeContext, kind: ProbeKind) -> Result<ProbeResponse, String> {
    context.remaining()?;
    let started = Instant::now();
    let xid = getrandom::u32()
        .map_err(|error| format!("RPC transaction ID generation failed: {error}"))?;
    let mut evidence = probe::evidence(kind.name());
    evidence.request = request(kind, xid);
    let result = rpc::exchange_rpc_call(
        context.endpoint.into(),
        &evidence.request,
        context.deadline.into(),
        rpc::MAX_REPLY_BYTES,
    )
    .await;
    let parsed = result.and_then(|reply| {
        evidence.response = reply;
        parse(kind, &evidence.response, xid)
    });
    let (information, mappings) = match parsed {
        Ok((information, mappings)) => (Ok(information), mappings),
        Err(error) => (Err(error), None),
    };
    let mut outcome = probe::finish(evidence, information, started);
    outcome.rpc_mappings = mappings;
    Ok(outcome.into())
}

fn request(kind: ProbeKind, xid: u32) -> Vec<u8> {
    match kind {
        ProbeKind::PortmapperNull => rpc::build_portmapper_null_call(xid),
        ProbeKind::PortmapperDump => rpc::build_portmapper_dump_call(xid),
        ProbeKind::NfsNull => nfs::build_nfs_null_call(xid),
        _ => unreachable!("RPC adapter accepts only registered RPC operations"),
    }
}

fn parse(kind: ProbeKind, reply: &[u8], xid: u32) -> Result<ParsedReply, String> {
    match kind {
        ProbeKind::PortmapperNull => rpc::response_information(reply, xid).map(|info| (info, None)),
        ProbeKind::NfsNull => nfs::response_information(reply, xid).map(|info| (info, None)),
        ProbeKind::PortmapperDump => {
            let mappings = rpc::parse_portmapper_dump_reply(reply, xid, rpc::MAX_DUMP_ENTRIES)?;
            Ok((map_portmapper_dump_service(mappings.len()), Some(mappings)))
        }
        _ => unreachable!("RPC adapter accepts only registered RPC operations"),
    }
}

#[cfg(test)]
#[path = "../../../tests/scan/probe_rpc.rs"]
mod tests;
