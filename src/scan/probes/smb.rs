use super::{ProbeContext, ProbeFuture, ServiceProbe};
use crate::model::active_probe::ProbeKind;
use crate::scan::{probe, smb};
use std::time::Instant;

pub(super) struct SmbNegotiate;
impl ServiceProbe for SmbNegotiate {
    fn kind(&self) -> ProbeKind {
        ProbeKind::SmbNegotiate
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(async move {
            context.remaining()?;
            let started = Instant::now();
            let guid = smb::client_guid()?;
            let message_id = smb::INITIAL_MESSAGE_ID;
            let request = smb::build_smb_negotiate_request(message_id, guid)?;
            let mut evidence = probe::evidence("smb2");
            evidence.request = smb::encode_smb2_request(&request)?;
            let frame = smb::frame_smb_message(&evidence.request)?;
            let result = smb::exchange_smb_call(
                context.endpoint.into(),
                &frame,
                context.deadline.into(),
                smb::MAX_REPLY_BYTES,
            )
            .await
            .and_then(|reply| {
                evidence.response = reply;
                smb::response_information(&evidence.response, message_id)
            });
            Ok(probe::finish(evidence, result, started).into())
        })
    }
}
