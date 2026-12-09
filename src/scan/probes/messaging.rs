use super::{ProbeContext, ProbeFuture, ServiceProbe};
use crate::model::active_probe::ProbeKind;

pub(super) struct MqttConnect;
pub(super) struct KafkaApiVersions;
impl ServiceProbe for MqttConnect {
    fn kind(&self) -> ProbeKind {
        ProbeKind::MqttConnect
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(async move {
            Ok(
                crate::scan::mqtt::probe(context.endpoint.into(), context.remaining()?)
                    .await
                    .into(),
            )
        })
    }
}
impl ServiceProbe for KafkaApiVersions {
    fn kind(&self) -> ProbeKind {
        ProbeKind::KafkaApiVersions
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(async move {
            Ok(
                crate::scan::kafka::probe(context.endpoint.into(), context.remaining()?)
                    .await
                    .into(),
            )
        })
    }
}
