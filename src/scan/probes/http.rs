use super::{ProbeContext, ProbeFuture, ServiceProbe};
use crate::model::active_probe::ProbeKind;

pub(super) struct HttpHead;
pub(super) struct HttpsHead;
impl ServiceProbe for HttpHead {
    fn kind(&self) -> ProbeKind {
        ProbeKind::HttpHead
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(async move {
            crate::scan::http::execute_http_head(context.endpoint, context.deadline)
                .await
                .map(Into::into)
        })
    }
}
impl ServiceProbe for HttpsHead {
    fn kind(&self) -> ProbeKind {
        ProbeKind::HttpsHead
    }
    fn run(&self, context: ProbeContext) -> ProbeFuture<'_> {
        Box::pin(async move {
            crate::scan::http::execute_https_head(context.endpoint, context.deadline)
                .await
                .map(Into::into)
        })
    }
}
