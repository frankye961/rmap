//! Selected provider adapter. Add tested backends here; multi-provider routing is future work.
mod deepseek;
pub(super) use deepseek::{completion_parameters, connect};
