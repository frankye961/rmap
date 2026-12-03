//! Bounded asynchronous probes with completion progress and ordered results.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Instant;

use tokio::task::JoinSet;

use crate::mapper::scan_result::map_probe_failure;
use crate::model::{ScanFailure, ScanMode, ScanResult};

pub(super) async fn run<F>(
    targets: &[SocketAddr],
    concurrency: usize,
    mode: ScanMode,
    probe: impl Fn(SocketAddr) -> F,
    mut on_result: impl FnMut(usize, &ScanResult),
) -> Result<Vec<ScanResult>, ScanFailure>
where
    F: Future<Output = ScanResult> + Send + 'static,
{
    if concurrency == 0 {
        return Err("Concurrency must be greater than zero".into());
    }
    let mut tasks = JoinSet::new();
    let mut pending = HashMap::new();
    let mut next = 0;
    let mut completed = 0;
    let mut results: Vec<Option<ScanResult>> = (0..targets.len()).map(|_| None).collect();

    loop {
        // Schedule only enough tasks to fill the available slots.
        while tasks.len() < concurrency && next < targets.len() {
            let target = targets[next];
            let started = Instant::now();
            let handle = tasks.spawn(probe(target));
            pending.insert(handle.id(), (next, target, started));
            next += 1;
        }
        let Some(finished) = tasks.join_next_with_id().await else {
            break;
        };
        let id = match &finished {
            Ok((id, _)) => *id,
            Err(error) => error.id(),
        };
        let Some((index, target, started)) = pending.remove(&id) else {
            return Err(ScanFailure {
                error: "A completed probe had no matching target".into(),
                results: results.into_iter().flatten().collect(),
            });
        };
        let result = match finished {
            Ok((_, result)) => result,
            Err(_) => failed_probe(target, mode, started),
        };
        completed += 1;
        on_result(completed, &result);
        results[index] = Some(result);
    }
    finish_results(results)
}

fn finish_results(results: Vec<Option<ScanResult>>) -> Result<Vec<ScanResult>, ScanFailure> {
    let incomplete = results.iter().any(Option::is_none);
    let results = results.into_iter().flatten().collect();
    if incomplete {
        Err(ScanFailure {
            error: "A scan result is missing".into(),
            results,
        })
    } else {
        Ok(results)
    }
}

fn failed_probe(target: SocketAddr, mode: ScanMode, started: Instant) -> ScanResult {
    map_probe_failure(
        target,
        mode,
        started.elapsed(),
        "Probe task failed; port state is undetermined".into(),
    )
}

#[cfg(test)]
#[path = "../../tests/scan/worker.rs"]
mod tests;
