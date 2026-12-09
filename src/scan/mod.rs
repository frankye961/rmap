//! Validate targets and dispatch bounded concurrent TCP connect, SYN, ACK, FIN, or UDP probes.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::model::{ScanFailure, ScanMode, ScanOutcome, ScanResult};
use crate::settings::MAX_CONCURRENCY;

pub(crate) use probes::execute;
pub(crate) mod probes;

mod ack;
mod fin;
mod http;
mod identify;
mod kafka;
mod mqtt;
mod nfs;
mod probe;
mod raw_tcp;
mod resources;
mod rpc;
mod smb;
mod syn;
#[path = "tcp/mod.rs"]
mod tcp;
mod udp;
mod worker;

pub fn scan(
    mode: ScanMode,
    address: String,
    timeout: Duration,
    ports: &[&str],
    concurrency: usize,
    on_result: impl FnMut(usize, &ScanResult),
) -> ScanOutcome {
    let mut effective_concurrency = None;
    let result = scan_results(
        mode,
        address,
        timeout,
        ports,
        concurrency,
        on_result,
        &mut effective_concurrency,
    );
    ScanOutcome {
        effective_concurrency,
        result,
    }
}

/// Keep metadata from the actual budget calculation, including later scheduler failures.
fn scan_results(
    mode: ScanMode,
    address: String,
    timeout: Duration,
    ports: &[&str],
    concurrency: usize,
    on_result: impl FnMut(usize, &ScanResult),
    effective_concurrency: &mut Option<usize>,
) -> Result<Vec<ScanResult>, ScanFailure> {
    if timeout.is_zero() {
        return Err("Scan timeout must be greater than zero".into());
    }
    if !(1..=MAX_CONCURRENCY).contains(&concurrency) {
        return Err(format!("Concurrency must be between 1 and {MAX_CONCURRENCY}").into());
    }
    let targets = targets(&address, ports)?;
    match mode {
        ScanMode::Syn | ScanMode::Ack | ScanMode::Fin => raw_tcp::socket::check_available()?,
        ScanMode::Tcp | ScanMode::Udp => {}
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("Could not initialize scan runtime: {error}"))?;
    let requested = concurrency.min(targets.len().max(1));
    let concurrency = resources::concurrency_limit(mode, requested)?;
    *effective_concurrency = Some(concurrency);
    if concurrency < requested {
        eprintln!(
            "Reducing concurrent probes from {requested} to {concurrency} to leave file descriptors available."
        );
    }
    runtime.block_on(worker::run(
        &targets,
        concurrency,
        mode,
        move |target| async move {
            match mode {
                ScanMode::Tcp => tcp::scan_port(target, timeout).await,
                ScanMode::Udp => udp::scan_port(target, timeout).await,
                ScanMode::Syn => syn::scan_port(target, timeout).await,
                ScanMode::Ack => ack::scan_port(target, timeout).await,
                ScanMode::Fin => fin::scan_port(target, timeout).await,
            }
        },
        on_result,
    ))
}

fn targets(address: &str, ports: &[&str]) -> Result<Vec<SocketAddr>, String> {
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| "Target must be an IPv4 address")?;
    ports
        .iter()
        .map(|port| {
            let number = port
                .parse::<u16>()
                .map_err(|_| format!("Invalid port: {port}"))?;
            if number == 0 {
                return Err("Ports must be between 1 and 65535".into());
            }
            Ok(SocketAddr::from((address, number)))
        })
        .collect()
}

#[cfg(test)]
#[path = "../../tests/scan/dispatch.rs"]
mod tests;
