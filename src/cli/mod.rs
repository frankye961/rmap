//! CLI parsing, with port and target validation separated from option handling.

use std::path::PathBuf;
use std::slice::Iter;
use std::time::Duration;

mod config;
mod help;
mod ports;
mod targets;

use crate::model::ScanMode;
use crate::model::active_probe::ActiveProbeConfig;
use crate::settings::{
    DEFAULT_ACTIVE_MAX_PROBES, DEFAULT_ACTIVE_TIMEOUT_MS, MAX_ACTIVE_TIMEOUT_MS,
};
use crate::settings::{DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT_MS, MAX_CONCURRENCY};
pub use config::CliConfig;
pub use help::usage;

#[derive(Default)]
struct Options {
    target: Option<Vec<String>>,
    ports: Option<Vec<String>>,
    open_only: Option<bool>,
    exclude_ports_seen: bool,
    timeout: Option<Duration>,
    use_ai: bool,
    active: bool,
    active_max_probes: Option<usize>,
    active_timeout: Option<Duration>,
    concurrency: Option<usize>,
    mode: Option<ScanMode>,
    use_syn: bool,
    use_ack: bool,
    use_fin: bool,
    report_dir: Option<PathBuf>,
}

pub fn parse_cli(args: &[String]) -> Result<CliConfig, String> {
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        options.parse_option(flag, &mut args)?;
    }
    options.finish()
}

impl Options {
    fn parse_option(&mut self, flag: &str, args: &mut Iter<'_, String>) -> Result<(), String> {
        match flag {
            "--tcp" | "--udp" => self.set_mode(flag),
            "--syn" => set_flag(&mut self.use_syn, flag),
            "--ack" => set_flag(&mut self.use_ack, flag),
            "--fin" => set_flag(&mut self.use_fin, flag),
            "--ai" => set_flag(&mut self.use_ai, flag),
            "--active" => set_flag(&mut self.active, flag),
            "--active-max-probes" => {
                let value = next_value(args, flag)?
                    .parse::<usize>()
                    .map_err(|_| "--active-max-probes must be an integer from 1 to 65535")?;
                if !(1..=usize::from(u16::MAX)).contains(&value) {
                    return Err("--active-max-probes must be between 1 and 65535".into());
                }
                set_once(&mut self.active_max_probes, value, flag)
            }
            "--active-timeout-ms" => {
                let value = next_value(args, flag)?
                    .parse::<u64>()
                    .map_err(|_| "--active-timeout-ms must be a positive integer")?;
                if !(1..=MAX_ACTIVE_TIMEOUT_MS).contains(&value) {
                    return Err(format!(
                        "--active-timeout-ms must be between 1 and {MAX_ACTIVE_TIMEOUT_MS}"
                    ));
                }
                set_once(&mut self.active_timeout, Duration::from_millis(value), flag)
            }
            "--report-dir" => {
                let value = next_value(args, flag)?;
                if value.trim().is_empty() || value.starts_with("--") {
                    return Err("--report-dir requires a directory path".into());
                }
                set_once(&mut self.report_dir, PathBuf::from(value), flag)
            }
            "--target" => {
                let targets = targets::parse_targets(next_value(args, flag)?)?;
                set_once(&mut self.target, targets, flag)
            }
            "--ports" => {
                let value = next_value(args, flag)?;
                let ports = ports::parse_ports(value)?;
                self.open_only = Some(value.contains('-'));
                set_once(&mut self.ports, ports, flag)
            }
            "--exclude-ports" => self.exclude_ports(args),
            "--timeout-ms" => {
                let timeout = parse_timeout(next_value(args, flag)?)?;
                set_once(&mut self.timeout, timeout, flag)
            }
            "--concurrency" => {
                let limit = parse_concurrency(next_value(args, flag)?)?;
                set_once(&mut self.concurrency, limit, flag)
            }
            _ => Err(format!("Unknown option: {flag}")),
        }
    }

    fn set_mode(&mut self, flag: &str) -> Result<(), String> {
        let selected = if flag == "--tcp" {
            ScanMode::Tcp
        } else {
            ScanMode::Udp
        };
        if self.mode.replace(selected).is_some() {
            return Err("Specify --tcp or --udp only once; they cannot be combined".into());
        }
        Ok(())
    }

    fn exclude_ports(&mut self, args: &mut Iter<'_, String>) -> Result<(), String> {
        set_flag(&mut self.exclude_ports_seen, "--exclude-ports")?;
        let ports = self
            .ports
            .as_mut()
            .ok_or("--exclude-ports requires --ports to be specified first")?;
        let value = args
            .next()
            .filter(|value| !value.starts_with("--"))
            .ok_or("Missing value for --exclude-ports")?;
        let excluded = ports::parse_ports(value)?;
        ports.retain(|port| !excluded.contains(port));
        if ports.is_empty() {
            return Err("--exclude-ports leaves no ports to scan".into());
        }
        Ok(())
    }

    fn finish(self) -> Result<CliConfig, String> {
        if usize::from(self.use_syn) + usize::from(self.use_ack) + usize::from(self.use_fin) > 1 {
            return Err("Select only one TCP technique: --syn, --ack, or --fin".into());
        }
        let mode = if self.use_syn {
            if self.mode == Some(ScanMode::Udp) {
                return Err("--syn applies to TCP and cannot be combined with --udp".into());
            }
            ScanMode::Syn
        } else if self.use_ack {
            if self.mode == Some(ScanMode::Udp) {
                return Err("--ack applies to TCP and cannot be combined with --udp".into());
            }
            ScanMode::Ack
        } else if self.use_fin {
            if self.mode == Some(ScanMode::Udp) {
                return Err("--fin applies to TCP and cannot be combined with --udp".into());
            }
            ScanMode::Fin
        } else {
            self.mode.unwrap_or(ScanMode::Tcp)
        };
        if self.active && !self.use_ai {
            return Err(
                "--active requires --ai; --ai alone never enables active follow-up probes".into(),
            );
        }
        if self.active && !matches!(mode, ScanMode::Tcp | ScanMode::Syn) {
            return Err("--active requires TCP connect or SYN scan evidence".into());
        }
        if !self.active && (self.active_max_probes.is_some() || self.active_timeout.is_some()) {
            return Err("Active probe limits require --active".into());
        }
        Ok(CliConfig {
            target: self.target.ok_or("Missing --target")?,
            ports: self
                .ports
                .unwrap_or_else(|| (1..=u16::MAX).map(|port| port.to_string()).collect()),
            open_only: self.open_only.unwrap_or(true),
            timeout: self
                .timeout
                .unwrap_or(Duration::from_millis(DEFAULT_TIMEOUT_MS)),
            mode,
            use_ai: self.use_ai,
            active: self.active.then_some(ActiveProbeConfig {
                max_actions: self.active_max_probes.unwrap_or(DEFAULT_ACTIVE_MAX_PROBES),
                session_timeout: self
                    .active_timeout
                    .unwrap_or(Duration::from_millis(DEFAULT_ACTIVE_TIMEOUT_MS)),
            }),
            concurrency: self.concurrency.unwrap_or(DEFAULT_CONCURRENCY),
            report_dir: self.report_dir,
        })
    }
}

fn next_value<'a>(args: &mut Iter<'a, String>, flag: &str) -> Result<&'a str, String> {
    args.next()
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("{flag} was given more than once"));
    }
    Ok(())
}

fn set_flag(slot: &mut bool, flag: &str) -> Result<(), String> {
    if *slot {
        return Err(format!("{flag} was given more than once"));
    }
    *slot = true;
    Ok(())
}

fn parse_timeout(value: &str) -> Result<Duration, String> {
    let milliseconds = value
        .parse::<u64>()
        .map_err(|_| "--timeout-ms must be a positive integer")?;
    if milliseconds == 0 {
        return Err("--timeout-ms must be greater than zero".into());
    }
    Ok(Duration::from_millis(milliseconds))
}

fn parse_concurrency(value: &str) -> Result<usize, String> {
    let limit = value
        .parse::<usize>()
        .map_err(|_| format!("--concurrency must be an integer from 1 to {MAX_CONCURRENCY}"))?;
    if !(1..=MAX_CONCURRENCY).contains(&limit) {
        return Err(format!(
            "--concurrency must be between 1 and {MAX_CONCURRENCY}"
        ));
    }
    Ok(limit)
}

#[cfg(test)]
#[path = "../../tests/cli/parsing.rs"]
mod tests;
