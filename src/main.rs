//! Entry point and orchestration of scanning, reporting, and optional AI analysis.

use std::env;
use std::process;

mod ai;
mod assessment;
mod cli;
mod mapper;
mod model;
mod report;
mod scan;
mod settings;
mod utils;

fn main() {
    report::print_banner();
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        println!("{}", cli::usage());
        return;
    }
    let config = cli::parse_cli(&args).unwrap_or_else(|error| {
        eprintln!("{error}\n{}", cli::usage());
        process::exit(2);
    });
    if let Err(error) = run(&config) {
        eprintln!("{error}");
        process::exit(1);
    }
}

fn run(config: &cli::CliConfig) -> Result<(), String> {
    let mut record = assessment::start_assessment(config)?;
    let ai_config = load_ai_config(config.use_ai);
    let port_strings: Vec<String> = record.settings.ports.iter().map(u16::to_string).collect();
    let ports: Vec<&str> = port_strings.iter().map(String::as_str).collect();
    assessment::capture_targets(
        &mut record,
        |address, settings| scan_target(address, settings, &ports),
        |target| {
            let address = target.target.to_string();
            report::print_results(&address, &target.results, config.open_only, config.mode);
            if let Some(ai_config) = ai_config.as_ref() {
                print_interpretation(&address, ai_config, &target.results);
            }
        },
    )
}

fn scan_target(
    address: std::net::Ipv4Addr,
    settings: &model::assessment::AssessmentSettings,
    ports: &[&str],
) -> model::ScanOutcome {
    let address = address.to_string();
    let mut progress = report::progress::ScanProgress::new(
        &address,
        settings.method,
        ports.len(),
        settings.timeout,
        settings.requested_concurrency,
    );
    scan::scan(
        settings.method,
        address,
        settings.timeout,
        ports,
        settings.requested_concurrency,
        |completed, result| progress.update(completed, result),
    )
}

fn load_ai_config(enabled: bool) -> Option<ai::config::AiConfig> {
    if !enabled {
        return None;
    }
    match ai::config::AiConfig::load() {
        Ok(config) => Some(config),
        Err(error) => {
            eprintln!("AI analysis unavailable: {error}");
            None
        }
    }
}

fn print_interpretation(
    target: &str,
    config: &ai::config::AiConfig,
    results: &[model::ScanResult],
) {
    eprintln!(
        "Starting AI web research and interpretation for {target} (session timeout: {} ms).",
        config.timeout.as_millis()
    );
    match ai::service::analyze(config, results) {
        Ok(analysis) => report::print_ai_analysis(&analysis),
        Err(error) => eprintln!("\nAI analysis unavailable: {error}"),
    }
}
