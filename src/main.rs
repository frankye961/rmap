//! Entry point and orchestration of scanning, reporting, and optional AI analysis.

use std::env;
use std::path::Path;
use std::process;

use model::assessment::{AssessmentRecord, TargetAssessment};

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
    if let Some(directory) = config.report_dir.as_deref()
        && !directory.is_dir()
    {
        return Err(format!(
            "Report directory '{}' must be an existing directory",
            directory.display(),
        ));
    }
    let mut record = assessment::start_assessment(config)?;
    let ai_config = load_ai_config(config.use_ai);
    let port_strings: Vec<String> = record.settings.ports.iter().map(u16::to_string).collect();
    let ports: Vec<&str> = port_strings.iter().map(String::as_str).collect();
    assessment::capture_targets(
        &mut record,
        |address, settings| scan_target(address, settings, &ports),
        |record, target| present_target(config, record, target, ai_config.as_ref()),
    )
}

fn present_target(
    config: &cli::CliConfig,
    record: &AssessmentRecord,
    target: &TargetAssessment,
    ai_config: Option<&ai::config::AiConfig>,
) -> Result<(), String> {
    let export_result = save_assessment_report(config.report_dir.as_deref(), record, target);
    let address = target.target.to_string();
    report::print_results(&address, &target.results, config.open_only, config.mode);
    // Keep measured results visible even if saving failed, then stop before AI or another target.
    export_result?;
    if let Some(ai_config) = ai_config {
        print_interpretation(&address, ai_config, &target.results);
    }
    Ok(())
}

fn save_assessment_report(
    directory: Option<&Path>,
    record: &AssessmentRecord,
    target: &TargetAssessment,
) -> Result<(), String> {
    let Some(directory) = directory else {
        return Ok(());
    };
    let markdown = report::assessment::render_target_assessment(
        &record.run_id,
        &record.tool_version,
        &record.settings,
        target,
    );
    let path = assessment::export::save_target_report(
        directory,
        &record.run_id,
        target.target,
        &markdown,
    )?;
    eprintln!("Assessment report saved to {}", path.display());
    Ok(())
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
