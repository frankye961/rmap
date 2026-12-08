//! Entry point and orchestration of scanning, reporting, and optional AI analysis.

use std::env;
use std::path::{Path, PathBuf};
use std::process;

use model::assessment::{AssessmentRecord, TargetAssessment};
use report::assessment_ai::{AiReport, render_ai_section};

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
    if let Some(active) = config.active {
        return assessment::capture_targets_with_processing(
            &mut record,
            |address, settings| scan_target(address, settings, &ports),
            |run_id, version, settings, target| {
                present_active_target(
                    config,
                    active,
                    (run_id, version, settings),
                    target,
                    ai_config.as_ref(),
                )
            },
            |_, _| Ok(()),
        );
    }
    assessment::capture_targets(
        &mut record,
        |address, settings| scan_target(address, settings, &ports),
        |record, target| present_target(config, record, target, ai_config.as_ref()),
    )
}

fn present_active_target(
    config: &cli::CliConfig,
    active: model::active_probe::ActiveProbeConfig,
    context: (&str, &str, &model::assessment::AssessmentSettings),
    target: &mut TargetAssessment,
    ai_config: Option<&ai::config::AiConfig>,
) -> Result<(), String> {
    let (run_id, version, settings) = context;
    let export = save_target_report(
        config.report_dir.as_deref(),
        run_id,
        version,
        settings,
        target,
    );
    report::print_results(
        &target.target.to_string(),
        &target.results,
        config.open_only,
        config.mode,
    );
    let path = export?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("Could not initialize active-assessment runtime: {error}"))?;
    runtime.block_on(assessment::active::assess_target(
        active,
        settings,
        target,
        |endpoints, deadline| async move {
            match ai_config {
                Some(config) => ai::probes::propose(config, endpoints, deadline).await,
                None => Err(
                    "AI configuration unavailable; no active probe was authorized by a model plan"
                        .into(),
                ),
            }
        },
    ))?;
    drop(runtime);
    report::print_coverage(target);
    report::print_probe_outcomes(&target.probe_outcomes);
    if let Some(path) = path.as_deref() {
        assessment::export::append_report_section(path, &report::render_active_sections(target))?;
    }
    finish_target_report(path.as_deref(), true, || match ai_config {
        Some(config) => ai::service::analyze_assessment(config, target),
        None => Err(
            "AI configuration unavailable; measured results and active coverage are retained"
                .into(),
        ),
    })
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
    report::print_probe_outcomes(&target.probe_outcomes);
    // Keep measured results visible even if saving failed, then stop before AI or another target.
    let report_path = export_result?;
    finish_target_report(report_path.as_deref(), config.use_ai, || match ai_config {
        Some(config) => analyze_target(&address, config, &target.results),
        None => Err(
            "AI configuration is unavailable; see the configuration error in the console".into(),
        ),
    })
}

fn finish_target_report(
    path: Option<&Path>,
    ai_requested: bool,
    analyze: impl FnOnce() -> Result<model::AiAnalysis, String>,
) -> Result<(), String> {
    let analysis = if ai_requested { Some(analyze()) } else { None };
    let state = match &analysis {
        None => AiReport::NotRequested,
        Some(Ok(analysis)) => {
            report::print_ai_analysis(analysis);
            AiReport::Available(analysis)
        }
        Some(Err(error)) => {
            eprintln!("\nAI analysis unavailable: {error}");
            AiReport::Unavailable(error)
        }
    };
    if let Some(path) = path {
        assessment::export::append_report_section(path, &render_ai_section(state))?;
    }
    Ok(())
}

fn save_assessment_report(
    directory: Option<&Path>,
    record: &AssessmentRecord,
    target: &TargetAssessment,
) -> Result<Option<PathBuf>, String> {
    save_target_report(
        directory,
        &record.run_id,
        &record.tool_version,
        &record.settings,
        target,
    )
}

fn save_target_report(
    directory: Option<&Path>,
    run_id: &str,
    version: &str,
    settings: &model::assessment::AssessmentSettings,
    target: &TargetAssessment,
) -> Result<Option<PathBuf>, String> {
    let Some(directory) = directory else {
        return Ok(None);
    };
    let markdown = report::assessment::render_target_assessment(run_id, version, settings, target);
    let path = assessment::export::save_target_report(directory, run_id, target.target, &markdown)?;
    eprintln!("Assessment report saved to {}", path.display());
    Ok(Some(path))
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

fn analyze_target(
    target: &str,
    config: &ai::config::AiConfig,
    results: &[model::ScanResult],
) -> Result<model::AiAnalysis, String> {
    eprintln!(
        "Starting AI web research and interpretation for {target} (session timeout: {} ms).",
        config.timeout.as_millis()
    );
    ai::service::analyze(config, results)
}
