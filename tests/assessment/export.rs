use super::{save_target_report, write_report};
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use uuid::Uuid;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("rmap-report-test-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn saves_exact_markdown_bytes_at_the_expected_target_path() {
    let directory = TestDirectory::new();
    let target = Ipv4Addr::new(192, 0, 2, 10);
    let markdown = "# Assessment\r\n\r\nObserved service: café\n";

    let path = save_target_report(&directory.0, "fixture-run", target, markdown).unwrap();

    assert_eq!(path, directory.0.join("fixture-run_192.0.2.10.md"));
    assert_eq!(fs::read(path).unwrap(), markdown.as_bytes());
}

#[test]
fn saved_target_report_contains_follow_up_outcomes_before_the_ai_section() {
    use crate::assessment::probe_test_support::fixture;
    use crate::model::active_probe::ProbeOutcome;

    let directory = TestDirectory::new();
    let (request, settings, mut target, _) = fixture();
    target.probe_outcomes.push(ProbeOutcome::Rejected {
        request,
        reason: "Active probing disabled".into(),
    });
    let config = crate::cli::parse_cli(
        &["--target", "192.0.2.10", "--ports", "9000,9001"].map(String::from),
    )
    .unwrap();
    let mut record = crate::assessment::start_assessment(&config).unwrap();
    record.settings = settings;
    let path = crate::save_assessment_report(Some(&directory.0), &record, &target)
        .unwrap()
        .unwrap();
    crate::finish_target_report(Some(&path), false, || {
        panic!("Saving follow-up outcomes must not enable AI")
    })
    .unwrap();
    let markdown = fs::read_to_string(path).unwrap();
    assert!(markdown.contains("Recorded: 1; rejected: 1; HTTP responses: 0; errors: 0."));
    assert!(markdown.contains("Active probing disabled"));
    assert!(markdown.find("## Results").unwrap() < markdown.find("## Follow-up probes").unwrap());
    assert!(
        markdown.find("## Follow-up probes").unwrap()
            < markdown.find("## AI interpretation").unwrap()
    );
    assert!(markdown.contains("AI interpretation was not requested"));
    assert_eq!(target.probe_outcomes.len(), 1);
}

#[test]
fn active_cli_flow_saves_measurements_coverage_and_ai_unavailability_without_external_calls() {
    let directory = TestDirectory::new();
    let args = [
        "--target",
        "192.0.2.10",
        "--ports",
        "22-24",
        "--ai",
        "--active",
        "--report-dir",
    ]
    .map(String::from)
    .into_iter()
    .chain([directory.0.display().to_string()])
    .collect::<Vec<_>>();
    let config = crate::cli::parse_cli(&args).unwrap();
    let mut record = crate::assessment::start_assessment(&config).unwrap();
    crate::assessment::capture_targets_with_processing(
        &mut record,
        |_, settings| fixture_outcome(settings),
        |run_id, version, settings, target| {
            crate::present_active_target(
                &config,
                config.active.unwrap(),
                (run_id, version, settings),
                target,
                None,
            )
        },
        |record, target| {
            assert_eq!(record.targets.len(), 1);
            assert_eq!(target.results.len(), 3);
            let coverage = target.active_coverage.as_ref().unwrap();
            assert_eq!(coverage.ports.len(), 1);
            assert!(matches!(
                coverage.ports[0].status,
                crate::model::active_probe::CoverageStatus::NotAttempted { .. }
            ));
            Ok(())
        },
    )
    .unwrap();
    let path = directory.0.join(format!("{}_192.0.2.10.md", record.run_id));
    let markdown = fs::read_to_string(path).unwrap();
    assert!(markdown.contains("**Ports tested:** 3"));
    assert!(markdown.contains("| 23/tcp | Not attempted |"));
    assert!(markdown.contains("AI interpretation was requested but unavailable"));
    assert!(
        markdown.find("## Results").unwrap() < markdown.find("## Active HTTP coverage").unwrap()
    );
    assert!(
        markdown.find("## Active HTTP coverage").unwrap()
            < markdown.find("## AI interpretation").unwrap()
    );
    assert!(record.finished_at.is_some());
}

#[test]
fn refuses_to_overwrite_an_existing_report_and_preserves_its_contents() {
    let directory = TestDirectory::new();
    let target = Ipv4Addr::new(192, 0, 2, 10);
    let path = save_target_report(&directory.0, "fixture-run", target, "original report").unwrap();

    let error = save_target_report(&directory.0, "fixture-run", target, "replacement").unwrap_err();

    assert!(error.contains("Cannot create report"));
    assert!(error.contains(&path.display().to_string()));
    assert_eq!(fs::read_to_string(path).unwrap(), "original report");
}

#[test]
fn separate_targets_and_runs_do_not_collide() {
    let directory = TestDirectory::new();
    for (run, target, content) in [
        ("run-one", Ipv4Addr::new(192, 0, 2, 10), "first target"),
        ("run-one", Ipv4Addr::new(192, 0, 2, 11), "second target"),
        ("run-two", Ipv4Addr::new(192, 0, 2, 10), "repeated target"),
    ] {
        let path = save_target_report(&directory.0, run, target, content).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), content);
    }
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3);
}

#[test]
fn invalid_destinations_report_the_path_without_creating_directories() {
    let directory = TestDirectory::new();
    let regular_file = directory.0.join("regular-file");
    fs::write(&regular_file, "keep this file").unwrap();
    let missing = directory.0.join("missing");

    for output_dir in [&missing, &regular_file] {
        let error = save_target_report(output_dir, "fixture-run", Ipv4Addr::LOCALHOST, "report")
            .unwrap_err();
        let expected = output_dir.join("fixture-run_127.0.0.1.md");
        assert!(error.contains("Cannot create report"));
        assert!(error.contains(&expected.display().to_string()));
    }
    assert!(!missing.exists());
    assert_eq!(fs::read_to_string(regular_file).unwrap(), "keep this file");
}

#[test]
fn partial_write_failure_removes_the_incomplete_file_and_allows_retry() {
    let directory = TestDirectory::new();
    let path = directory.0.join("fixture-run_127.0.0.1.md");

    let error = write_report(&path, |file| {
        file.write_all(b"partial contents")?;
        Err(io::Error::other("fixture storage failure"))
    })
    .unwrap_err();

    assert!(error.contains("Cannot write report"));
    assert!(error.contains(&path.display().to_string()));
    assert!(error.contains("fixture storage failure"));
    assert!(!path.exists());
    save_target_report(&directory.0, "fixture-run", Ipv4Addr::LOCALHOST, "complete").unwrap();
    assert_eq!(fs::read_to_string(path).unwrap(), "complete");
}

#[test]
fn cleanup_failure_is_reported_alongside_the_original_write_error() {
    let directory = TestDirectory::new();
    let path = directory.0.join("report.md");

    let error = write_report(&path, |file| {
        file.write_all(b"partial contents")?;
        // Make removal fail deterministically without relying on OS permissions or disk exhaustion.
        fs::rename(&path, directory.0.join("partial.md"))?;
        fs::create_dir(&path)?;
        Err(io::Error::other("fixture storage failure"))
    })
    .unwrap_err();

    assert!(error.contains("fixture storage failure"));
    assert!(error.contains("cannot remove incomplete report"));
    assert!(error.contains(&path.display().to_string()));
    assert!(path.is_dir());
}

fn report_config(directory: &std::path::Path) -> crate::cli::CliConfig {
    let mut args = [
        "--target",
        "192.0.2.10,192.0.2.11,192.0.2.12",
        "--ports",
        "22-24",
        "--report-dir",
    ]
    .map(String::from)
    .to_vec();
    args.push(directory.display().to_string());
    crate::cli::parse_cli(&args).unwrap()
}

fn fixture_outcome(
    settings: &crate::model::assessment::AssessmentSettings,
) -> crate::model::ScanOutcome {
    use crate::model::{PortStatus, ScanOutcome, ScanResult};
    use std::time::Duration;

    ScanOutcome {
        effective_concurrency: Some(2),
        result: Ok(settings
            .ports
            .iter()
            .zip([PortStatus::Closed, PortStatus::Open, PortStatus::Unknown])
            .map(|(&port, status)| ScanResult::new(port, settings.method, status, Duration::ZERO))
            .collect()),
    }
}

#[test]
fn cli_saves_first_target_before_the_next_scan_and_skips_failed_or_unattempted_targets() {
    use crate::assessment::{capture_targets, start_assessment};
    use crate::model::{ScanFailure, ScanOutcome};

    let directory = TestDirectory::new();
    let config = report_config(&directory.0);
    assert!(config.open_only);
    let mut record = start_assessment(&config).unwrap();
    let first_path = directory.0.join(format!("{}_192.0.2.10.md", record.run_id));
    let mut attempts = 0;
    let error = capture_targets(
        &mut record,
        |_, settings| {
            attempts += 1;
            if attempts == 1 {
                fixture_outcome(settings)
            } else {
                assert_eq!(attempts, 2, "The third target must not be scanned");
                assert!(
                    first_path.is_file(),
                    "The first report must already be saved"
                );
                ScanOutcome {
                    effective_concurrency: Some(1),
                    result: Err(ScanFailure {
                        error: "fixture incomplete scan".into(),
                        results: fixture_outcome(settings).result.unwrap(),
                    }),
                }
            }
        },
        |record, target| crate::present_target(&config, record, target, None),
    )
    .unwrap_err();

    assert_eq!(error, "fixture incomplete scan");
    assert_eq!(attempts, 2);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    let markdown = fs::read_to_string(first_path).unwrap();
    assert!(markdown.contains(&record.run_id));
    assert!(markdown.contains(env!("CARGO_PKG_VERSION")));
    assert!(!markdown.contains("| 22 | TCP | closed |"));
    assert!(!markdown.contains("| 24 | TCP | undetermined |"));
    assert!(markdown.contains("| 23 | TCP | open | Not identified |"));
    assert!(markdown.contains("**Ports tested:** 3"));
    assert!(markdown.contains("**Ports observed open:** 1"));
    assert!(markdown.contains("**Effective concurrency:** 2"));
    assert!(record.finished_at.is_none());
    assert_eq!(record.targets.len(), 2);
    assert_eq!(record.targets[1].results.len(), 3);
}

#[test]
fn saving_failure_stops_later_targets_without_erasing_successful_scan_observations() {
    use crate::assessment::{capture_targets, start_assessment};

    let directory = TestDirectory::new();
    let config = report_config(&directory.0);
    let mut record = start_assessment(&config).unwrap();
    let blocked_path = directory.0.join(format!("{}_192.0.2.11.md", record.run_id));
    fs::create_dir(&blocked_path).unwrap();
    let mut attempts = 0;
    let error = capture_targets(
        &mut record,
        |_, settings| {
            attempts += 1;
            fixture_outcome(settings)
        },
        |record, target| crate::present_target(&config, record, target, None),
    )
    .unwrap_err();

    assert!(error.contains("Cannot create report"));
    assert!(error.contains(&blocked_path.display().to_string()));
    assert_eq!(attempts, 2);
    assert!(
        directory
            .0
            .join(format!("{}_192.0.2.10.md", record.run_id))
            .is_file()
    );
    assert!(record.targets[1].error.is_none());
    assert_eq!(record.targets[1].results.len(), 3);
    assert!(record.targets[1].finished_at.is_some());
    assert!(record.finished_at.is_none());
}

#[test]
fn absence_of_report_option_does_not_attempt_file_writes() {
    use crate::assessment::{capture_targets, start_assessment};

    let directory = TestDirectory::new();
    let mut config = report_config(&directory.0);
    config.report_dir = None;
    let mut record = start_assessment(&config).unwrap();
    capture_targets(
        &mut record,
        |_, settings| fixture_outcome(settings),
        |record, target| crate::present_target(&config, record, target, None),
    )
    .unwrap();

    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
    assert_eq!(record.targets.len(), 3);
    assert!(record.finished_at.is_some());
}

#[test]
fn cli_rejects_missing_report_directory_before_starting_any_scan() {
    let directory = TestDirectory::new();
    let missing = directory.0.join("missing");
    let config = report_config(&missing);

    let error = crate::run(&config).unwrap_err();

    assert!(error.contains("must be an existing directory"));
    assert!(error.contains(&missing.display().to_string()));
    assert!(!missing.exists());
}

#[test]
fn completed_ai_interpretation_is_appended_once_after_the_measured_report_is_saved() {
    let directory = TestDirectory::new();
    let path = save_target_report(
        &directory.0,
        "fixture",
        Ipv4Addr::LOCALHOST,
        "# Measured results\n",
    )
    .unwrap();
    let mut calls = 0;
    crate::finish_target_report(Some(&path), true, || {
        calls += 1;
        assert_eq!(fs::read_to_string(&path).unwrap(), "# Measured results\n");
        Ok(crate::model::AiAnalysis {
            interpretation: "Fixture defensive assessment".into(),
            candidates: vec![],
            web_sources: vec![],
            research_notes: vec!["Fixture research limitation".into()],
        })
    })
    .unwrap();

    let markdown = fs::read_to_string(path).unwrap();
    assert!(markdown.starts_with("# Measured results\n"));
    assert!(markdown.contains("Fixture defensive assessment"));
    assert!(markdown.contains("Fixture research limitation"));
    assert_eq!(markdown.matches("## AI interpretation").count(), 1);
    assert_eq!(calls, 1);
}

#[test]
fn failed_ai_analysis_keeps_measurements_and_records_its_unavailability() {
    let directory = TestDirectory::new();
    let path = save_target_report(
        &directory.0,
        "fixture",
        Ipv4Addr::LOCALHOST,
        "# Measured results\n",
    )
    .unwrap();
    crate::finish_target_report(Some(&path), true, || Err("fixture provider timeout".into()))
        .unwrap();

    let markdown = fs::read_to_string(path).unwrap();
    assert!(markdown.starts_with("# Measured results\n"));
    assert!(markdown.contains("requested but unavailable"));
    assert!(markdown.contains("fixture provider timeout"));
}

#[test]
fn disabled_ai_does_not_invoke_the_provider_and_is_explicit_in_the_report() {
    let directory = TestDirectory::new();
    let path = save_target_report(
        &directory.0,
        "fixture",
        Ipv4Addr::LOCALHOST,
        "# Measured results\n",
    )
    .unwrap();
    crate::finish_target_report(Some(&path), false, || panic!("AI must remain opt-in")).unwrap();

    let markdown = fs::read_to_string(path).unwrap();
    assert!(markdown.contains("AI interpretation was not requested"));
}

#[test]
fn appending_never_creates_a_missing_report() {
    let directory = TestDirectory::new();
    let path = directory.0.join("missing.md");

    let error = super::append_report_section(&path, "AI section").unwrap_err();

    assert!(error.contains(&path.display().to_string()));
    assert!(!path.exists());
}

#[test]
fn unavailable_ai_configuration_does_not_stop_later_targets_or_discard_their_reports() {
    use crate::assessment::{capture_targets, start_assessment};

    let directory = TestDirectory::new();
    let mut config = report_config(&directory.0);
    config.use_ai = true;
    let mut record = start_assessment(&config).unwrap();
    capture_targets(
        &mut record,
        |_, settings| fixture_outcome(settings),
        |record, target| crate::present_target(&config, record, target, None),
    )
    .unwrap();

    assert!(record.finished_at.is_some());
    assert_eq!(record.targets.len(), 3);
    for target in &record.targets {
        let path = directory
            .0
            .join(format!("{}_{}.md", record.run_id, target.target));
        let markdown = fs::read_to_string(path).unwrap();
        assert!(markdown.contains("| 23 | TCP | open | Not identified |"));
        assert!(markdown.contains("requested but unavailable"));
        assert!(target.error.is_none());
        assert_eq!(target.results.len(), 3);
    }
}
