use super::{CliConfig, parse_cli};
use crate::model::ScanMode;

#[test]
fn active_probing_is_explicit_requires_ai_and_confirmed_tcp_methods() {
    assert!(parse_cli(&arguments(&["--ai"])).unwrap().active.is_none());
    for mode in ["--tcp", "--syn"] {
        let config = parse_cli(&arguments(&[mode, "--ai", "--active"])).unwrap();
        assert_eq!(
            config.active.unwrap().max_actions,
            crate::settings::DEFAULT_ACTIVE_MAX_PROBES
        );
    }
    for flags in [
        vec!["--active"],
        vec!["--ai", "--active", "--udp"],
        vec!["--ai", "--active", "--ack"],
        vec!["--ai", "--active", "--fin"],
        vec!["--ai", "--active", "--active"],
        vec!["--active-max-probes", "1"],
        vec!["--active-timeout-ms", "1"],
    ] {
        assert!(parse_cli(&arguments(&flags)).is_err(), "{flags:?}");
    }
}

#[test]
fn active_limits_validate_bounds_missing_values_and_duplicates() {
    for (flag, values) in [
        (
            "--active-max-probes",
            vec!["0", "65536", "-1", "abc", "--ai"],
        ),
        (
            "--active-timeout-ms",
            vec!["0", "3600001", "-1", "abc", "18446744073709551616"],
        ),
    ] {
        for value in values {
            assert!(parse_cli(&arguments(&["--ai", "--active", flag, value])).is_err());
        }
        assert!(parse_cli(&arguments(&["--ai", "--active", flag])).is_err());
        assert!(parse_cli(&arguments(&["--ai", "--active", flag, "1", flag, "2"])).is_err());
    }
    let config = parse_cli(&arguments(&[
        "--ai",
        "--active",
        "--active-max-probes",
        "65535",
        "--active-timeout-ms",
        "3600000",
    ]))
    .unwrap();
    assert_eq!(config.active.unwrap().max_actions, 65535);
    assert!(super::usage().contains("--ai alone remains interpretation-only"));
    assert!(super::usage().contains("[--active] [--active-max-probes N] [--active-timeout-ms MS]"));
}

#[test]
fn markdown_report_directory_is_opt_in_and_does_not_change_scan_settings() {
    let normal = parse_cli(&arguments(&[])).unwrap();
    assert!(normal.report_dir.is_none());
    for mode in ["--tcp", "--udp", "--syn", "--ack", "--fin"] {
        let config = parse_cli(&arguments(&[mode, "--report-dir", "reports with spaces"])).unwrap();
        assert_eq!(
            config.report_dir.unwrap(),
            std::path::PathBuf::from("reports with spaces")
        );
        assert_eq!(config.target, normal.target);
        assert_eq!(config.ports, normal.ports);
        assert_eq!(config.timeout, normal.timeout);
        assert_eq!(config.concurrency, normal.concurrency);
        assert!(!config.use_ai);
    }
}

#[test]
fn report_directory_rejects_missing_empty_option_tokens_and_repeated_values() {
    for flags in [
        vec!["--report-dir"],
        vec!["--report-dir", ""],
        vec!["--report-dir", "   "],
        vec!["--report-dir", "--ai"],
        vec!["--report-dir", "reports", "--report-dir", "other"],
    ] {
        let error = parse_cli(&arguments(&flags)).unwrap_err();
        assert!(error.contains("--report-dir"), "{error}");
    }
}

#[test]
fn usage_explains_report_scope_and_saving_failure_behaviour() {
    let help = super::usage();
    assert!(help.contains("[--report-dir DIRECTORY]"));
    assert!(help.contains("only confirmed-open ports"));
    assert!(help.contains("counts use every observation"));
    assert!(help.contains("without overwriting files"));
    assert!(help.contains("Saving errors stop the run with exit status 1"));
}

#[test]
fn syn_mode_is_optional_and_tcp_connect_remains_the_default() {
    assert_eq!(parse_cli(&arguments(&[])).unwrap().mode, ScanMode::Tcp);
    assert_eq!(
        parse_cli(&arguments(&["--syn"])).unwrap().mode,
        ScanMode::Syn
    );
}

#[test]
fn ack_selects_a_tcp_technique_with_or_without_an_explicit_transport() {
    for flags in [
        vec!["--ack"],
        vec!["--tcp", "--ack"],
        vec!["--ack", "--tcp"],
    ] {
        let config = parse_cli(&arguments(&flags)).unwrap();
        assert_eq!(config.mode, ScanMode::Ack);
        assert_eq!(config.mode.transport(), ScanMode::Tcp);
        assert_eq!(config.mode.as_str(), "ack");
        assert_eq!(config.ports, ["22", "80"]);
        assert!(!config.open_only);
    }
}

#[test]
fn fin_selects_tcp_with_or_without_an_explicit_transport() {
    for flags in [
        vec!["--fin"],
        vec!["--tcp", "--fin"],
        vec!["--fin", "--tcp"],
    ] {
        let config = parse_cli(&arguments(&flags)).unwrap();
        assert_eq!(config.mode, ScanMode::Fin);
        assert_eq!(config.mode.transport(), ScanMode::Tcp);
        assert_eq!(config.ports, ["22", "80"]);
        assert!(!config.open_only);
    }
}

#[test]
fn fin_rejects_other_techniques_udp_and_repeated_flags() {
    for flags in [
        vec!["--fin", "--udp"],
        vec!["--udp", "--fin"],
        vec!["--fin", "--syn"],
        vec!["--syn", "--fin"],
        vec!["--fin", "--ack"],
        vec!["--ack", "--fin"],
        vec!["--fin", "--fin"],
        vec!["--tcp", "--fin", "--tcp"],
    ] {
        assert!(parse_cli(&arguments(&flags)).is_err(), "accepted {flags:?}");
    }
}

#[test]
fn fin_preserves_full_range_defaults_and_selected_range_exclusions() {
    let args = ["--fin", "--target", "192.0.2.21"].map(String::from);
    let config = parse_cli(&args).unwrap();
    assert_eq!(config.mode, ScanMode::Fin);
    assert_eq!(config.ports.len(), 65535);
    assert!(config.open_only);
    assert_eq!(config.timeout.as_millis(), 1000);
    assert_eq!(config.concurrency, crate::settings::DEFAULT_CONCURRENCY);

    let args = [
        "--fin",
        "--target",
        "192.0.2.21",
        "--ports",
        "80-83",
        "--exclude-ports",
        "81-82",
        "--concurrency",
        "1",
        "--ai",
    ]
    .map(String::from);
    let config = parse_cli(&args).unwrap();
    assert_eq!(config.ports, ["80", "83"]);
    assert!(config.open_only);
    assert!(config.use_ai);
    assert_eq!(config.concurrency, 1);
    let help = super::usage();
    assert!(help.contains("--syn | --ack | --fin"));
    assert!(help.contains("open|filtered candidates for --fin"));
    assert!(help.contains("FIN silence confirms neither an open service nor filtering"));
}

#[test]
fn ack_rejects_udp_syn_and_duplicate_flags_in_either_order() {
    for flags in [
        vec!["--ack", "--udp"],
        vec!["--udp", "--ack"],
        vec!["--ack", "--syn"],
        vec!["--syn", "--ack"],
        vec!["--ack", "--ack"],
        vec!["--tcp", "--ack", "--tcp"],
        vec!["--tcp", "--ack", "--syn"],
    ] {
        assert!(parse_cli(&arguments(&flags)).is_err(), "accepted {flags:?}");
    }
}

#[test]
fn ack_keeps_full_range_defaults_and_range_filtering() {
    let args = ["--ack", "--target", "192.0.2.21"].map(String::from);
    let config = parse_cli(&args).unwrap();
    assert_eq!(config.mode, ScanMode::Ack);
    assert_eq!(config.ports.len(), 65535);
    assert!(config.open_only);
    assert_eq!(config.timeout.as_millis(), 1000);
    assert_eq!(config.concurrency, crate::settings::DEFAULT_CONCURRENCY);

    let args = [
        "--ack",
        "--target",
        "192.0.2.21",
        "--ports",
        "80-82",
        "--concurrency",
        "1",
    ]
    .map(String::from);
    let config = parse_cli(&args).unwrap();
    assert_eq!(config.ports, ["80", "81", "82"]);
    assert!(config.open_only);
    assert_eq!(config.concurrency, 1);
}

#[test]
fn usage_documents_ack_and_its_distinction_from_service_state() {
    let usage = super::usage();
    assert!(usage.contains("--syn | --ack"));
    assert!(usage.contains("CAP_NET_RAW"));
    assert!(usage.contains("unfiltered results for --ack"));
    assert!(usage.contains("do not establish whether a service is open or closed"));
}

#[test]
fn tcp_syn_flags_are_accepted_in_either_order() {
    for flags in [["--tcp", "--syn"], ["--syn", "--tcp"]] {
        assert_eq!(parse_cli(&arguments(&flags)).unwrap().mode, ScanMode::Syn);
    }
}

#[test]
fn rejects_syn_combined_with_udp_or_repeated() {
    for flags in [["--syn", "--udp"], ["--udp", "--syn"], ["--syn", "--syn"]] {
        assert!(
            parse_cli(&arguments(&flags)).is_err(),
            "accepted modes: {flags:?}"
        );
    }
}

#[test]
fn repeated_flags_remain_invalid_when_tcp_and_syn_are_combined() {
    for flags in [
        ["--tcp", "--syn", "--syn"],
        ["--syn", "--tcp", "--tcp"],
        ["--tcp", "--tcp", "--syn"],
        ["--syn", "--tcp", "--udp"],
    ] {
        assert!(parse_cli(&arguments(&flags)).is_err());
    }
}

#[test]
fn full_scan_tcp_syn_command_preserves_defaults_and_concurrency() {
    let args = [
        "--tcp",
        "--syn",
        "--target",
        "192.0.2.21",
        "--concurrency",
        "1024",
    ]
    .map(String::from);
    let config = parse_cli(&args).unwrap();
    assert_eq!(config.mode, ScanMode::Syn);
    assert_eq!(config.concurrency, 1024);
    assert_eq!(config.ports.len(), 65535);
    assert!(config.open_only);
    assert_eq!(config.timeout.as_millis(), 1000);
}

fn arguments(mode: &[&str]) -> Vec<String> {
    [
        "--target",
        "127.0.0.1",
        "--ports",
        "22,80",
        "--timeout-ms",
        "1000",
    ]
    .into_iter()
    .chain(mode.iter().copied())
    .map(String::from)
    .collect()
}

#[test]
fn selects_each_transport() {
    for (flag, expected) in [("--tcp", ScanMode::Tcp), ("--udp", ScanMode::Udp)] {
        let CliConfig {
            target,
            ports,
            timeout,
            mode,
            use_ai: ai,
            ..
        } = parse_cli(&arguments(&[flag])).unwrap();
        assert_eq!(mode, expected);
        assert_eq!(target, ["127.0.0.1"]);
        assert_eq!(ports, ["22", "80"]);
        assert_eq!(timeout.as_millis(), 1000);
        assert!(!ai);
    }
}

#[test]
fn rejects_conflicting_or_repeated_modes() {
    for flags in [
        vec!["--tcp", "--udp"],
        vec!["--udp", "--tcp"],
        vec!["--tcp", "--tcp"],
        vec!["--udp", "--udp"],
    ] {
        assert!(parse_cli(&arguments(&flags)).is_err());
    }
}

#[test]
fn omitted_ports_selects_the_complete_range_for_both_transports() {
    for flag in ["--tcp", "--udp"] {
        let args: Vec<String> = [flag, "--target", "127.0.0.1", "--timeout-ms", "1000"]
            .into_iter()
            .map(String::from)
            .collect();
        let CliConfig {
            ports, open_only, ..
        } = parse_cli(&args).unwrap();
        assert!(open_only);
        assert_eq!(ports.len(), 65_535);
        for (expected, actual) in (1..=u16::MAX).zip(&ports) {
            assert_eq!(*actual, expected.to_string());
        }
    }
}

#[test]
fn explicit_empty_or_invalid_ports_do_not_select_all_ports() {
    for value in ["", "0", "65536", "22,", "null"] {
        let mut args = arguments(&["--tcp"]);
        let index = args.iter().position(|arg| arg == "--ports").unwrap();
        args[index + 1] = value.into();
        assert!(
            parse_cli(&args).is_err(),
            "accepted invalid ports: {value:?}"
        );
    }
}

#[test]
fn ports_flag_still_requires_a_value() {
    let args: Vec<String> = [
        "--tcp",
        "--target",
        "127.0.0.1",
        "--timeout-ms",
        "1000",
        "--ports",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert!(
        parse_cli(&args)
            .unwrap_err()
            .contains("Missing value for --ports")
    );
}

#[test]
fn target_alone_uses_tcp_all_ports_and_one_second_timeout() {
    let args = vec!["--target".into(), "127.0.0.1".into()];
    let CliConfig {
        target,
        ports,
        timeout,
        mode,
        use_ai: ai,
        ..
    } = parse_cli(&args).unwrap();
    assert_eq!(target, ["127.0.0.1"]);
    assert_eq!(mode, ScanMode::Tcp);
    assert_eq!(timeout.as_millis(), 1000);
    assert_eq!(ports.len(), 65_535);
    assert_eq!(ports.first().map(String::as_str), Some("1"));
    assert_eq!(ports.last().map(String::as_str), Some("65535"));
    assert!(!ai);
}

#[test]
fn explicit_options_override_defaults_independently() {
    for (extra, expected_mode, expected_timeout) in [
        (vec!["--udp"], ScanMode::Udp, 1000),
        (vec!["--timeout-ms", "250"], ScanMode::Tcp, 250),
        (vec!["--udp", "--timeout-ms", "250"], ScanMode::Udp, 250),
    ] {
        let args: Vec<String> = ["--target", "127.0.0.1", "--ports", "80,22"]
            .into_iter()
            .chain(extra)
            .map(String::from)
            .collect();
        let CliConfig {
            ports,
            timeout,
            mode,
            ..
        } = parse_cli(&args).unwrap();
        assert_eq!(ports, ["80", "22"]);
        assert_eq!(mode, expected_mode);
        assert_eq!(timeout.as_millis(), expected_timeout);
    }
}

#[test]
fn invalid_or_missing_explicit_timeout_does_not_use_default() {
    for value in ["", "0", "-1", "null", "abc"] {
        let args: Vec<String> = ["--target", "127.0.0.1", "--timeout-ms", value]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(
            parse_cli(&args).is_err(),
            "accepted invalid timeout: {value:?}"
        );
    }
    let args = vec!["--target".into(), "127.0.0.1".into(), "--timeout-ms".into()];
    assert!(
        parse_cli(&args)
            .unwrap_err()
            .contains("Missing value for --timeout-ms")
    );
    assert!(parse_cli(&[]).unwrap_err().contains("Missing --target"));
}

#[test]
fn concurrency_defaults_to_256_and_can_be_overridden() {
    let args = arguments(&[]);
    let CliConfig { concurrency, .. } = parse_cli(&args).unwrap();
    assert_eq!(concurrency, 256);
    for value in [1, 64, 1024] {
        let mut args = arguments(&["--udp"]);
        args.extend(["--concurrency".into(), value.to_string()]);
        assert_eq!(parse_cli(&args).unwrap().concurrency, value);
    }
}

#[test]
fn rejects_invalid_missing_or_repeated_concurrency() {
    for value in ["", "0", "-1", "1025", "abc"] {
        let mut args = arguments(&[]);
        args.extend(["--concurrency".into(), value.into()]);
        assert!(parse_cli(&args).is_err());
    }
    let mut args = arguments(&[]);
    args.push("--concurrency".into());
    assert!(parse_cli(&args).is_err());
    args.extend(["2".into(), "--concurrency".into(), "4".into()]);
    assert!(parse_cli(&args).is_err());
}

#[test]
fn explicit_port_lists_keep_the_complete_report_for_both_transports() {
    for mode in ["--tcp", "--udp"] {
        assert!(!parse_cli(&arguments(&[mode])).unwrap().open_only);
    }
}

#[test]
fn exclusions_remove_only_selected_ports_and_preserve_order_for_both_transports() {
    for mode in ["--tcp", "--udp"] {
        let mut args = arguments(&[mode, "--exclude-ports", "022,65535,9999"]);
        let index = args.iter().position(|arg| arg == "--ports").unwrap();
        args[index + 1] = "443,22,80,443,65535".into();
        let config = parse_cli(&args).unwrap();
        assert_eq!(config.ports, ["443", "80", "443"]);
        assert!(!config.open_only);
    }
}

#[test]
fn exclusions_require_an_earlier_explicit_port_list() {
    for flags in [
        vec!["--target", "127.0.0.1", "--exclude-ports", "22"],
        vec![
            "--target",
            "127.0.0.1",
            "--exclude-ports",
            "22",
            "--ports",
            "22,80",
        ],
    ] {
        let args: Vec<String> = flags.into_iter().map(String::from).collect();
        assert!(
            parse_cli(&args)
                .unwrap_err()
                .contains("requires --ports to be specified first")
        );
    }
}

#[test]
fn rejects_invalid_or_missing_exclusion_values() {
    for value in [
        "", "0", "65536", "-1", "22,", ",22", "22,,80", "abc", "null", "1024-1",
    ] {
        let args = arguments(&["--exclude-ports", value]);
        assert!(parse_cli(&args).is_err(), "accepted exclusions: {value:?}");
    }
    for flags in [vec!["--exclude-ports"], vec!["--exclude-ports", "--ai"]] {
        let args = arguments(&flags);
        assert!(
            parse_cli(&args)
                .unwrap_err()
                .contains("Missing value for --exclude-ports")
        );
    }
}

#[test]
fn rejects_repeated_exclusion_flags() {
    let args = arguments(&["--exclude-ports", "22", "--exclude-ports", "443"]);
    assert!(
        parse_cli(&args)
            .unwrap_err()
            .contains("--exclude-ports was given more than once")
    );
}

#[test]
fn exclusions_cannot_remove_every_selected_port() {
    for mode in ["--tcp", "--udp"] {
        for excluded in ["80,22", "1-1024"] {
            let args = arguments(&[mode, "--exclude-ports", excluded]);
            assert!(
                parse_cli(&args)
                    .unwrap_err()
                    .contains("leaves no ports to scan")
            );
        }
    }
    let config = parse_cli(&arguments(&["--exclude-ports", "9999"])).unwrap();
    assert_eq!(config.ports, ["22", "80"]);
}

#[test]
fn parses_mixed_ports_and_inclusive_ranges_in_input_order() {
    assert_eq!(
        super::ports::parse_ports("22,80-82,443").unwrap(),
        ["22", "80", "81", "82", "443"]
    );
    assert_eq!(
        super::ports::parse_ports("443,80-82,81-83,22").unwrap(),
        ["443", "80", "81", "82", "81", "82", "83", "22"]
    );
}

#[test]
fn port_ranges_include_equal_endpoints_and_numeric_boundaries() {
    assert_eq!(
        super::ports::parse_ports("1-1,65535-65535,080-082").unwrap(),
        ["1", "65535", "80", "81", "82"]
    );
    let ports = super::ports::parse_ports("1-65535").unwrap();
    assert_eq!(ports.len(), 65_535);
    for (expected, actual) in (1..=u16::MAX).zip(&ports) {
        assert_eq!(*actual, expected.to_string());
    }
}

#[test]
fn rejects_reversed_zero_out_of_range_and_malformed_port_ranges() {
    for input in [
        "80-22",
        "0-80",
        "0-0",
        "1-0",
        "1-65536",
        "65536-65537",
        "-80",
        "80-",
        "-",
        "1-2-3",
        "1--2",
        "abc-80",
        "80-abc",
        "22,80-",
        "22,,80-82",
        "80-82,",
        "80-82,0",
        "80-82,65536",
    ] {
        assert!(
            super::ports::parse_ports(input).is_err(),
            "accepted invalid port range input: {input:?}"
        );
    }
}

#[test]
fn both_transports_expand_selected_ranges_and_apply_mixed_range_exclusions() {
    for mode in ["--tcp", "--udp"] {
        let mut args = arguments(&[mode, "--exclude-ports", "81-83,9999"]);
        let index = args.iter().position(|arg| arg == "--ports").unwrap();
        args[index + 1] = "22,80-84,443".into();
        let config = parse_cli(&args).unwrap();
        assert_eq!(config.ports, ["22", "80", "84", "443"]);
        assert!(config.open_only);
    }
}

#[test]
fn explicit_full_port_range_shows_only_open_ports() {
    let mut args = arguments(&[]);
    let index = args.iter().position(|arg| arg == "--ports").unwrap();
    args[index + 1] = "1-65535".into();
    let config = parse_cli(&args).unwrap();
    assert!(config.open_only);
    assert_eq!(config.ports.len(), 65_535);
    assert_eq!(config.ports.first().map(String::as_str), Some("1"));
    assert_eq!(config.ports.last().map(String::as_str), Some("65535"));
}

#[test]
fn parses_unique_targets_in_first_occurrence_order_for_both_transports() {
    for mode in ["--tcp", "--udp"] {
        let mut args = arguments(&[mode]);
        let index = args.iter().position(|arg| arg == "--target").unwrap();
        args[index + 1] = "192.0.2.11,192.0.2.10,192.0.2.11".into();
        let config = parse_cli(&args).unwrap();
        assert_eq!(config.target, ["192.0.2.11", "192.0.2.10"]);
        assert_eq!(config.ports, ["22", "80"]);
    }
}

#[test]
fn rejects_invalid_or_empty_target_entries_before_scanning() {
    for value in [
        "",
        ",192.0.2.10",
        "192.0.2.10,",
        "192.0.2.10,,192.0.2.11",
        "192.0.2.10,192.0.2.10,",
        "192.0.2.10,192.0.2.10,invalid",
        "192.0.2.10,999.0.0.1",
        "192.0.2.10,localhost",
        "192.0.2.10,::1",
    ] {
        let mut args = arguments(&[]);
        let index = args.iter().position(|arg| arg == "--target").unwrap();
        args[index + 1] = value.into();
        assert!(
            parse_cli(&args).is_err(),
            "accepted invalid targets: {value:?}"
        );
    }
    let args = arguments(&["--target", "192.0.2.11"]);
    assert!(
        parse_cli(&args)
            .unwrap_err()
            .contains("--target was given more than once")
    );
}

#[test]
fn any_selected_port_range_enables_open_only_reporting_for_both_transports() {
    for mode in ["--tcp", "--udp"] {
        for selection in ["80-82", "22,80-82,443", "80-80"] {
            let mut args = arguments(&[mode]);
            let index = args.iter().position(|arg| arg == "--ports").unwrap();
            args[index + 1] = selection.into();
            let config = parse_cli(&args).unwrap();
            assert!(
                config.open_only,
                "all outcomes shown for range: {selection}"
            );
            assert!(!config.ports.is_empty());
        }
        let config = parse_cli(&arguments(&[mode, "--exclude-ports", "22-22"])).unwrap();
        assert!(
            !config.open_only,
            "exclusion ranges must not change individual-list reporting"
        );
        assert_eq!(config.ports, ["80"]);
    }
}

#[test]
fn repeated_target_is_scheduled_only_once_for_both_transports() {
    for mode in ["--tcp", "--udp"] {
        let mut args = arguments(&[mode]);
        let index = args.iter().position(|arg| arg == "--target").unwrap();
        args[index + 1] = "192.0.2.10,192.0.2.10,192.0.2.10".into();
        assert_eq!(parse_cli(&args).unwrap().target, ["192.0.2.10"]);
    }
}

#[test]
fn cidr_helpers_parse_and_calculate_network_boundaries() {
    use std::net::Ipv4Addr;
    let (address, prefix) = super::targets::parse_subnet("192.0.2.129/24").unwrap();
    assert_eq!(address, Ipv4Addr::new(192, 0, 2, 129));
    assert_eq!(prefix, 24);
    for (prefix, first, last) in [
        (0, "0.0.0.0", "255.255.255.255"),
        (24, "192.0.2.0", "192.0.2.255"),
        (31, "192.0.2.128", "192.0.2.129"),
        (32, "192.0.2.129", "192.0.2.129"),
    ] {
        let (network, broadcast) = super::targets::subnet_bounds(address, prefix);
        assert_eq!(network.to_string(), first);
        assert_eq!(broadcast.to_string(), last);
    }
    assert!(super::targets::parse_subnet("192.0.2.1").is_err());
}

#[test]
fn expands_cidr_and_mixed_targets_through_the_cli_for_both_transports() {
    for mode in ["--tcp", "--udp"] {
        let mut args = arguments(&[mode]);
        let index = args.iter().position(|arg| arg == "--target").unwrap();
        args[index + 1] = "192.0.2.2,192.0.2.3/30,192.0.2.0/30,192.0.2.10/32".into();
        let config = parse_cli(&args).unwrap();
        assert_eq!(config.target, ["192.0.2.2", "192.0.2.1", "192.0.2.10"]);
        assert_eq!(config.ports, ["22", "80"]);
    }
    let hosts = super::targets::parse_targets("192.0.2.129/24").unwrap();
    assert_eq!(hosts.len(), 254);
    assert_eq!(hosts.first().map(String::as_str), Some("192.0.2.1"));
    assert_eq!(hosts.last().map(String::as_str), Some("192.0.2.254"));
}

#[test]
fn includes_slash_31_and_32_endpoints_without_overflow() {
    for (input, expected) in [
        ("192.0.2.1/31", vec!["192.0.2.0", "192.0.2.1"]),
        (
            "255.255.255.255/31",
            vec!["255.255.255.254", "255.255.255.255"],
        ),
        ("255.255.255.255/32", vec!["255.255.255.255"]),
        ("0.0.0.0/32", vec!["0.0.0.0"]),
    ] {
        assert_eq!(super::targets::parse_targets(input).unwrap(), expected);
    }
}

#[test]
fn rejects_invalid_cidr_inputs_through_cli_before_scanning() {
    for input in [
        "192.0.2.1/33",
        "192.0.2.1/256",
        "192.0.2.1/-1",
        "192.0.2.1/",
        "/24",
        "192.0.2.1/abc",
        "192.0.2.1/24/25",
        "999.0.0.1/24",
        "192.0.2.1/32,",
        "192.0.2.1/32,,192.0.2.2",
    ] {
        let mut args = arguments(&[]);
        let index = args.iter().position(|arg| arg == "--target").unwrap();
        args[index + 1] = input.into();
        assert!(
            parse_cli(&args).is_err(),
            "accepted invalid CIDR: {input:?}"
        );
    }
}

#[test]
fn bounds_unique_targets_before_large_subnet_expansion() {
    for input in ["0.0.0.0/0", "198.18.0.0/19"] {
        let error = super::targets::parse_targets(input).unwrap_err();
        assert!(error.contains("4096"));
    }
    let at_limit = "198.18.0.0/20,198.18.16.0,198.18.16.1";
    assert_eq!(
        super::targets::parse_targets(at_limit).unwrap().len(),
        crate::settings::MAX_TARGETS
    );
    // Duplicates at the limit must remain valid, including an overlapping subnet.
    let duplicate = format!("{at_limit},198.18.16.1,198.18.0.1/30");
    assert_eq!(
        super::targets::parse_targets(&duplicate).unwrap().len(),
        crate::settings::MAX_TARGETS
    );
    let too_many = format!("{at_limit},198.18.16.2");
    assert!(
        super::targets::parse_targets(&too_many)
            .unwrap_err()
            .contains("4096")
    );

    let individual: Vec<String> = (0..=crate::settings::MAX_TARGETS as u32)
        .map(|offset| {
            std::net::Ipv4Addr::from(u32::from(std::net::Ipv4Addr::new(198, 18, 0, 0)) + offset)
                .to_string()
        })
        .collect();
    assert!(
        super::targets::parse_targets(&individual.join(","))
            .unwrap_err()
            .contains("4096")
    );
}
