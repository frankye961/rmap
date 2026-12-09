//! Scripted model tool calls and fixture exchanges; no live AI or sockets.
use super::{Execution, MAX_AGENT_TURNS, ProbeModel, assess_target, assess_target_with};
use crate::assessment::execution::execute_probe_request_with;
use crate::assessment::probe_test_support::{fixture, http_fixture};
use crate::mapper::service_information::map_tcp_service;
use crate::model::active_probe::*;
use crate::model::assessment::{AssessmentSettings, TargetAssessment};
use crate::model::service_probe::{ServiceProbeEvidence, ServiceProbeOutcome};
use crate::model::{PortStatus, ScanMode, ScanResult};
use serde_json::json;
use std::collections::VecDeque;
use std::future::{Future, pending, poll_fn, ready};
use std::task::Poll;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Scripted {
    turns: VecDeque<Vec<ProbeToolCall>>,
    contexts: Vec<String>,
    feedback: Vec<Vec<ProbeToolFeedback>>,
    wait: bool,
}
impl ProbeModel for Scripted {
    async fn next(
        &mut self,
        context: String,
        feedback: Vec<ProbeToolFeedback>,
        _: Instant,
    ) -> Result<Vec<ProbeToolCall>, String> {
        self.contexts.push(context);
        self.feedback.push(feedback);
        if self.wait {
            return pending().await;
        }
        Ok(self.turns.pop_front().unwrap_or_default())
    }
}
fn config(limit: usize) -> ActiveProbeConfig {
    ActiveProbeConfig {
        max_actions: limit,
        session_timeout: Duration::from_secs(60),
    }
}
fn call(id: &str, name: &str, port: u16) -> ProbeToolCall {
    ProbeToolCall {
        id: id.into(),
        name: name.into(),
        arguments: json!({"endpoint":format!("192.0.2.10:{port}"),"reason":"Choose a protocol-appropriate fixture probe"}),
    }
}
fn execute<'a>(
    request: ProbeRequest,
    settings: &'a AssessmentSettings,
    target: &'a mut TargetAssessment,
    session: &'a mut ProbeSession,
) -> Execution<'a> {
    Box::pin(async move {
        execute_probe_request_with(request, settings, target, true, session, |kind, _, _| {
            ready(Ok(response(kind)))
        })
        .await;
    })
}
fn response(kind: ProbeKind) -> ProbeResponse {
    if matches!(kind, ProbeKind::HttpHead | ProbeKind::HttpsHead) {
        let mut reply = http_fixture();
        reply.response.is_https = kind == ProbeKind::HttpsHead;
        reply.information.service = Some(
            if reply.response.is_https {
                "https"
            } else {
                "http"
            }
            .into(),
        );
        return reply.into();
    }
    let service = match kind {
        ProbeKind::MqttConnect => "mqtt",
        ProbeKind::KafkaApiVersions => "kafka",
        ProbeKind::PortmapperNull | ProbeKind::PortmapperDump => "rpcbind",
        ProbeKind::NfsNull => "nfs",
        ProbeKind::SmbNegotiate => "smb",
        _ => "ssh",
    };
    ServiceProbeOutcome {
        rpc_mappings: None,
        information: Some(map_tcp_service(
            service,
            None,
            None,
            Some("Fixture protocol reply"),
        )),
        evidence: ServiceProbeEvidence {
            protocol: kind.name().into(),
            request: vec![],
            response: b"fixture reply".to_vec(),
            error: None,
            elapsed: Duration::ZERO,
        },
    }
    .into()
}

#[tokio::test]
async fn model_sees_service_context_selects_protocol_tools_and_receives_actual_results() {
    let (_, mut settings, mut target, _) = fixture();
    let services = [(22, "ssh"), (1883, "mqtt"), (9080, "http"), (9092, "kafka")];
    settings.ports = services.iter().map(|(port, _)| *port).collect();
    target.results = services
        .into_iter()
        .map(|(port, service)| {
            let mut r = ScanResult::new(port, ScanMode::Tcp, PortStatus::Open, Duration::ZERO);
            r.service = Some(service.into());
            r
        })
        .collect();
    target.results[3].service_information = Some(map_tcp_service(
        "kafka",
        None,
        None,
        Some("ApiVersions advertised by fixture"),
    ));
    target.results[2].http_response = Some(http_fixture().response);
    let original = format!("{:?}", target.results);
    let mut model = Scripted {
        turns: VecDeque::from([
            vec![
                call("s", "tcp_banner", 22),
                call("m", "mqtt_connect", 1883),
                call("h", "http_head", 9080),
                call("k", "kafka_api_versions", 9092),
            ],
            vec![],
        ]),
        ..Default::default()
    };
    assess_target_with(config(4), &settings, &mut target, &mut model, execute)
        .await
        .unwrap();
    assert!(model.contexts[0].contains("\"service\":\"mqtt\""));
    assert!(model.contexts[0].contains("\"service\":\"ssh\""));
    assert!(model.contexts[0].contains("ApiVersions advertised by fixture"));
    assert_eq!(model.feedback[1].len(), 4);
    assert_eq!(model.feedback[1][1].id, "m");
    assert_eq!(model.feedback[1][1].result["service"], "mqtt");
    assert_eq!(model.feedback[1][2].result["http_status"], 200);
    assert_eq!(target.probe_outcomes.len(), 4);
    let ids = target
        .probe_outcomes
        .iter()
        .map(|outcome| match outcome {
            ProbeOutcome::Attempted { request, .. } => request.tool_call_id.as_deref().unwrap(),
            _ => panic!("Expected an AI-requested attempt"),
        })
        .collect::<Vec<_>>();
    assert_eq!(ids, ["s", "m", "h", "k"]);
    assert_eq!(format!("{:?}", target.results), original);
    let kinds = target
        .probe_outcomes
        .iter()
        .map(|o| match o {
            ProbeOutcome::Attempted { request, .. } => request.kind,
            _ => panic!("Unexpected rejection"),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            ProbeKind::TcpBanner,
            ProbeKind::MqttConnect,
            ProbeKind::HttpHead,
            ProbeKind::KafkaApiVersions
        ]
    );
}

#[tokio::test]
async fn model_can_request_a_different_check_after_inspecting_feedback() {
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted {
        turns: VecDeque::from([
            vec![call("1", "tcp_banner", 9000)],
            vec![call("2", "mqtt_connect", 9000)],
            vec![],
        ]),
        ..Default::default()
    };
    assess_target_with(config(2), &settings, &mut target, &mut model, execute)
        .await
        .unwrap();
    assert_eq!(model.feedback[1][0].result["operation"], "tcp_banner");
    assert_eq!(model.feedback[2][0].result["operation"], "mqtt_connect");
    assert_eq!(target.probe_outcomes.len(), 2);
    assert!(matches!(
        target.active_coverage.as_ref().unwrap().ports[1].status,
        CoverageStatus::NotAttempted { .. }
    ));
}

#[tokio::test]
async fn model_omissions_are_visible_and_never_filled_with_forced_http() {
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted::default();
    assess_target(config(2), &settings, &mut target, &mut model)
        .await
        .unwrap();
    assert!(target.probe_outcomes.is_empty());
    assert!(
        target
            .active_coverage
            .as_ref()
            .unwrap()
            .ports
            .iter()
            .all(|p| matches!(p.status, CoverageStatus::NotAttempted { .. }))
    );
}

#[tokio::test]
async fn unsupported_and_out_of_scope_calls_return_rejections_without_executing() {
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted {
        turns: VecDeque::from([
            vec![call("1", "shell", 9000), call("2", "http_head", 9002)],
            vec![],
        ]),
        ..Default::default()
    };
    assess_target_with(
        config(2),
        &settings,
        &mut target,
        &mut model,
        |_, _, _, _| -> Execution<'_> { panic!("Invalid scope must not reach executor") },
    )
    .await
    .unwrap();
    assert!(
        model.feedback[1]
            .iter()
            .all(|result| result.result.get("rejected").is_some())
    );
    assert_eq!(target.probe_outcomes.len(), 1);
    assert!(matches!(
        target.probe_outcomes[0],
        ProbeOutcome::Rejected { .. }
    ));
}

#[tokio::test]
async fn duplicate_operations_are_blocked_but_their_rejections_are_sent_back_to_ai() {
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted {
        turns: VecDeque::from([
            vec![call("1", "http_head", 9000)],
            vec![call("2", "http_head", 9000)],
            vec![],
        ]),
        ..Default::default()
    };
    assess_target_with(config(3), &settings, &mut target, &mut model, execute)
        .await
        .unwrap();
    assert!(
        model.feedback[2][0].result["rejected"]
            .as_str()
            .unwrap()
            .contains("already been reserved")
    );
    assert_eq!(target.probe_outcomes.len(), 2);
    // A rejected follow-up cannot replace the earlier measured response in coverage.
    assert!(matches!(
        target.active_coverage.as_ref().unwrap().ports[0].status,
        CoverageStatus::Outcome { index: 0 }
    ));
}

#[tokio::test]
async fn action_and_turn_limits_bound_agent_behavior() {
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted {
        turns: VecDeque::from([
            vec![call("1", "http_head", 9000), call("2", "http_head", 9001)],
            vec![],
        ]),
        ..Default::default()
    };
    assess_target_with(config(1), &settings, &mut target, &mut model, execute)
        .await
        .unwrap();
    assert_eq!(target.probe_outcomes.len(), 2);
    assert!(matches!(
        target.probe_outcomes[1],
        ProbeOutcome::Rejected { .. }
    ));
    assert!(model.feedback[1][1].result.get("rejected").is_some());
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted {
        turns: (0..20)
            .map(|n| vec![call(&n.to_string(), "not_a_tool", 9000)])
            .collect(),
        ..Default::default()
    };
    assess_target_with(config(64), &settings, &mut target, &mut model, execute)
        .await
        .unwrap();
    assert_eq!(model.contexts.len(), MAX_AGENT_TURNS);
    assert!(
        target
            .active_coverage
            .as_ref()
            .unwrap()
            .notice
            .as_ref()
            .unwrap()
            .contains("turn")
    );
}

#[tokio::test(start_paused = true)]
async fn model_waits_are_bounded_by_the_existing_session_deadline() {
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted {
        wait: true,
        ..Default::default()
    };
    tokio::time::timeout(
        Duration::from_secs(120),
        assess_target_with(config(2), &settings, &mut target, &mut model, execute),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        target
            .active_coverage
            .as_ref()
            .unwrap()
            .notice
            .as_ref()
            .unwrap()
            .contains("deadline")
    );
    assert!(target.probe_outcomes.is_empty());
}

#[tokio::test]
async fn interruption_remains_visible_and_cannot_reset_history() {
    let (_, settings, mut target, _) = fixture();
    let mut model = Scripted {
        turns: VecDeque::from([vec![call("1", "tcp_banner", 9000)]]),
        ..Default::default()
    };
    let mut operation = Box::pin(assess_target_with(
        config(2),
        &settings,
        &mut target,
        &mut model,
        |request, settings, target, session| {
            Box::pin(async move {
                execute_probe_request_with(request, settings, target, true, session, |_, _, _| {
                    pending::<Result<ProbeResponse, String>>()
                })
                .await;
            })
        },
    ));
    poll_fn(|cx| {
        assert!(operation.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(operation);
    assert!(matches!(
        target.active_coverage.as_ref().unwrap().ports[0].status,
        CoverageStatus::InProgress
    ));
    assert!(target.probe_outcomes.is_empty());
    assert!(
        assess_target(config(2), &settings, &mut target, &mut model)
            .await
            .unwrap_err()
            .contains("already started")
    );
}

#[tokio::test]
async fn every_batch_is_offered_to_ai_with_no_implicit_http_selection() {
    struct AllBanners {
        calls: usize,
    }
    impl ProbeModel for AllBanners {
        async fn next(
            &mut self,
            context: String,
            _: Vec<ProbeToolFeedback>,
            _: Instant,
        ) -> Result<Vec<ProbeToolCall>, String> {
            self.calls += 1;
            let data: serde_json::Value = serde_json::from_str(&context).unwrap();
            let ports = data["open_tcp_ports"].as_array().unwrap();
            assert!(ports.len() <= crate::settings::ACTIVE_BATCH_SIZE);
            Ok(ports.iter().filter(|port|port["active_probe_completed"]==false).map(|port|ProbeToolCall{
                id:format!("{}-{}",self.calls,port["endpoint"]),name:"tcp_banner".into(),arguments:json!({"endpoint":port["endpoint"],"reason":"Read a server greeting"}),
            }).collect())
        }
    }
    let (_, mut settings, mut target, _) = fixture();
    settings.ports = (1..=35).collect();
    target.results = settings
        .ports
        .iter()
        .map(|&port| ScanResult::new(port, ScanMode::Tcp, PortStatus::Open, Duration::ZERO))
        .collect();
    let mut model = AllBanners { calls: 0 };
    assess_target_with(config(35), &settings, &mut target, &mut model, execute)
        .await
        .unwrap();
    assert_eq!(target.probe_outcomes.len(), 35);
    assert_eq!(target.active_coverage.as_ref().unwrap().ports.len(), 35);
    assert_eq!(model.calls, 6);
    assert!(target.probe_outcomes.iter().all(|outcome|matches!(outcome,ProbeOutcome::Attempted{request,..} if request.kind==ProbeKind::TcpBanner)));
}

#[test]
fn tool_arguments_cannot_override_the_operation_or_add_payloads_or_audit_identifiers() {
    for (field, value) in [
        ("kind", json!("mqtt_connect")),
        ("payload", json!("arbitrary data")),
        ("tool_call_id", json!("forged")),
    ] {
        let mut proposal = call("actual-provider-id", "http_head", 9000);
        proposal.arguments[field] = value;
        assert!(super::decode_call(&proposal).is_err());
    }
    let mut proposal = call(" ", "http_head", 9000);
    assert!(super::decode_call(&proposal).is_err());
    proposal.id = "valid-id".into();
    proposal.arguments["reason"] = json!(" ");
    assert!(super::decode_call(&proposal).is_err());
}

#[tokio::test]
async fn every_registered_operation_passes_through_the_same_scope_budget_and_feedback_path() {
    let (_, settings, mut target, _) = fixture();
    let calls = crate::scan::probes::registered()
        .iter()
        .map(|probe| call(probe.kind().name(), probe.kind().name(), 9000))
        .collect();
    let mut model = Scripted {
        turns: VecDeque::from([calls, vec![]]),
        ..Default::default()
    };
    assess_target_with(config(9), &settings, &mut target, &mut model, execute)
        .await
        .unwrap();
    assert_eq!(target.probe_outcomes.len(), 9);
    assert_eq!(model.feedback[1].len(), 9);
    assert!(
        target
            .probe_outcomes
            .iter()
            .all(|outcome| matches!(outcome, ProbeOutcome::Attempted { .. }))
    );
    assert!(
        model.feedback[1]
            .iter()
            .all(|feedback| feedback.result["endpoint"] == "192.0.2.10:9000")
    );
    let mut request = fixture().0;
    request.kind = ProbeKind::PortmapperDump;
    let mut response = match response(ProbeKind::PortmapperDump) {
        ProbeResponse::Protocol(reply) => reply,
        _ => panic!("Expected a protocol result"),
    };
    response.rpc_mappings = Some(vec![crate::model::rpc::RpcMapping {
        program: 100003,
        program_version: 3,
        protocol: 6,
        port: 2049,
    }]);
    let feedback = super::outcome_feedback(&ProbeOutcome::Attempted {
        request,
        elapsed: Duration::ZERO,
        result: Ok(ProbeResponse::Protocol(response)),
    });
    assert_eq!(feedback["advertised_rpc_registrations"][0]["port"], 2049);
    assert_eq!(feedback["rpc_endpoints_probed"], false);
}
