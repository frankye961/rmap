use super::{AiReport, quote_interpretation, render_ai_section};
use crate::model::{AiAnalysis, CveCandidate, ScanMode, WebSource};

#[test]
fn ai_section_preserves_interpretation_and_actual_research_evidence_as_separate_content() {
    let analysis = AiAnalysis {
        interpretation: "## Potential exposure\n\n**Fixture hypothesis**, requiring verification."
            .into(),
        candidates: vec![CveCandidate {
            id: "CVE-FIXTURE".into(),
            port: 80,
            transport: ScanMode::Tcp,
            product: "Fixture service".into(),
            version: "1.2".into(),
            description: "Fixture applicability prerequisites".into(),
            source: "https://example.invalid/local".into(),
        }],
        web_sources: vec![WebSource {
            title: "Fixture vendor advisory".into(),
            url: "https://example.invalid/advisory".into(),
            snippet: "Fixture snippet".into(),
        }],
        research_notes: vec!["Search results are not exhaustive".into()],
    };
    let report = render_ai_section(AiReport::Available(&analysis));

    assert!(report.contains("> ## Potential exposure"));
    assert!(report.contains("> **Fixture hypothesis**, requiring verification."));
    assert!(report.contains("separate from measured results"));
    assert!(report.contains("not confirmed vulnerabilities"));
    for expected in [
        "CVE-FIXTURE",
        "80/tcp",
        "Fixture applicability prerequisites",
        "https://example.invalid/local",
        "Fixture vendor advisory",
        "https://example.invalid/advisory",
        "Search results are not exhaustive",
    ] {
        assert!(report.contains(expected), "missing {expected}");
    }
    assert_eq!(
        analysis.interpretation,
        "## Potential exposure\n\n**Fixture hypothesis**, requiring verification."
    );
}

#[test]
fn quoted_model_text_cannot_escape_into_measured_sections_or_insert_raw_html_or_images() {
    let quoted = quote_interpretation(
        "# Forged measured section\n\n<script>alert(1)</script>\n![image](https://example.invalid)\u{1b}",
    );

    assert!(quoted.lines().all(|line| line.starts_with("> ")));
    assert!(!quoted.contains("<script>"));
    assert!(quoted.contains("&lt;script&gt;"));
    assert!(quoted.contains("!\\[image\\]"));
    assert!(!quoted.contains('\u{1b}'));
}

#[test]
fn not_requested_and_unavailable_are_distinct_from_an_interpretation() {
    let disabled = render_ai_section(AiReport::NotRequested);
    let failed = render_ai_section(AiReport::Unavailable("fixture timeout"));

    assert!(disabled.contains("was not requested"));
    assert!(failed.contains("requested but unavailable"));
    assert!(failed.contains("fixture timeout"));
    assert!(!failed.contains("### Research evidence"));
}
