//! AI interpretation in Markdown, explicitly separated from measured observations.

use super::assessment::escape_table_cell;
use crate::model::AiAnalysis;

pub enum AiReport<'a> {
    NotRequested,
    Unavailable(&'a str),
    Available(&'a AiAnalysis),
}

pub fn render_ai_section(_state: AiReport<'_>) -> String {
    let mut _report = String::from("\n## AI interpretation\n\n");
    match _state {
        AiReport::NotRequested => {
            _report.push_str("AI interpretation was not requested. Enable it with `--ai`.\n");
        }
        AiReport::Unavailable(_error) => {
            _report.push_str("AI interpretation was requested but unavailable. Measured results remain valid.\n\n");
            _report.push_str(&quote_interpretation(_error));
        }
        AiReport::Available(_analysis) => {
            _report.push_str(
                "The following is model-generated interpretation, separate from measured results. \
                 Potential weaknesses and attack categories require defensive verification; \
                 they are not confirmed vulnerabilities or a probability of compromise.\n\n",
            );
            _report.push_str(&quote_interpretation(&_analysis.interpretation));
            _report.push_str(&render_research(_analysis));
        }
    }
    _report
}

fn render_research(_analysis: &AiAnalysis) -> String {
    let mut _report = String::from("\n### Research evidence\n\n");
    for _note in &_analysis.research_notes {
        _report.push_str(&format!("- {}\n", escape_table_cell(_note)));
    }
    if _analysis.web_sources.is_empty() {
        _report.push_str("\nNo web sources were retrieved.\n");
    }
    for _source in &_analysis.web_sources {
        _report.push_str(&format!(
            "\n- **{}**\n  Source: {}\n",
            escape_table_cell(&_source.title),
            escape_table_cell(&_source.url),
        ));
    }
    if !_analysis.candidates.is_empty() {
        _report.push_str("\n### Optional local advisory candidates\n\n");
        for _candidate in &_analysis.candidates {
            _report.push_str(&format!(
                "- **{}** — {}/{}: {} {}\n  {}\n  Source: {}\n",
                escape_table_cell(&_candidate.id),
                _candidate.port,
                _candidate.transport.as_str(),
                escape_table_cell(&_candidate.product),
                escape_table_cell(&_candidate.version),
                escape_table_cell(&_candidate.description),
                escape_table_cell(&_candidate.source),
            ));
        }
    }
    _report.push_str("\nCandidate matches require manual verification, including vendor fixes.\n");
    _report
}

/// Quote every line to keep model text inside the interpretation, escaping HTML and link markup.
fn quote_interpretation(_text: &str) -> String {
    let mut _quoted = String::new();
    for _line in _text.lines() {
        _quoted.push_str("> ");
        for _character in _line.chars() {
            match _character {
                '&' => _quoted.push_str("&amp;"),
                '<' => _quoted.push_str("&lt;"),
                '>' => _quoted.push_str("&gt;"),
                '\\' => _quoted.push_str("&#92;"),
                '[' | ']' => {
                    _quoted.push('\\');
                    _quoted.push(_character);
                }
                value if value.is_control() => _quoted.push(' '),
                value => _quoted.push(value),
            }
        }
        _quoted.push('\n');
    }
    _quoted
}

#[cfg(test)]
#[path = "../../tests/report/assessment_ai.rs"]
mod tests;
