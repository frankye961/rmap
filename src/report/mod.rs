//! Console and Markdown reports, kept separate from measured data and AI interpretation.

mod ai;
pub mod assessment;
pub mod assessment_ai;
mod branding;
mod constants;
mod coverage;
mod measured;
mod probes;
pub mod progress;

pub use ai::print_ai_analysis;
pub use branding::print_banner;
pub use coverage::print_coverage;
pub use measured::print_results;
pub use probes::print_probe_outcomes;

/// Render only newly completed active sections for appending after the measured report.
pub fn render_active_sections(target: &crate::model::assessment::TargetAssessment) -> String {
    let mut section = coverage::render_markdown(target);
    section.push_str(&probes::render_markdown(&target.probe_outcomes));
    section
}
