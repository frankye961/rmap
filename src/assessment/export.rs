//! Save rendered target reports separately from scanning and Markdown presentation.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Save one completed target report as <run-id>_<target-ip>.md without overwriting files.
/// The output directory must already exist. On write failure, attempt to remove the partial file.
pub fn save_target_report(
    _output_dir: &Path,
    _run_id: &str,
    _target: Ipv4Addr,
    _markdown: &str,
) -> Result<PathBuf, String> {
    let _file_name = format!("{_run_id}_{_target}.md");
    let _path = _output_dir.join(_file_name);
    write_report(&_path, |_file| _file.write_all(_markdown.as_bytes()))?;
    Ok(_path)
}

/// Append interpretation without replacing the measured report if AI or appending fails.
pub fn append_report_section(_path: &Path, _markdown: &str) -> Result<(), String> {
    let mut _file = OpenOptions::new()
        .append(true)
        .open(_path)
        .map_err(|error| {
            format!(
                "Cannot open report '{}' for appending: {error}",
                _path.display()
            )
        })?;
    _file
        .write_all(_markdown.as_bytes())
        .map_err(|error| format!("Cannot append to report '{}': {error}", _path.display()))
}

/// Close the newly created file before cleanup, including on platforms that forbid unlinking it open.
fn write_report(
    _path: &Path,
    _write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), String> {
    let mut _file = create_file(_path)?;
    let _result = _write(&mut _file);
    drop(_file);

    if let Err(_error) = _result {
        let mut _message = format!("Cannot write report '{}': {_error}", _path.display());
        if let Err(_cleanup_error) = fs::remove_file(_path) {
            _message.push_str(&format!(
                "; cannot remove incomplete report '{}': {_cleanup_error}",
                _path.display(),
            ));
        }
        return Err(_message);
    }
    Ok(())
}

/// Create a writable file without overwriting an existing report.
fn create_file(_path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(_path)
        .map_err(|_error| format!("Cannot create report '{}': {_error}", _path.display()))
}

#[cfg(test)]
#[path = "../../tests/assessment/export.rs"]
mod tests;
