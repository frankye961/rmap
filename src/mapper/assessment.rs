use crate::cli::CliConfig;
use crate::model::assessment::AssessmentSettings;
use std::net::Ipv4Addr;

/// Map validated CLI inputs into an assessment settings snapshot.
pub fn map_assessment_settings(_config: &CliConfig) -> Result<AssessmentSettings, String> {
    let mut _addresses: Vec<Ipv4Addr> = Vec::new();
    let mut _ports: Vec<u16> = Vec::new();
    for _address in &_config.target {
        let _target = _address.parse::<Ipv4Addr>();
        _addresses.push(_target.map_err(|_| "Could not parse target as ipv4".to_string())?);
    }
    for _port in &_config.ports {
        _ports.push(
            _port
                .parse::<u16>()
                .map_err(|_| "Could not parse port as u16".to_string())?,
        );
    }
    Ok(AssessmentSettings {
        method: _config.mode,
        target_scope: _addresses,
        ports: _ports,
        timeout: _config.timeout,
        requested_concurrency: _config.concurrency,
    })
}

#[cfg(test)]
#[path = "../../tests/mapper/assessment.rs"]
mod tests;
