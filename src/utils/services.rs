//! Offline, transport-aware registered/default port hints, independent of observed identity.

use crate::model::ScanMode;
use std::collections::HashMap;
use std::sync::OnceLock;

type Catalog<'a> = HashMap<(u16, ScanMode), Vec<&'a str>>;
static CATALOG: OnceLock<Catalog<'static>> = OnceLock::new();

pub fn hints(port: u16, mode: ScanMode) -> &'static [&'static str] {
    CATALOG
        .get_or_init(|| {
            let mut catalog = parse(include_str!("../../data/registered-services.tsv"));
            add_entries(
                &mut catalog,
                include_str!("../../data/application-ports.tsv"),
            );
            catalog
        })
        .get(&(port, mode.transport()))
        .map_or(&[], Vec::as_slice)
}

fn parse(text: &str) -> Catalog<'_> {
    let mut catalog = HashMap::new();
    add_entries(&mut catalog, text);
    catalog
}

fn add_entries<'a>(catalog: &mut Catalog<'a>, text: &'a str) {
    for line in text.lines() {
        let fields: Vec<_> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        let [ports, transports, name] = fields.as_slice() else {
            continue;
        };
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            continue;
        }
        let (start, end) = ports.split_once('-').unwrap_or((ports, ports));
        let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
            continue;
        };
        if start == 0 || start > end {
            continue;
        }
        for transport in transports.split(',') {
            let mode = match transport {
                "tcp" => ScanMode::Tcp,
                "udp" => ScanMode::Udp,
                _ => continue,
            };
            for port in start..=end {
                let names = catalog.entry((port, mode)).or_default();
                if !names.contains(name) {
                    names.push(name);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/utils/services.rs"]
mod tests;
