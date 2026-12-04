//! CLI reference text derived from the same defaults used by parsing.

use crate::settings::{DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT_MS, MAX_CONCURRENCY, MAX_TARGETS};

pub fn usage() -> String {
    format!(
        "Usage: rmap --target TARGET[,TARGET...] [--tcp | --udp] [--syn | --ack | --fin] [--ports LIST] [--exclude-ports LIST] [--timeout-ms MILLISECONDS] [--concurrency N] [--ai]\n--syn selects TCP SYN scanning; --ack selects TCP ACK reachability probing; --fin selects TCP FIN probing. Each works alone or with --tcp; select only one technique and do not combine it with --udp. Linux raw sockets require CAP_NET_RAW; no application banners are collected.\nDefaults: TCP, all ports from 1 to 65535, timeout {DEFAULT_TIMEOUT_MS} ms, concurrency {DEFAULT_CONCURRENCY} (1-{MAX_CONCURRENCY}).\nFull-range scans and --ports lists containing ranges show only open ports, or unfiltered results for --ack, or open|filtered candidates for --fin; individual-port lists show all outcomes. ACK resets do not establish whether a service is open or closed. FIN silence confirms neither an open service nor filtering.\nPort lists accept individual ports and inclusive ranges, e.g. 22,80-82,443.\nTargets accept IPv4 addresses and CIDR subnets; at most {MAX_TARGETS} unique targets. Targets are scanned once each, in first-occurrence order.\n--exclude-ports requires an earlier --ports list and must leave at least one port.\nReports separate observed SERVICE from unconfirmed PORT HINT associations. Application identification runs in TCP connect mode; raw scans and UDP retain hints without extra application probes."
    )
}
