use super::{parse, request};
use crate::model::active_probe::ProbeKind;
fn reply(xid: u32) -> Vec<u8> {
    [xid, 1, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect()
}
#[test]
fn rpc_adapters_reuse_expected_programs_and_reject_wrong_transactions() {
    for (kind, program, version, procedure) in [
        (ProbeKind::PortmapperNull, 100000u32, 2u32, 0u32),
        (ProbeKind::PortmapperDump, 100000, 2, 4),
        (ProbeKind::NfsNull, 100003, 3, 0),
    ] {
        let bytes = request(kind, 42);
        assert_eq!(&bytes[12..16], &program.to_be_bytes());
        assert_eq!(&bytes[16..20], &version.to_be_bytes());
        assert_eq!(&bytes[20..24], &procedure.to_be_bytes());
        assert!(parse(kind, &reply(43), 42).is_err());
    }
}
#[test]
fn dump_registrations_stay_advertisements_and_are_not_null_success_or_scanned_ports() {
    let mut bytes = reply(42);
    for value in [1u32, 100003, 3, 6, 2049, 0] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    let (info, mappings) = parse(ProbeKind::PortmapperDump, &bytes, 42).unwrap();
    assert_eq!(info.service.as_deref(), Some("rpcbind"));
    assert!(info.observation.as_deref().unwrap().contains("not probed"));
    assert!(!info.observation.as_deref().unwrap().contains("NULL"));
    assert_eq!(mappings.unwrap()[0].port, 2049);
    assert!(parse(ProbeKind::NfsNull, &bytes, 42).is_err());
}
