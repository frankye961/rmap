use super::*;

#[test]
fn catalog_is_transport_aware_and_preserves_ambiguous_names() {
    let catalog =
        parse("53 tcp dns\n53 udp domain\n53 udp domain\n53 udp dns\n100-102 tcp,udp test\n");
    assert_eq!(catalog[&(53, ScanMode::Tcp)], ["dns"]);
    assert_eq!(catalog[&(53, ScanMode::Udp)], ["domain", "dns"]);
    assert_eq!(catalog[&(101, ScanMode::Udp)], ["test"]);
}

#[test]
fn rejects_malformed_reserved_and_unsupported_rows() {
    let catalog = parse(
        "0 tcp reserved\n65536 tcp bad\n10-9 tcp bad\n80 sctp other\nfoo tcp bad\n80 tcp invalid/name\n80 tcp http extra\n# comment\n",
    );
    assert!(catalog.is_empty());
}

#[test]
fn bundled_catalog_covers_thousands_of_associations_without_network_access() {
    assert!(
        CATALOG
            .get_or_init(|| {
                let mut c = parse(include_str!("../../data/registered-services.tsv"));
                add_entries(&mut c, include_str!("../../data/application-ports.tsv"));
                c
            })
            .len()
            > 10000
    );
    assert!(hints(22, ScanMode::Tcp).contains(&"ssh"));
    assert!(hints(1883, ScanMode::Tcp).contains(&"mqtt"));
    assert!(hints(9080, ScanMode::Tcp).contains(&"http-alt"));
    assert!(hints(9092, ScanMode::Tcp).contains(&"kafka"));
    assert_eq!(hints(22, ScanMode::Syn), hints(22, ScanMode::Tcp));
    assert!(hints(0, ScanMode::Tcp).is_empty());
}
