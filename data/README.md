# Port-hint data

Port hints are registered or commonly deployed associations, not measured
service identities. Matching is transport-specific and can return several names.
TCP SYN, ACK, and FIN use TCP associations; no extra packets are sent for hints.

`registered-services.tsv` contains 6,090 grouped association rows extracted from
an IANA-derived JSON snapshot in
[kapetan/service-names-port-numbers](https://github.com/kapetan/service-names-port-numbers/tree/b550f1c8f721f29b7b54612d82c126a24b81d116).
The source commit is dated 2015-07-30, and the snapshot is not a current or
exhaustive registry. Direct retrieval of the current official CSV was unavailable
in the development environment. Only service names, ports/ranges, and TCP/UDP
transport facts are included; descriptions and contact information are omitted.

`application-ports.tsv` supplements registry names with explicit common defaults
for MQTT on 1883, alternate HTTP on 9080, and Kafka on 9092. Multiple associations
are preserved instead of silently overriding a registered name. An endpoint can
run a completely different service.

To refresh, download the current official
[IANA service-name and port-number CSV](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv),
then run:

```bash
python3 tools/update_service_registry.py /path/to/service-names-port-numbers.csv
cargo test --offline --locked utils::services
```

The converter uses Python's standard CSV parser, retains TCP/UDP distinctions
and named ranges, deduplicates entries, and records the input checksum. It makes
no network calls. Review data changes before committing. Runtime lookup uses only
the bundled tables; it does not consult DNS, NSS, or an online registry.
Rebuild or reinstall after refreshing: the tables are embedded in the binary.
