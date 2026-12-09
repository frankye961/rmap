//! One metadata catalog shared by native registration, model tools, and explanations.
use crate::model::active_probe::ProbeKind;

pub struct ProbeDefinition {
    pub kind: ProbeKind,
    pub label: &'static str,
    pub description: &'static str,
    pub operation: &'static str,
    pub validation: &'static str,
    pub limits: &'static str,
    pub attack_surface: &'static str,
}

pub fn definition(kind: ProbeKind) -> &'static ProbeDefinition {
    DEFINITIONS
        .iter()
        .find(|entry| entry.kind == kind)
        .expect("Every registered probe has metadata")
}

const DEFINITIONS: [ProbeDefinition; 9] = [
    ProbeDefinition {
        kind: ProbeKind::HttpHead,
        label: "HTTP HEAD /",
        description: "Plain HTTP HEAD / for measured HTTP evidence or a justified hypothesis; not a generic SSH/MQTT/Kafka test. No arbitrary paths, credentials, proxy, redirects, or response body.",
        operation: "request plain HTTP HEAD / over TCP; no response body, redirects, proxy, or credentials.",
        validation: "The HTTP client parsed a response.",
        limits: "A HEAD response does not test login, application authorization, response bodies, TLS, or vulnerabilities.",
        attack_surface: "A responding HTTP interface is an application entry point. Missing access controls could expose sensitive routes; review authentication and authorization. HEAD alone did not test these or confirm an attack path.",
    },
    ProbeDefinition {
        kind: ProbeKind::HttpsHead,
        label: "HTTPS HEAD /",
        description: "TLS-wrapped HTTP HEAD / with normal certificate verification. Choose explicitly from evidence; no insecure certificate bypass, arbitrary paths, proxy, redirects, credentials, or body.",
        operation: "request HTTPS HEAD / with certificate verification; no response body, redirects, proxy, or credentials.",
        validation: "The HTTP client completed verified TLS and parsed an HTTP response.",
        limits: "HTTPS response metadata is not a TLS configuration audit, application authorization test, or vulnerability finding. IP certificate/name mismatches can prevent identification.",
        attack_surface: "A responding HTTPS application is an entry point for defensive route and access-control review. TLS transport alone does not establish application security; no attack path was demonstrated.",
    },
    ProbeDefinition {
        kind: ProbeKind::TcpBanner,
        label: "TCP greeting",
        description: "Connect and read a bounded server greeting without application data. Suitable for SSH, FTP, SMTP, and server-first protocols. No authentication or cryptographic configuration test.",
        operation: "connect over TCP and read a bounded server greeting without sending application data.",
        validation: "A supported greeting parser recognized the collected bytes.",
        limits: "A greeting is self-reported identity evidence; authentication, cryptographic configuration, and vulnerabilities were not tested.",
        attack_surface: "The responding service exposes a connection entry point and possibly self-reported product/version information. Review the identified protocol's authentication and configuration; a greeting does not confirm an attack path.",
    },
    ProbeDefinition {
        kind: ProbeKind::MqttConnect,
        label: "MQTT CONNECT",
        description: "MQTT 3.1.1 clean-session CONNECT and bounded CONNACK validation. No credentials, publish, subscriptions, or persistent session. Attempt DISCONNECT after acceptance. Does not identify broker software version.",
        operation: "send MQTT 3.1.1 CONNECT with a clean session and no credentials; attempt DISCONNECT if accepted. No publish or subscribe operation.",
        validation: "Parsed MQTT CONNACK; checked header, clean-session flags, and return code.",
        limits: "CONNECT acceptance alone does not establish publish/subscribe permissions. Broker software version, TLS, and vulnerabilities were not tested.",
        attack_surface: "An MQTT endpoint responded. Review its connection and message access policy; no message permissions were tested.",
    },
    ProbeDefinition {
        kind: ProbeKind::KafkaApiVersions,
        label: "Kafka APIs",
        description: "Kafka ApiVersions v0 metadata exchange with correlation and length validation. No messages, topics, credential attempts, or administrative writes. API capabilities are not broker software version.",
        operation: "send a Kafka ApiVersions v0 metadata request with a correlation ID. No topic, message, or administrative operation.",
        validation: "Parsed Kafka ApiVersions v0; checked frame length, matching correlation ID, and API entries/version ranges.",
        limits: "Advertised API versions are capabilities, not the broker release version. Topic access, authentication, TLS, and vulnerabilities were not tested.",
        attack_surface: "The endpoint answered a credential-free API capability request. Permissive topic ACLs could expose data or allow unauthorized publishing. API negotiation does not prove access to topics, messages, or administrative operations; those permissions were not tested.",
    },
    ProbeDefinition {
        kind: ProbeKind::PortmapperNull,
        label: "RPC NULL",
        description: "Portmapper v2 NULL call over TCP with XID and accepted-reply validation. No registration changes or additional endpoint probing.",
        operation: "send a portmapper v2 RPC NULL call to the authorized TCP endpoint.",
        validation: "Validated the RPC transaction ID, accepted-success reply, and argument-free NULL result.",
        limits: "A NULL reply identifies an RPC program/protocol version, not software version, authorization, or vulnerability.",
        attack_surface: "A portmapper RPC endpoint responded. Review RPC exposure and intended network access; this operation tested no registered service or attack path.",
    },
    ProbeDefinition {
        kind: ProbeKind::PortmapperDump,
        label: "RPC DUMP",
        description: "Bounded portmapper v2 DUMP over TCP. Retain advertised program/version/transport/port registrations; never expand scope or contact those advertised endpoints.",
        operation: "request a bounded portmapper v2 DUMP registration list; no advertised endpoint is contacted.",
        validation: "Validated RPC XID/success, list structure, registration values, entry limits, and trailing data.",
        limits: "Registrations are untrusted advertisements, not measured open ports, software versions, or permission to scan additional endpoints.",
        attack_surface: "The RPC registration inventory can inform defensive exposure review. Advertised services may be stale or unreachable; they remain unprobed and do not establish an attack path.",
    },
    ProbeDefinition {
        kind: ProbeKind::NfsNull,
        label: "NFSv3 NULL",
        description: "Argument-free NFSv3 RPC NULL over TCP with XID and exact empty-result validation. No mount, export enumeration, file access, or writes.",
        operation: "send an argument-free NFSv3 RPC NULL call; no filesystem operations.",
        validation: "Validated RPC transaction ID, accepted-success reply, and absence of unexpected NULL payload.",
        limits: "NFS protocol availability does not establish exports, mount permission, file access, software version, or vulnerability.",
        attack_surface: "An NFSv3 RPC endpoint responded. Review intended NFS exposure and export policy separately; no export or file permission was tested.",
    },
    ProbeDefinition {
        kind: ProbeKind::SmbNegotiate,
        label: "SMB2 NEGOTIATE",
        description: "Bounded SMB2 NEGOTIATE over Direct TCP, validating message ID and offered dialect. No session login, share enumeration, file access, or writes.",
        operation: "send a bounded SMB2 NEGOTIATE request over Direct TCP; no login or share access.",
        validation: "Validated SMB2 header/message ID, negotiation status, dialect, and reply layout.",
        limits: "A negotiated SMB dialect is not the server software release. No session authentication, share permissions, file access, or exploitability was tested.",
        attack_surface: "An SMB negotiation endpoint responded. Review intended SMB exposure, authentication, and share permissions separately; no access to shares or files was demonstrated.",
    },
];
