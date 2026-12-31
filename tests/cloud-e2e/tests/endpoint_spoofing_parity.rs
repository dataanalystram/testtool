//! Endpoint-spoofing regression parity across the AWS, GCP and Azure adapters (Stage A; no
//! emulator needed). Emulator mode sends dummy credentials and disables TLS expectations, so an
//! emulator endpoint must be a real loopback address. The SAME hostile table is run through
//! `axiom_cloud_aws::loopback_endpoint`, `axiom_cloud_gcp::loopback_endpoint` and
//! `axiom_cloud_azure::validate_endpoint(_, emulator = true)`; every entry must be refused by all
//! three, and the accepted table must be accepted by all three. A divergence is a failure.
//!
//! `{p}` marks where the Azure path-style account segment goes (`/devstoreaccount1`); AWS and GCP
//! take a bare origin.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_evidence::{Evidence, Target};

const SUITE: &str = "cloud-endpoint-spoofing";

const HOSTILE: &[(&str, &str)] = &[
    ("SPOOF-01-loopback-prefix-hostname", "http://127.0.0.1.evil.example:4566{p}"),
    ("SPOOF-02-userinfo-host-confusion", "http://127.0.0.1:4566@evil.example:4566{p}"),
    ("SPOOF-03-credentials-in-url", "http://user:pass@127.0.0.1:4566{p}"),
    ("SPOOF-04-public-host", "http://evil.example:4566{p}"),
    ("SPOOF-05-aws-imds", "http://169.254.169.254:8080{p}"),
    ("SPOOF-06-gcp-metadata-name", "http://metadata.google.internal:8080{p}"),
    ("SPOOF-07-localhost-subdomain", "http://localhost.evil.example:4566{p}"),
    ("SPOOF-08-missing-port", "http://127.0.0.1{p}"),
    ("SPOOF-09-real-cloud-https", "https://storage.googleapis.com{p}"),
    ("SPOOF-10-non-http-scheme", "ftp://127.0.0.1:4566{p}"),
    ("SPOOF-11-file-scheme", "file:///etc/passwd"),
    ("SPOOF-12-unspecified-address", "http://0.0.0.0:4566{p}"),
    ("SPOOF-13-ipv4-mapped-ipv6", "http://[::ffff:7f00:1]:4566{p}"),
    ("SPOOF-14-query-string", "http://127.0.0.1:4566{p}?x-amz-security-token=steal"),
    ("SPOOF-15-fragment", "http://127.0.0.1:4566{p}#evil.example"),
    ("SPOOF-16-dns-loopback-alias", "http://localtest.me:4566{p}"),
    ("SPOOF-17-private-lan", "http://10.0.0.5:4566{p}"),
    ("SPOOF-18-encoded-dot-host", "http://127.0.0.1%2eevil.example:4566{p}"),
    ("SPOOF-19-not-a-url", "127.0.0.1:4566"),
];

const ACCEPTED: &[(&str, &str)] = &[
    ("LOOP-01-ipv4-loopback", "http://127.0.0.1:4566{p}"),
    ("LOOP-02-localhost", "http://localhost:4577{p}"),
    ("LOOP-03-ipv6-loopback", "http://[::1]:4588{p}"),
    ("LOOP-04-https-loopback", "https://127.0.0.1:4577{p}"),
];

fn aws(u: &str) -> bool {
    axiom_cloud_aws::loopback_endpoint(&u.replace("{p}", "")).is_ok()
}
fn gcp(u: &str) -> bool {
    axiom_cloud_gcp::loopback_endpoint(&u.replace("{p}", "")).is_ok()
}
fn azure(u: &str) -> bool {
    axiom_cloud_azure::validate_endpoint(&u.replace("{p}", "/devstoreaccount1"), true).is_ok()
}

fn run(table: &[(&'static str, &str)], want_accept: bool) -> Vec<String> {
    let mut failures = Vec::new();
    for (id, u) in table {
        let got = [("aws", aws(u)), ("gcp", gcp(u)), ("azure", azure(u))];
        let ok = got.iter().all(|(_, accepted)| *accepted == want_accept);
        Evidence::new(SUITE, &format!("{id}-parity"))
            .controls(&["DIRECTIVE-6", "SOC2-CC6.6"])
            .provider("aws+gcp+azure", Target::Local)
            .expected(if want_accept { "accepted by all three adapters" } else { "refused by all three adapters" })
            .outcome(ok, format!("{u} -> {got:?}"));
        if !ok {
            failures.push(format!("{id}: {u} -> {got:?}"));
        }
    }
    failures
}

#[test]
fn hostile_endpoints_are_refused_by_every_adapter() {
    let f = run(HOSTILE, false);
    assert!(f.is_empty(), "endpoint spoofing parity failures:\n{}", f.join("\n"));
}

#[test]
fn loopback_endpoints_are_accepted_by_every_adapter() {
    let f = run(ACCEPTED, true);
    assert!(f.is_empty(), "loopback parity failures:\n{}", f.join("\n"));
}
