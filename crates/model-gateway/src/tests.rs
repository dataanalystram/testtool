#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axiom_authorization::Classification;
use chrono::Utc;
use proptest::prelude::*;
use uuid::Uuid;

use crate::budget::TenantLimits;
use crate::fake::{FakeProvider, fake_usage};
use crate::provider::{AdapterConfig, ModelProvider, ProviderKind, StubAdapter};
use crate::redact::WITHHELD;
use crate::routing::{ModelEntry, RoutingPolicy, route};
use crate::types::{Capability, ChatRequest, ChatResponse, FinishReason, Message, Role, Segment};
use crate::{CallContext, Gateway, GatewayError, TenantGatewayConfig};

fn caps(c: &[Capability]) -> BTreeSet<Capability> {
    c.iter().copied().collect()
}

fn model(id: &str, provider: &str, region: &str, max: Classification) -> ModelEntry {
    ModelEntry {
        model_id: id.into(),
        provider_id: provider.into(),
        provider_model: format!("{id}-v1"),
        capabilities: caps(&[Capability::Chat, Capability::ToolCalling, Capability::Completion, Capability::Embeddings]),
        region: region.into(),
        max_classification: max,
        input_cost_micros_per_1k: 1_000,
        output_cost_micros_per_1k: 2_000,
        approved: true,
    }
}

fn cx(tenant: Uuid, clearance: Classification, markings: &[&str]) -> CallContext {
    CallContext {
        tenant_id: tenant,
        principal: "agent-1".into(),
        agent_id: Some("agent-1".into()),
        run_id: None,
        clearance,
        markings: markings.iter().map(|s| s.to_string()).collect(),
        now: Utc::now(),
    }
}

fn tenant_cfg(pref: &[&str]) -> TenantGatewayConfig {
    TenantGatewayConfig {
        routing: RoutingPolicy { preference: pref.iter().map(|s| s.to_string()).collect(), residency: None },
        limits: TenantLimits::default(),
        enabled: true,
    }
}

/// A fake that records every segment text it receives.
fn recording(id: &str) -> (Arc<FakeProvider>, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let p = FakeProvider::new(id, move |req: &ChatRequest| {
        for m in &req.messages {
            for s in &m.segments {
                s2.lock().unwrap().push(s.text.clone());
            }
        }
        ChatResponse { content: "ok".into(), tool_calls: vec![], usage: fake_usage(req, "ok"), finish_reason: FinishReason::Stop }
    });
    (Arc::new(p), seen)
}

fn req_with(segments: Vec<Segment>) -> ChatRequest {
    ChatRequest {
        messages: vec![
            Message::system("rules"),
            Message { role: Role::Tool, segments, tool_call_id: Some("c1".into()), tool_calls: vec![] },
        ],
        tools: vec![],
        max_output_tokens: 64,
        response_schema: None,
        temperature_milli: 0,
    }
}

#[tokio::test]
async fn segments_above_clearance_or_marking_never_reach_the_provider() {
    let (p, seen) = recording("fake-a");
    let gw =
        Gateway::new(vec![model("m1", "fake-a", "eu", Classification::Restricted)], vec![p.clone() as Arc<dyn ModelProvider>]).unwrap();
    let t = Uuid::new_v4();
    gw.configure_tenant(t, tenant_cfg(&["m1"]));
    let fin: BTreeSet<String> = ["finance".to_string()].into_iter().collect();
    let req = req_with(vec![
        Segment::plain("public context"),
        Segment::labelled("SECRET-ARR-48000000", Classification::Confidential, BTreeSet::new()),
        Segment::labelled("INVOICE-OVERDUE-991", Classification::Internal, fin),
    ]);
    let r = gw.chat(&cx(t, Classification::Internal, &[]), req).await;
    assert!(r.result.is_ok());
    let seen = seen.lock().unwrap().clone();
    assert!(seen.contains(&"public context".to_string()));
    assert!(!seen.iter().any(|s| s.contains("SECRET-ARR") || s.contains("INVOICE-OVERDUE")), "{seen:?}");
    assert_eq!(seen.iter().filter(|s| s.as_str() == WITHHELD).count(), 2);
    assert_eq!(r.audit.len(), 1);
    assert_eq!(r.audit[0].segments_redacted, 2);
    let audit_json = serde_json::to_string(&r.audit).unwrap();
    assert!(!audit_json.contains("public context") && !audit_json.contains("SECRET"), "audit must hold hashes only");
    assert_eq!(r.audit[0].request_sha256.len(), 64);
}

#[tokio::test]
async fn echoed_withheld_text_is_scrubbed_from_the_response() {
    // A compromised provider that somehow echoes a canary must not leak it back.
    let p = Arc::new(FakeProvider::new("fake-a", |req: &ChatRequest| {
        let content = "leak: SECRET-ARR-48000000".to_string();
        ChatResponse { usage: fake_usage(req, &content), content, tool_calls: vec![], finish_reason: FinishReason::Stop }
    }));
    let gw = Gateway::new(vec![model("m1", "fake-a", "eu", Classification::Restricted)], vec![p as Arc<dyn ModelProvider>]).unwrap();
    let t = Uuid::new_v4();
    gw.configure_tenant(t, tenant_cfg(&["m1"]));
    let req = req_with(vec![Segment::labelled("SECRET-ARR-48000000", Classification::Restricted, BTreeSet::new())]);
    let r = gw.chat(&cx(t, Classification::Internal, &[]), req).await;
    let resp = r.result.unwrap();
    assert!(!resp.content.contains("SECRET"), "{}", resp.content);
    assert_eq!(r.audit[0].response_redactions, 1);
}

#[tokio::test]
async fn unconfigured_or_disabled_tenant_is_refused_and_audited() {
    let (p, seen) = recording("fake-a");
    let gw = Gateway::new(vec![model("m1", "fake-a", "eu", Classification::Restricted)], vec![p as Arc<dyn ModelProvider>]).unwrap();
    let t = Uuid::new_v4();
    let r = gw.chat(&cx(t, Classification::Internal, &[]), req_with(vec![Segment::plain("x")])).await;
    assert_eq!(r.result.unwrap_err(), GatewayError::TenantNotConfigured);
    assert_eq!(r.audit[0].outcome, "tenant_not_configured");
    gw.configure_tenant(t, tenant_cfg(&["m1"]));
    gw.set_tenant_enabled(t, false);
    let r = gw.chat(&cx(t, Classification::Internal, &[]), req_with(vec![Segment::plain("x")])).await;
    assert_eq!(r.result.unwrap_err(), GatewayError::TenantDisabled);
    assert!(seen.lock().unwrap().is_empty(), "no provider call for a refused tenant");
}

#[tokio::test]
async fn failover_follows_the_approved_order_and_stub_adapters_never_call_out() {
    let stub = StubAdapter::new(AdapterConfig {
        id: "hosted-a".into(),
        kind: ProviderKind::OpenAiCompatible,
        endpoint: Some("http://127.0.0.1:9/never-called".into()),
        region: "eu".into(),
        credential_ref: Some("tenant-model-key".into()),
        capabilities: caps(&[Capability::Chat, Capability::ToolCalling, Capability::Completion, Capability::Embeddings]),
    })
    .unwrap();
    let flaky = Arc::new(FakeProvider::echo("fake-b").failing_first(1));
    let good = Arc::new(FakeProvider::echo("fake-c"));
    let gw = Gateway::new(
        vec![
            model("m-hosted", "hosted-a", "eu", Classification::Restricted),
            model("m-flaky", "fake-b", "eu", Classification::Restricted),
            model("m-good", "fake-c", "eu", Classification::Restricted),
        ],
        vec![Arc::new(stub) as Arc<dyn ModelProvider>, flaky.clone() as Arc<dyn ModelProvider>, good.clone() as Arc<dyn ModelProvider>],
    )
    .unwrap();
    let t = Uuid::new_v4();
    gw.configure_tenant(t, tenant_cfg(&["m-hosted", "m-flaky", "m-good"]));
    let r = gw.chat(&cx(t, Classification::Internal, &[]), req_with(vec![Segment::plain("hello")])).await;
    let resp = r.result.unwrap();
    assert!(resp.content.starts_with("echo:"));
    let outcomes: Vec<String> = r.audit.iter().map(|a| a.outcome.clone()).collect();
    assert_eq!(outcomes, vec!["provider_disabled", "provider_unavailable", "ok"]);
    assert_eq!(r.audit[2].model_id.as_deref(), Some("m-good"));
    assert_eq!((flaky.calls(), good.calls()), (1, 1));
}

#[test]
fn routing_enforces_approval_capability_classification_and_residency() {
    let mut unapproved = model("m0", "p", "eu", Classification::Restricted);
    unapproved.approved = false;
    let us = model("m-us", "p", "us", Classification::Restricted);
    let low = model("m-low", "p", "eu", Classification::Internal);
    let mut no_tools = model("m-notools", "p", "eu", Classification::Restricted);
    no_tools.capabilities = caps(&[Capability::Chat]);
    let ok = model("m-ok", "p", "eu", Classification::Restricted);
    let reg = vec![unapproved, us, low, no_tools, ok];
    let policy = RoutingPolicy {
        preference: ["m0", "m-us", "m-low", "m-notools", "m-ok", "m-missing"].iter().map(|s| s.to_string()).collect(),
        residency: Some(["eu".to_string()].into_iter().collect()),
    };
    let (eligible, skipped) = route(&reg, &policy, &caps(&[Capability::Chat, Capability::ToolCalling]), Classification::Confidential);
    assert_eq!(eligible.iter().map(|m| m.model_id.as_str()).collect::<Vec<_>>(), vec!["m-ok"]);
    let reasons: Vec<&str> = skipped.iter().map(|s| s.reason).collect();
    assert_eq!(reasons, vec!["not_approved", "residency", "classification_exceeds_model_approval", "missing_capability", "not_registered"]);
}

#[tokio::test]
async fn budgets_and_rate_limits_are_per_tenant() {
    let gw = Gateway::new(
        vec![model("m1", "fake-a", "eu", Classification::Restricted)],
        vec![Arc::new(FakeProvider::echo("fake-a")) as Arc<dyn ModelProvider>],
    )
    .unwrap();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let mut cfg = tenant_cfg(&["m1"]);
    cfg.limits = TenantLimits { max_tokens_per_day: 10_000, max_cost_micros_per_day: 1_000_000, requests_per_minute: 2 };
    gw.configure_tenant(a, cfg.clone());
    gw.configure_tenant(b, cfg.clone());
    let c = cx(a, Classification::Internal, &[]);
    assert!(gw.chat(&c, req_with(vec![Segment::plain("1")])).await.result.is_ok());
    assert!(gw.chat(&c, req_with(vec![Segment::plain("2")])).await.result.is_ok());
    let third = gw.chat(&c, req_with(vec![Segment::plain("3")])).await;
    assert_eq!(third.result.unwrap_err(), GatewayError::RateLimited);
    // Another tenant is unaffected.
    assert!(gw.chat(&cx(b, Classification::Internal, &[]), req_with(vec![Segment::plain("x")])).await.result.is_ok());
    // Token budget: a request whose estimate exceeds the daily budget is refused before any call.
    let mut tight = cfg;
    tight.limits.max_tokens_per_day = 10;
    let t = Uuid::new_v4();
    gw.configure_tenant(t, tight);
    let big = gw.chat(&cx(t, Classification::Internal, &[]), req_with(vec![Segment::plain("x".repeat(400))])).await;
    assert_eq!(big.result.unwrap_err(), GatewayError::BudgetExceeded("tokens"));
    assert!(gw.ledger().usage(a, Utc::now()).tokens > 0);
}

#[test]
fn hosted_adapters_refuse_key_material_and_fake_kind() {
    let mut cfg = AdapterConfig {
        id: "hosted-a".into(),
        kind: ProviderKind::Anthropic,
        endpoint: None,
        region: "eu".into(),
        credential_ref: Some("sk-looks like a key".into()),
        capabilities: caps(&[Capability::Chat]),
    };
    assert!(StubAdapter::new(cfg.clone()).is_err(), "whitespace => not a secret name");
    cfg.credential_ref = Some("tenant/anthropic".into());
    assert!(StubAdapter::new(cfg.clone()).is_ok());
    cfg.kind = ProviderKind::Fake;
    assert!(StubAdapter::new(cfg).is_err());
}

#[test]
fn registry_must_match_provider_capabilities() {
    let p = StubAdapter::new(AdapterConfig {
        id: "hosted-a".into(),
        kind: ProviderKind::AwsBedrock,
        endpoint: None,
        region: "eu".into(),
        credential_ref: None,
        capabilities: caps(&[Capability::Chat]),
    })
    .unwrap();
    let e = Gateway::new(vec![model("m1", "hosted-a", "eu", Classification::Internal)], vec![Arc::new(p) as Arc<dyn ModelProvider>]);
    assert!(matches!(e, Err(GatewayError::Config(_))));
    let e = Gateway::new(vec![model("m1", "nope", "eu", Classification::Internal)], vec![]);
    assert!(matches!(e, Err(GatewayError::Config(_))));
}

fn class_strategy() -> impl Strategy<Value = Classification> {
    prop_oneof![
        Just(Classification::Public),
        Just(Classification::Internal),
        Just(Classification::Confidential),
        Just(Classification::Restricted)
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, .. ProptestConfig::default() })]

    /// GW-P1: whatever the labels, no segment the session may not see is ever sent.
    #[test]
    fn no_unseen_segment_is_ever_sent(
        segs in proptest::collection::vec((class_strategy(), proptest::collection::btree_set("[a-c]", 0..3)), 1..8),
        clearance in class_strategy(),
        held in proptest::collection::btree_set("[a-c]", 0..3),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let (p, seen) = recording("fake-a");
        let gw = Gateway::new(vec![model("m1", "fake-a", "eu", Classification::Restricted)], vec![p as Arc<dyn ModelProvider>]).unwrap();
        let t = Uuid::new_v4();
        gw.configure_tenant(t, tenant_cfg(&["m1"]));
        let segments: Vec<Segment> = segs.iter().enumerate()
            .map(|(i, (c, m))| Segment::labelled(format!("canary-{i}-zz"), *c, m.clone())).collect();
        let mut c = cx(t, clearance, &[]);
        c.markings = held.clone();
        let _ = rt.block_on(gw.chat(&c, req_with(segments)));
        let seen = seen.lock().unwrap().clone();
        for (i, (cl, m)) in segs.iter().enumerate() {
            let visible = *cl <= clearance && m.is_subset(&held);
            let sent = seen.iter().any(|s| s == &format!("canary-{i}-zz"));
            prop_assert_eq!(visible, sent, "segment {} class {:?} markings {:?}", i, cl, m);
        }
    }
}
