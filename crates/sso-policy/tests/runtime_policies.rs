//! Decision tables of the runtime policy engines: delegation, conditional access, authenticators.

use serde::Serialize;
use serde_json::{Map, Value, json};
use sso_policy::attestation_policy::{Aaguid, AuthenticatorPolicies};
use sso_policy::conditional_access::{Cidr, ConditionalAccessEngine};
use sso_policy::delegation_policy::{DelegationEvaluator, parse_authorization_details};
use sso_policy::{PolicyDocument, PolicyEngine};

const KEY_1: &str = "00112233-4455-6677-8899-aabbccddeeff";
const KEY_2: &str = "ffeeddcc-bbaa-9988-7766-554433221100";

const DELEGATION: &str = r"
schema_version: 1
max_delegation_depth: 2
max_delegation_ttl_sec: 600
step_up_max_age_sec: 300
authorization_detail_types: [agent_tool]
autonomous_actions: [read]
require_dpop_resource_prefixes: ['api/vault/']
high_risk:
  - {id: HR-DELETE, action: delete, oversight: human_approval}
  - {id: HR-PROD, action: 'write:prod', oversight: step_up}
  - {id: HR-PAY, action: transfer, oversight: human_approval, autonomous_limit_minor: {USD: 1000},
     resource_prefixes: [api/pay]}
agents:
  planner: &all
    allowed_tools: [crm, pay]
    allowed_actions: [read, delete, 'delete:soft', 'write:prod', transfer, export]
    allowed_resource_prefixes: [api]
    denied_resource_prefixes: ['api/admin/']
  worker: *all
  reader: {allowed_tools: [crm], allowed_actions: [read], allowed_resource_prefixes: [api/orders]}
  sneaky: {allowed_tools: [crm, shell], allowed_actions: [read, 'purge:all'],
    allowed_resource_prefixes: [api], denied_tools: [shell], denied_actions: [purge]}
";

/// `chain | tool action locations [amount currency]; ... | extra request fields | expected`
const DELEGATION_CASES: &str = r#"
planner,reader  | crm read api/orders/1             | {"dpop_bound": false}       | false 600 allow
planner         | crm read api/orders/1             | {"requested_ttl_sec": 60}   | false 60 allow
planner         | crm read api/orders/1             | {"requested_ttl_sec": 0}    | deny DLG-TTL
planner         | crm read api/orders/1             | {"requested_ttl_sec": 601}  | deny DLG-TTL
planner,worker,planner | crm read api/orders        | {}                          | deny DLG-DEPTH
ghost           | crm read api/orders               | {}                          | deny DLG-AGENT
planner         | unknown read api/x                | {}                          | deny DLG-TOOL
sneaky          | shell read api/x                  | {}                          | deny DLG-TOOL
reader          | crm delete api/orders             | {}                          | deny DLG-ACTION
reader          | crm read:all api/orders           | {}                          | deny DLG-ACTION
sneaky          | crm purge:all api/x               | {}                          | deny DLG-ACTION
reader,worker   | crm delete api/orders/1           | {"human_approved": true}    | deny DLG-ACTION
reader          | crm read api/orders-old           | {}                          | deny DLG-RESOURCE
planner         | crm read api/admin/users          | {}                          | deny DLG-RESOURCE
planner         | crm read api/admin?x=1            | {}                          | deny DLG-RESOURCE
planner         | crm read api                      | {}                          | deny DLG-RESOURCE
planner         | crm read api/x/../admin           | {}                          | deny DLG-RAR
planner         | crm read api//admin               | {}                          | deny DLG-RAR
planner         | crm read api/%61dmin              | {}                          | deny DLG-RAR
planner         | crm delete api/x                  | {}                          | require_human_approval
planner         | crm delete:soft api/x             | {}                          | require_human_approval
planner         | crm delete api/x                  | {"human_approved": true}    | true 600 allow
planner         | crm export api/x                  | {}                          | require_human_approval
planner         | crm export api/x                  | {"human_approved": true}    | false 600 allow
planner         | crm write:prod api/x              | {}                          | 300 require_step_up
planner         | crm write:prod api/x              | {"human_approved": true}    | 300 require_step_up
planner         | crm write:prod api/x              | {"uv_age_sec": 301}         | 300 require_step_up
planner         | crm write:prod api/x              | {"uv_age_sec": 300}         | true 600 allow
planner         | crm write:prod api/x; crm delete api/x | {}                     | require_human_approval
planner         | crm write:prod api/x              | {"dpop_bound": false}       | deny DLG-DPOP
planner         | crm read api/vault/1              | {"dpop_bound": false}       | deny DLG-DPOP
planner         | pay transfer api/pay 1000 USD     | {}                          | true 600 allow
planner         | pay transfer api/pay 1001 USD     | {}                          | require_human_approval
planner         | pay transfer api/pay 600 USD; pay transfer api/pay 600 USD | {} | require_human_approval
planner         | pay transfer api/pay 18446744073709551615 USD; pay transfer api/pay 2 USD | {} | require_human_approval
planner         | pay transfer api/pay 1 EUR        | {}                          | require_human_approval
planner         | pay transfer api/pay              | {}                          | require_human_approval
planner         | pay transfer api/pay,api/x 1 USD  | {}                          | require_human_approval
"#;

const ACCESS: &str = r"
schema_version: 1
networks: {trusted: [10.0.0.0/8, '2001:db8::/32'], blocked: [10.6.6.0/24], untrusted_risk: medium}
tiers:
  standard: {}
  elevated: {amr: [two_factor]}
  critical: {amr: [passkey_uv], fresh_uv_within_secs: 900}
sessions:
  low: {max_session_secs: 36000, idle_timeout_secs: 3600}
  medium: {max_session_secs: 7200, idle_timeout_secs: 900}
  high: {max_session_secs: 600, idle_timeout_secs: 300}
rules:
  - id: admins-fresh
    when: {any_group: [admins], events: [login, token_issuance]}
    require: {fresh_uv_within_secs: 300}
    session: {max_session_secs: 1800, idle_timeout_secs: 3600}
    require_dpop: true
  - id: agent-hours
    when: {any_role: [agent-operator]}
    allowed_windows: [{days: [Monday, Friday], start_hour: 9, end_hour: 18}]
  - {id: no-risky-critical, when: {tiers: [critical], network: untrusted, min_risk: high}, deny: true}
";

/// Request fields on top of a low-risk standard login from a trusted address on Monday 09:00 UTC.
const ACCESS_CASES: &str = r#"
{}                                                                | allow 3600 36000 false
{"client_ip": "2001:db8::1"}                                      | allow 3600 36000 false
{"client_ip": "203.0.113.9"}                                      | allow 900 7200 false
{"client_ip": "203.0.113.9", "risk": "high"}                      | allow 300 600 false
{"client_ip": null}                                               | network_blocked deny CA-NETWORK
{"client_ip": "10.6.6.1"}                                         | network_blocked deny CA-NETWORK
{"client_ip": "::ffff:10.6.6.1"}                                  | network_blocked deny CA-NETWORK
{"requested_session_secs": 120, "requested_idle_secs": 9999}      | allow 120 120 false
{"client_tier": "elevated"}                                       | require_step_up null two_factor
{"client_tier": "elevated", "amr": ["two_factor"]}                | allow 3600 36000 false
{"client_tier": "elevated", "amr": ["passkey_uv"]}                | allow 3600 36000 false
{"client_tier": "critical", "amr": ["two_factor"], "uv_age_secs": 1}   | require_step_up 900 passkey_uv
{"client_tier": "critical", "amr": ["passkey_uv"]}                     | require_step_up 900 passkey_uv
{"client_tier": "critical", "amr": ["passkey_uv"], "uv_age_secs": 901} | require_step_up 900 passkey_uv
{"client_tier": "critical", "amr": ["passkey_uv"], "uv_age_secs": 900} | allow 3600 36000 false
{"client_tier": "critical", "groups": ["admins"]}                 | require_step_up 300 passkey_uv
{"groups": ["x", "admins"], "amr": ["passkey_uv"], "uv_age_secs": 300} | allow 1800 1800 true
{"groups": ["admins"], "event": "step_up"}                        | allow 3600 36000 false
{"roles": ["agent-operator"]}                                     | allow 3600 36000 false
{"roles": ["agent-operator"], "now_epoch_sec": 1798448399}        | outside_time_window deny agent-hours
{"roles": ["agent-operator"], "now_epoch_sec": 1798480799}        | allow 3600 36000 false
{"roles": ["agent-operator"], "now_epoch_sec": 1798480800}        | outside_time_window deny agent-hours
{"roles": ["agent-operator"], "now_epoch_sec": 1798534800}        | outside_time_window deny agent-hours
{"now_epoch_sec": 9223372036854775807}                            | invalid_clock deny CA-CLOCK
{"client_tier": "critical", "client_ip": "203.0.113.9", "risk": "high"} | rule_denied deny no-risky-critical
"#;

const AUTHENTICATORS: &str = r"
schema_version: 1
realms:
  open: {attestation: {mode: any}}
  lax: {attestation: {mode: any}, require_user_verification: false}
  admin: {attestation: {mode: hardware_only}}
  blocklist: {attestation: {mode: denied_aaguids, aaguids: [ffeeddcc-bbaa-9988-7766-554433221100]}}
clients:
  vault: {attestation: {mode: allowed_aaguids, aaguids: [00112233-4455-6677-8899-aabbccddeeff]}}
  relaxed: {attestation: {mode: any}, require_user_verification: false}
";

/// `realm client | model trust [flags] | violations`; `!uv` is a missing user verification, `be` and
/// `bs` are the backup flags, and `other` is a certificate issued for model 2.
const AUTHENTICATOR_CASES: &str = "
open -        | 1 unverified be bs      |
lax -         | 1 unverified !uv        |
open -        | 1 unverified !uv        | user_verification_required
open relaxed  | 1 unverified !uv        | user_verification_required
open vault    | 1 chain_verified !uv    | user_verification_required
open unlisted | 1 chain_verified        |
open -        | 1 unverified bs         | inconsistent_backup_flags
open -        | 1 chain_verified other  | aaguid_mismatch
admin -       | 1 chain_verified        |
admin -       | 1 chain_verified be     | backup_eligible
admin -       | 1 unverified be bs      | backup_eligible attestation_not_verified
admin -       | 1 self_attested         | attestation_not_verified
admin vault   | 2 chain_verified be     | backup_eligible aaguid_not_allowed
open vault    | 1 chain_verified be bs  |
open vault    | 2 chain_verified        | aaguid_not_allowed
open vault    | 1 unverified            | attestation_not_verified
blocklist -   | 1 unverified            |
blocklist -   | 2 unverified            | aaguid_denied
blocklist -   | 0 unverified            | aaguid_unknown
missing -     | 1 chain_verified        | unknown_realm
";

/// Splits a table into its rows and trimmed cells.
fn rows(table: &str) -> impl Iterator<Item = Vec<&str>> {
    let lines = table.trim().lines();
    lines.map(|line| line.split('|').map(str::trim).collect())
}

/// The decision's values in field-name order without the reason, then the denying rule ids.
fn render(outcome: &impl Serialize) -> String {
    let outcome = serde_json::to_value(outcome).unwrap();
    let mut verdict = outcome["verdict"].as_object().unwrap().clone();
    verdict.remove("reason");
    let trace = outcome["trace"].as_array().unwrap().iter();
    let denied = trace.filter(|t| t["effect"] == "deny");
    let words = verdict.values().chain(denied.map(|t| &t["rule_id"]));
    let words: Vec<String> = words.map(Value::to_string).collect();
    words.join(" ").replace(['"', '[', ']'], "")
}

fn details(text: &str) -> Value {
    let parse = |text: &str| {
        let words: Vec<&str> = text.split_whitespace().collect();
        let locations: Vec<&str> = words[2].split(',').collect();
        let mut detail = json!({"type": "agent_tool", "tool": words[0], "actions": [words[1]]});
        detail["locations"] = json!(locations);
        if let [amount, currency] = words[3..] {
            let amount: u64 = amount.parse().unwrap();
            detail["amount"] = json!({"minor_units": amount, "currency": currency});
        }
        detail
    };
    text.split(';').map(parse).collect()
}

fn delegate(engine: &DelegationEvaluator, chain: &str, details: &Value, extra: &str) -> String {
    let chain: Vec<&str> = chain.split(',').filter(|id| !id.is_empty()).collect();
    let mut request = json!({"actor_chain": chain, "authorization_details": details,
        "dpop_bound": true, "human_approved": false});
    let extra: Map<_, _> = serde_json::from_str(extra).unwrap();
    request.as_object_mut().unwrap().extend(extra);
    render(&engine.evaluate(&serde_json::from_value(request).unwrap()))
}

fn access(engine: &ConditionalAccessEngine, fields: &str) -> Value {
    let mut context = json!({"event": "login", "now_epoch_sec": 1_798_448_400, "risk": "low",
        "client_ip": "10.1.2.3", "client_tier": "standard", "groups": [], "roles": [], "amr": []});
    let fields: Map<_, _> = serde_json::from_str(fields).unwrap();
    context.as_object_mut().unwrap().extend(fields);
    let context = serde_json::from_value(context).unwrap();
    serde_json::to_value(engine.evaluate(&context)).unwrap()
}

/// Each `from => to` replacement must make the valid `policy` fail to load.
fn assert_rejected<P: PolicyDocument>(policy: &str, edits: &str) {
    assert!(PolicyEngine::<P>::from_yaml(policy).is_ok());
    for edit in edits.trim().lines() {
        let (from, to) = edit.trim().split_once(" => ").unwrap();
        assert!(policy.contains(from), "{edit}");
        let edited = PolicyEngine::<P>::from_yaml(&policy.replacen(from, to, 1));
        assert!(edited.is_err(), "{edit}");
    }
}

#[test]
fn delegation_decisions() {
    let engine = DelegationEvaluator::from_yaml(DELEGATION).unwrap();
    for row in rows(DELEGATION_CASES) {
        let decision = delegate(&engine, row[0], &details(row[1]), row[2]);
        assert_eq!(decision, row[3], "{row:?}");
    }
}

#[test]
fn malformed_authorization_details_are_refused() {
    let engine = DelegationEvaluator::from_yaml(DELEGATION).unwrap();
    let valid = details("crm read api/x");
    assert!(parse_authorization_details(&valid.to_string()).is_ok());
    assert_eq!(delegate(&engine, "", &valid, "{}"), "deny DLG-AGENT");
    let edits = [
        r#"{"type": "x"}"#,
        r#"{"actions": []}"#,
        r#"{"locations": []}"#,
    ];
    for edit in edits {
        let edit: Map<_, _> = serde_json::from_str(edit).unwrap();
        let mut details = valid.clone();
        details[0].as_object_mut().unwrap().extend(edit);
        assert_eq!(delegate(&engine, "planner", &details, "{}"), "deny DLG-RAR");
    }
    let none = delegate(&engine, "planner", &json!([]), "{}");
    assert_eq!(none, "deny DLG-RAR");
    let mut unknown_field = valid;
    unknown_field[0]["privileges"] = json!(["admin"]);
    assert!(parse_authorization_details(&unknown_field.to_string()).is_err());
    // The values without their names, and `null` for a list.
    for refused in [
        r#"[["agent_tool", "crm", ["read"], ["api/x"], null]]"#,
        r#"[["agent_tool"]]"#,
        r#"[{"type": "agent_tool", "tool": "crm", "actions": null, "locations": []}]"#,
        r#"[{"type": "agent_tool", "tool": "crm", "actions": [], "locations": null}]"#,
        r#"[{"type": "agent_tool", "tool": "crm", "tool": "x", "actions": [], "locations": []}]"#,
        r#"[{"type": "t", "tool": "c", "actions": [], "locations": [], "amount": ["KRW", 1]}]"#,
        "[null]",
        r#"["agent_tool"]"#,
    ] {
        assert!(parse_authorization_details(refused).is_err(), "{refused}");
    }
    let amount = r#"[{"type": "t", "tool": "c", "actions": ["a"], "locations": ["l"],
        "amount": {"currency": "KRW", "minor_units": 1}}]"#;
    let parsed = parse_authorization_details(amount).unwrap();
    let again = serde_json::to_string(&parsed).unwrap();
    assert_eq!(parse_authorization_details(&again).unwrap(), parsed);
}

#[test]
fn delegation_rego_extensions_only_add_denials() {
    let mut engine = DelegationEvaluator::from_yaml(DELEGATION).unwrap();
    let rego = r#"package rustsso.extensions.freeze
        deny contains {"rule": "EXT-1", "resource": d.tool, "message": "frozen"} if {
            some d in input.request.authorization_details
            d.tool == "crm"
        }"#;
    engine.add_policy("freeze.rego", rego).unwrap();
    let foreign = "package other\ndeny := set()";
    assert!(engine.add_policy("bad.rego", foreign).is_err());
    let (crm, pay) = (details("crm read api/x"), details("pay read api/x"));
    assert_eq!(delegate(&engine, "planner", &crm, "{}"), "deny EXT-1");
    assert_eq!(delegate(&engine, "planner", &pay, "{}"), "false 600 allow");
    // A policy that fails at run time denies.
    let broken = r"package rustsso.extensions.broken
        deny contains x if x := to_number(input.request.actor_chain[0])";
    engine.add_policy("broken.rego", broken).unwrap();
    let failed = delegate(&engine, "planner", &pay, "{}");
    assert_eq!(failed, "deny DLG-EXTENSION");
}

#[test]
fn access_decisions() {
    let engine = ConditionalAccessEngine::from_yaml(ACCESS).unwrap();
    for row in rows(ACCESS_CASES) {
        assert_eq!(render(&access(&engine, row[0])), row[1], "{row:?}");
    }
}

#[test]
fn every_access_rule_is_traced() {
    let engine = ConditionalAccessEngine::from_yaml(ACCESS).unwrap();
    let fields = r#"{"client_tier": "critical", "client_ip": "203.0.113.9", "risk": "high"}"#;
    let outcome = access(&engine, fields);
    let trace = outcome["trace"].as_array().unwrap().iter();
    let trace = trace.map(|t| format!("{}={}", t["rule_id"], t["effect"]));
    let trace = trace.collect::<Vec<_>>().join(" ").replace('"', "");
    let expected = "CA-NETWORK=pass CA-TIER-CRITICAL=require_step_up CA-SESSION-HIGH=pass \
        admins-fresh=not_applicable agent-hours=not_applicable no-risky-critical=deny";
    assert_eq!(trace, expected);
}

#[test]
fn access_rego_extensions_see_the_derived_context() {
    let mut engine = ConditionalAccessEngine::from_yaml(ACCESS).unwrap();
    let rego = r#"package rustsso.extensions.monday
        deny contains {"rule": "EXT-MON", "resource": input.context.event, "message": "closed"} if {
            [input.network, input.risk] == ["untrusted", "medium"]
            [input.utc_day, input.utc_hour] == ["Monday", 9]
        }"#;
    engine.add_policy("monday.rego", rego).unwrap();
    assert_eq!(render(&access(&engine, "{}")), "allow 3600 36000 false");
    let outcome = access(&engine, r#"{"client_ip": "203.0.113.9"}"#);
    assert_eq!(render(&outcome), "extension_denied deny EXT-MON");
}

#[test]
fn cidr_matching() {
    let cases = "10.0.0.0/8      | 10.255.0.1        | 11.0.0.0
                 192.0.2.128/25  | 192.0.2.128       | 192.0.2.127
                 192.0.2.7/32    | 192.0.2.7         | 192.0.2.6
                 10.0.0.0/8      | ::ffff:10.0.0.1   | ::10.0.0.1
                 0.0.0.0/0       | 255.255.255.255   | ::1
                 2001:db8::/33   | 2001:db8:7fff::1  | 2001:db8:8000::
                 ::1/128         | ::1               | ::2
                 ::/0            | ffff::            | 10.0.0.1";
    for row in rows(cases) {
        let cidr: Cidr = row[0].parse().unwrap();
        assert!(cidr.contains(row[1].parse().unwrap()), "{row:?}");
        assert!(!cidr.contains(row[2].parse().unwrap()), "{row:?}");
        assert_eq!(cidr.to_string(), row[0]);
    }
    let invalid = "10.0.0.0 10.0.0.0/33 10.0.0.1/8 10.0.0.0/+8 10.0.0.0/ 2001:db8::/129 \
        2001:db8::1/32 ::ffff:10.0.0.0/104 office/8 /8";
    for cidr in invalid.split(' ') {
        assert!(cidr.parse::<Cidr>().is_err(), "{cidr}");
    }
}

#[test]
fn authenticator_decisions() {
    let policies = AuthenticatorPolicies::from_yaml(AUTHENTICATORS).unwrap();
    for row in rows(AUTHENTICATOR_CASES) {
        let (realm, client) = row[0].split_once(' ').unwrap();
        let client = Some(client.trim()).filter(|id| *id != "-");
        let words: Vec<&str> = row[1].split(' ').collect();
        let models = ["00000000-0000-0000-0000-000000000000", KEY_1, KEY_2];
        let has = |flag| words.contains(&flag);
        let facts = json!({"aaguid": models[words[0].parse::<usize>().unwrap()],
            "user_verified": !has("!uv"), "backup_eligible": has("be"), "backup_state": has("bs"),
            "attestation": {"trust": words[1], "certificate_aaguid": has("other").then_some(KEY_2)}});
        let facts = serde_json::from_value(facts).unwrap();
        let violations = json!(
            policies
                .check(realm, client, &facts)
                .err()
                .unwrap_or_default()
        );
        let names = violations.as_array().unwrap().iter();
        let names: Vec<_> = names.map(|v| v["violation"].as_str().unwrap()).collect();
        assert_eq!(names.join(" "), row[2], "{row:?}");
    }
    let parsed: Aaguid = KEY_1.to_uppercase().parse().unwrap();
    assert_eq!(parsed.to_string(), KEY_1);
    assert_eq!(parsed.0[1], 0x11);
}

#[test]
fn invalid_policies_do_not_load() {
    let delegation = "schema_version: 1 => schema_version: 2
        ttl_sec: 600 => ttl_sec: 0
        [read] => ['*']
        HR-PROD => HR-DELETE
        HR-PROD => DLG-DEPTH
        'api/vault/' => 'api/*'
        'api/vault/' => 'api/../vault'
        denied_tools => denied_tool";
    assert_rejected::<sso_policy::delegation_policy::DelegationPolicy>(DELEGATION, delegation);
    let access = "schema_version: 1 => schema_version: 2
        10.0.0.0/8 => 10.0.0.1/8
        {amr: [passkey_uv], fresh_uv_within_secs: 900} => {}
        max_session_secs: 600 => max_session_secs: 0
        end_hour: 18 => end_hour: 9
        end_hour: 18 => end_hour: 25
        [Monday, Friday] => []
        [Monday, Friday] => [Mon]
        id: agent-hours => id: admins-fresh
        id: agent-hours => id: CA-CLOCK
        high}, deny: true => high}
        any_group => any_groups";
    assert_rejected::<sso_policy::conditional_access::ConditionalAccessPolicy>(ACCESS, access);
    let authenticators = "schema_version: 1 => schema_version: 2
        [00112233-4455-6677-8899-aabbccddeeff] => []
        00112233-4455-6677-8899-aabbccddeeff => 00000000-0000-0000-0000-000000000000
        00112233-4455-6677-8899-aabbccddeeff => 00112233445566778899aabbccddeeff
        aaguids: => aaguid:
        mode: hardware_only => mode: hardware
        mode: hardware_only => mode: hardware_only, extra: 1";
    assert_rejected::<AuthenticatorPolicies>(AUTHENTICATORS, authenticators);
}
