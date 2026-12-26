# Built-in guardrails OPA-01 .. OPA-12, evaluated by `sso-policy` (regorus) on plan/check and
# at server start-up. Any element of `deny` fails the run.
#
# Input: { now_epoch_sec, realms: {id: realm}, apps: {id: app}, partners: {...}, nhi: {id: nhi} }
# where each NHI carries `expires_at_epoch_sec` (the engine is built without `time.*` builtins).
#
# Every condition is written as "not <the safe value>", so a missing or mistyped field denies
# instead of evaluating to undefined and slipping through.
package rustsso.guardrails

import rego.v1

violation(rule, resource, message) := {"rule": rule, "resource": resource, "message": message}

app_ref(id) := sprintf("apps/%s", [id])

realm_ref(id) := sprintf("realms/%s", [id])

nhi_ref(id) := sprintf("nhi/%s", [id])

non_empty_string(x) if {
	is_string(x)
	trim_space(x) != ""
}

admin_realm(id) if id == "admin"

admin_realm(id) if input.realms[id].kind == "workforce_admin"

first_party(app) if app.tier == "first_party"

# --- OPA-01: the admin realm takes first-party apps and no social / external login ---------

admin_auth_methods := {"passkey", "password"}

deny contains violation("OPA-01", app_ref(id), "admin realm apps must be tier first_party") if {
	some id, app in input.apps
	admin_realm(app.realm)
	not first_party(app)
}

deny contains violation("OPA-01", app_ref(id), msg) if {
	some id, app in input.apps
	admin_realm(app.realm)
	some method in app.auth_methods
	not method in admin_auth_methods
	msg := sprintf("admin realm apps may not allow social or external login method %q", [method])
}

# --- OPA-02: redirect URIs --------------------------------------------------------------------
#
# Allow-list: an absolute `https://<host>` URI, or `http://` on a loopback host. Anything else
# (relative path, missing or other scheme, userinfo, wildcard, fragment, whitespace) is denied.
# The scheme must be written in lower case; hosts are matched case-insensitively.

redirect_uri_tail := `(:[0-9]{1,5})?([/?][^\s#*\\]*)?$`

https_redirect_uri := concat("", [
	`^https://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])`,
	redirect_uri_tail,
])

loopback_redirect_uri := concat("", [`^http://(localhost|127\.0\.0\.1|\[::1\])`, redirect_uri_tail])

valid_redirect_uri(uri) if {
	is_string(uri)
	regex.match(https_redirect_uri, uri)
}

valid_redirect_uri(uri) if {
	is_string(uri)
	regex.match(loopback_redirect_uri, uri)
}

deny contains violation("OPA-02", app_ref(id), msg) if {
	some id, app in input.apps
	some uri in app.oidc.redirect_uris
	not valid_redirect_uri(uri)
	msg := sprintf(
		"redirect_uri %q must be an absolute https:// URI (http:// only on localhost, 127.0.0.1 or [::1]) without wildcard, fragment or whitespace",
		[uri],
	)
}

# --- OPA-03: PKCE S256 ------------------------------------------------------------------------

deny contains violation("OPA-03", app_ref(id), "oidc.pkce_required must be true") if {
	some id, app in input.apps
	not app.oidc.pkce_required == true
}

deny contains violation("OPA-03", app_ref(id), "oidc.pkce_method must be S256") if {
	some id, app in input.apps
	not app.oidc.pkce_method == "S256"
}

# --- OPA-04: no automatic account merge by e-mail ---------------------------------------------

deny contains violation("OPA-04", realm_ref(id), "prevent_email_merge must be true") if {
	some id, realm in input.realms
	not realm.prevent_email_merge == true
}

# --- OPA-05: short-lived access tokens, rotating refresh tokens -------------------------------

access_ttl_ok(oidc) if {
	is_number(oidc.access_token_ttl_sec)
	oidc.access_token_ttl_sec > 0
	oidc.access_token_ttl_sec <= 900
}

deny contains violation("OPA-05", app_ref(id), "oidc.access_token_ttl_sec must be 1..=900") if {
	some id, app in input.apps
	not access_ttl_ok(app.oidc)
}

deny contains violation("OPA-05", app_ref(id), "oidc.refresh_token_rotation must be true") if {
	some id, app in input.apps
	not app.oidc.refresh_token_rotation == true
}

# --- OPA-06: admin realm hardening ------------------------------------------------------------

impersonation_ok(realm) if {
	is_number(realm.impersonation_max_sec)
	realm.impersonation_max_sec <= 900
}

deny contains violation("OPA-06", realm_ref(id), "admin realm mfa_policy must be required_passkey") if {
	some id, realm in input.realms
	admin_realm(id)
	not realm.mfa_policy == "required_passkey"
}

deny contains violation("OPA-06", realm_ref(id), "admin realm allow_self_recovery must be false") if {
	some id, realm in input.realms
	admin_realm(id)
	not realm.allow_self_recovery == false
}

deny contains violation("OPA-06", realm_ref(id), "admin realm impersonation_max_sec must be <= 900") if {
	some id, realm in input.realms
	admin_realm(id)
	not impersonation_ok(realm)
}

# --- OPA-07: token exchange targets stay inside the realm -------------------------------------

same_realm_audience(realm, aud) if {
	some other in input.apps
	other.oidc.audience == aud
	other.realm == realm
}

deny contains violation("OPA-07", app_ref(id), msg) if {
	some id, app in input.apps
	some aud in app.oidc.token_exchange.allowed_target_audiences
	contains(aud, "*")
	msg := sprintf("token_exchange target audience %q contains a wildcard", [aud])
}

deny contains violation("OPA-07", app_ref(id), msg) if {
	some id, app in input.apps
	some aud in app.oidc.token_exchange.allowed_target_audiences
	not contains(aud, "*")
	not same_realm_audience(app.realm, aud)
	msg := sprintf("token_exchange target audience %q is not an app audience in realm %q", [aud, app.realm])
}

# --- OPA-08: every NHI has an owner and an unexpired expiry within 365 days -------------------------------

nhi_max_lifetime_sec := 365 * 86400

deny contains violation("OPA-08", nhi_ref(id), "owner_sub is required") if {
	some id, nhi in input.nhi
	not non_empty_string(nhi.owner_sub)
}

deny contains violation("OPA-08", nhi_ref(id), "expires_at is required") if {
	some id, nhi in input.nhi
	not is_number(nhi.expires_at_epoch_sec)
}

deny contains violation("OPA-08", nhi_ref(id), "expires_at must be in the future and within 365 days from now") if {
	some id, nhi in input.nhi
	is_number(nhi.expires_at_epoch_sec)
	not nhi_lifetime_ok(nhi)
}

nhi_lifetime_ok(nhi) if {
	is_number(input.now_epoch_sec)
	nhi.expires_at_epoch_sec > input.now_epoch_sec
	nhi.expires_at_epoch_sec - input.now_epoch_sec <= nhi_max_lifetime_sec
}

# --- OPA-09: AI agents never hold admin / payout / delete scopes directly ---------------------

ai_forbidden_scope_roots := {"admin", "payout", "delete"}

# Compared after trimming and lower-casing, so `Admin:x` or ` PAYOUT:x` cannot slip past.
ai_forbidden_scope(scope) if lower(trim_space(scope)) == "*"

ai_forbidden_scope(scope) if {
	root := trim_space(split(lower(trim_space(scope)), ":")[0])
	root in ai_forbidden_scope_roots
}

well_formed_scope(scope) if {
	is_string(scope)
	scope != ""
	not regex.match(`\s`, scope)
}

deny contains violation("OPA-09", nhi_ref(id), msg) if {
	some id, nhi in input.nhi
	nhi.kind == "ai_agent"
	some scope in nhi.allowed_scopes
	ai_forbidden_scope(scope)
	msg := sprintf("ai_agent may not hold scope %q directly", [scope])
}

deny contains violation("OPA-09", nhi_ref(id), msg) if {
	some id, nhi in input.nhi
	nhi.kind == "ai_agent"
	some scope in nhi.allowed_scopes
	not well_formed_scope(scope)
	msg := sprintf("ai_agent scope %q must be non-empty and contain no whitespace", [scope])
}

# --- OPA-10: untrusted third-party apps get pairwise subjects and always ask for consent ------

deny contains violation("OPA-10", app_ref(id), "third_party_untrusted apps must set oidc.pairwise_sector") if {
	some id, app in input.apps
	not first_party(app)
	not non_empty_string(app.oidc.pairwise_sector)
}

deny contains violation("OPA-10", app_ref(id), "third_party_untrusted apps must keep oidc.consent_required true") if {
	some id, app in input.apps
	not first_party(app)
	not app.oidc.consent_required == true
}

# --- OPA-11: EU age gate + GDPR terms, SMS daily cap ------------------------------------------

supports_eu(app) if "EU" in app.region_policy.supported_regions

min_age_ok(requirement) if {
	is_number(requirement.min_age)
	requirement.min_age > 0
}

sms_cap_ok(realm_id) if {
	is_number(input.realms[realm_id].sms_daily_cap)
	input.realms[realm_id].sms_daily_cap > 0
}

deny contains violation("OPA-11", app_ref(id), "EU support requires verification_requirements.EU.min_age") if {
	some id, app in input.apps
	supports_eu(app)
	not min_age_ok(app.verification_requirements.EU)
}

deny contains violation("OPA-11", app_ref(id), "EU support requires verification_requirements.EU.gdpr_terms_version") if {
	some id, app in input.apps
	supports_eu(app)
	not non_empty_string(app.verification_requirements.EU.gdpr_terms_version)
}

deny contains violation("OPA-11", app_ref(id), msg) if {
	some id, app in input.apps
	"sms_otp" in app.auth_methods
	not sms_cap_ok(app.realm)
	msg := sprintf("sms_otp requires realm %q to set sms_daily_cap > 0", [app.realm])
}

# --- OPA-12: inbound legacy API keys need a sunset date ---------------------------------------

deny contains violation("OPA-12", app_ref(id), "legacy_migration.allow_inbound_api_key requires sunset_date") if {
	some id, app in input.apps
	not app.legacy_migration.allow_inbound_api_key == false
	not non_empty_string(app.legacy_migration.sunset_date)
}
