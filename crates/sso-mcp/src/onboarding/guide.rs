//! The `connect_new_service` prompt and the fixed resources.

use std::collections::BTreeMap;

use rmcp::model::{Resource, ResourceContents};
use schemars::JsonSchema;
use serde::Deserialize;

use super::{
    AppType, GenerateOnboardingParams, check, check_app_id, check_issuer_base_url, check_realm,
    check_redirect_uri, issuer, new_app, yaml,
};
use crate::Error;

const PLAYBOOK: &str = include_str!("playbook.md");

/// Arguments of the prompt `connect_new_service`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectNewServiceParams {
    /// `web`, `spa`, `backend` or `ai_agent`.
    pub app_type: String,
    /// Id of the new app, e.g. `shop-web`.
    pub app_id: String,
    /// Ecosystem realm the app belongs to, e.g. `shop`.
    pub realm: String,
    /// Public origin of the rustsso server, e.g. `https://auth.example.com`.
    pub issuer_base_url: String,
    /// Exact redirect URI of the app.
    #[serde(default)]
    pub redirect_uri: Option<String>,
}

/// The guide for one service. Every value is checked before it becomes part of the text, so
/// an argument cannot carry instructions of its own.
///
/// # Errors
///
/// [`Error::InvalidArgument`] names the malformed argument and does not repeat it.
pub(crate) fn connect_new_service(params: &ConnectNewServiceParams) -> Result<String, Error> {
    let app_type = AppType::parse(&params.app_type).ok_or(Error::InvalidArgument(
        "app_type must be web, spa, backend or ai_agent",
    ))?;
    check_app_id(&params.app_id)?;
    check_realm(&params.realm)?;
    check_issuer_base_url(&params.issuer_base_url)?;
    let redirect_uri = match params.redirect_uri.as_deref() {
        Some(uri) => {
            check_redirect_uri(app_type, uri)?;
            // RFC 3986 characters only: nothing that could close the code span below.
            check(
                uri.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()+,;=%".contains(&b)),
                "redirect_uri contains a character that a URI must encode",
            )?;
            format!("`{uri}`")
        }
        None => "not given; ask the person".to_owned(),
    };
    Ok(format!(
        "Connect this service to rustsso. Follow the guide below.\n\n\
         - App type: `{}`\n- App id (client id): `{}`\n- Realm: `{}`\n- Issuer: `{}`\n\
         - Redirect URI: {redirect_uri}\n\n{PLAYBOOK}",
        app_type.as_str(),
        params.app_id,
        params.realm,
        issuer(&params.issuer_base_url, &params.realm),
    ))
}

const MARKDOWN: &str = "text/markdown";
const SCHEMA: &str = "application/schema+json";
const YAML: &str = "application/yaml";

/// URI, name, description and media type of every resource. There are no others and no
/// templates.
const RESOURCES: [(&str, &str, &str, &str); 7] = [
    (
        "rustsso://onboarding/playbook",
        "onboarding-playbook",
        "How to connect a new service, and where to stop for people.",
        MARKDOWN,
    ),
    (
        "rustsso://schemas/realm",
        "realm-schema",
        "JSON Schema of realms/<realm_id>.yaml.",
        SCHEMA,
    ),
    (
        "rustsso://schemas/app",
        "app-schema",
        "JSON Schema of apps/<app_id>.yaml.",
        SCHEMA,
    ),
    (
        "rustsso://examples/web",
        "web-example",
        "apps/shop-web.yaml: a server-rendered web application.",
        YAML,
    ),
    (
        "rustsso://examples/spa",
        "spa-example",
        "apps/shop-spa.yaml: a browser application with a same-origin backend.",
        YAML,
    ),
    (
        "rustsso://examples/backend",
        "backend-example",
        "apps/shop-api.yaml: an API audience nobody signs in to.",
        YAML,
    ),
    (
        "rustsso://examples/ai-agent",
        "ai-agent-example",
        "apps/shop-agent.yaml: an MCP client acting for a signed-in person. An autonomous agent \
         is an NHI instead.",
        YAML,
    ),
];

pub(crate) fn resources() -> Vec<Resource> {
    RESOURCES
        .map(|(uri, name, description, mime_type)| {
            Resource::new(uri, name)
                .with_description(description)
                .with_mime_type(mime_type)
        })
        .to_vec()
}

/// The generator's own output, so an example cannot differ from what the tool returns.
fn example(
    app_type: AppType,
    app_id: &str,
    redirect: Option<&str>,
    scopes: &[&str],
) -> Result<String, Error> {
    yaml(&new_app(&GenerateOnboardingParams {
        app_type,
        realm: "shop".to_owned(),
        app_id: app_id.to_owned(),
        issuer_base_url: "https://auth.example.com".to_owned(),
        redirect_uris: redirect.map(str::to_owned).into_iter().collect(),
        allowed_scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        supported_regions: vec!["KR".to_owned()],
        allowed_countries: vec!["KR".to_owned()],
        audience: None,
        auth_methods: None,
        verification_requirements: BTreeMap::new(),
        new_realm: false,
    }))
}

/// The contents of one of [`resources`]; `None` for any other URI.
pub(crate) fn read_resource(uri: &str) -> Result<Option<ResourceContents>, Error> {
    let Some((uri, _, _, mime_type)) = RESOURCES.into_iter().find(|entry| entry.0 == uri) else {
        return Ok(None);
    };
    let schema = |kind| {
        sso_policy::export_schemas()
            .remove(kind)
            .map(|schema| schema.to_string())
    };
    let sign_in = ["openid", "shop:orders:read"];
    let text = match uri {
        "rustsso://onboarding/playbook" => Some(PLAYBOOK.to_owned()),
        "rustsso://schemas/realm" => schema("realms"),
        "rustsso://schemas/app" => schema("apps"),
        "rustsso://examples/web" => {
            let redirect = Some("https://shop.example.com/auth/callback");
            Some(example(AppType::Web, "shop-web", redirect, &sign_in)?)
        }
        "rustsso://examples/spa" => {
            let redirect = Some("https://app.shop.example.com/callback");
            Some(example(AppType::Spa, "shop-spa", redirect, &sign_in)?)
        }
        "rustsso://examples/backend" => Some(example(
            AppType::Backend,
            "shop-api",
            None,
            &["shop:orders:read"],
        )?),
        "rustsso://examples/ai-agent" => {
            let redirect = Some("http://127.0.0.1:8765/callback");
            Some(example(AppType::AiAgent, "shop-agent", redirect, &sign_in)?)
        }
        _ => None,
    };
    Ok(text.map(|text| ResourceContents::text(text, uri).with_mime_type(mime_type)))
}
