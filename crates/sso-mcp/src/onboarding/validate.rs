//! `sso_validate_onboarding`: parses and evaluates documents the caller passes in.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sso_policy::{ConfigBundle, PolicyEvaluator, Violation};

use super::{OnboardingFile, check, is_slug, violations};
use crate::Error;

const MAX_DOCUMENTS: usize = 32;
const MAX_TOTAL_BYTES: usize = 256 * 1024;
pub(super) const US_PROFILE: &str =
    "US support needs verification_requirements.US with a positive min_age and a terms_version";

/// Arguments of `sso_validate_onboarding`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateOnboardingParams {
    /// 1-32 documents, together at most 256 KiB. Include the realm of every app.
    pub files: Vec<OnboardingFile>,
}

/// Why one document was not accepted. It never repeats the document's text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentError {
    pub path: String,
    pub message: String,
}

/// Result of `sso_validate_onboarding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationReport {
    pub valid: bool,
    /// Fingerprint of these documents as a bundle, if they are valid.
    pub config_sha256: Option<String>,
    pub errors: Vec<DocumentError>,
    pub violations: Vec<Violation>,
}

/// The directory and id of `^(realms|apps)/[a-z0-9][a-z0-9_-]{0,63}\.yaml$`.
fn split_path(path: &str) -> Option<(&str, &str)> {
    let (dir, file) = path.split_once('/')?;
    let id = file.strip_suffix(".yaml")?;
    let ok = matches!(dir, "realms" | "apps")
        && (1..=64).contains(&id.len())
        && is_slug(id)
        && !id.starts_with(['-', '_']);
    ok.then_some((dir, id))
}

/// Says where and what kind of problem it is. The parser's own message quotes the document,
/// so only a missing field, whose name comes from the schema, is taken from it.
fn describe(err: &serde_yaml_ng::Error) -> String {
    let text = err.to_string();
    let missing = text
        .split_once("missing field `")
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(name, _)| name)
        .filter(|name| name.len() <= 40 && is_slug(name));
    let problem = if let Some(name) = missing {
        format!("missing field {name}")
    } else if text.contains("unknown field") {
        "unknown field".to_owned()
    } else if text.contains("unknown variant") {
        "a value is not one of the allowed ones".to_owned()
    } else if text.contains("invalid type") || text.contains("invalid value") {
        "a value has the wrong type".to_owned()
    } else {
        "not a readable YAML document".to_owned()
    };
    match err.location() {
        Some(at) => format!("{problem} (line {}, column {})", at.line(), at.column()),
        None => problem,
    }
}

fn parse<T: DeserializeOwned>(
    content: &str,
    id: &str,
    declared: fn(&T) -> &str,
) -> Result<T, String> {
    let document: T = serde_yaml_ng::from_str(content).map_err(|err| describe(&err))?;
    if declared(&document) == id {
        Ok(document)
    } else {
        Err("the file name must match the declared id".to_owned())
    }
}

/// The document an inconsistency is in, and what it is.
fn inconsistency(err: &sso_policy::Error) -> DocumentError {
    use sso_policy::Error as E;
    let (path, message) = match err {
        E::UnsupportedSchemaVersion { resource, .. } => {
            (resource.to_string(), "unsupported schema_version")
        }
        E::UnknownRealm { resource, .. } => (
            resource.to_string(),
            "its realm is not among the files; add realms/<realm>.yaml",
        ),
        E::DuplicateAudience { second, .. } => (
            format!("apps/{second}"),
            "another app among the files has the same audience",
        ),
        E::InvalidUsProfile { app_id } => (format!("apps/{app_id}"), US_PROFILE),
        _ => (String::new(), "the documents are inconsistent"),
    };
    DocumentError {
        path: if path.is_empty() {
            path
        } else {
            path + ".yaml"
        },
        message: message.to_owned(),
    }
}

/// Parses `params.files` as one bundle and evaluates the guardrails.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for a set of files outside of the limits or a path that is not
/// allowed. A document that does not parse or that a rule denies is a result.
pub(crate) fn validate(
    evaluator: &PolicyEvaluator,
    params: &ValidateOnboardingParams,
) -> Result<ValidationReport, Error> {
    let files = &params.files;
    check(
        (1..=MAX_DOCUMENTS).contains(&files.len()),
        "files must hold 1 to 32 documents",
    )?;
    check(
        files.iter().map(|file| file.content.len()).sum::<usize>() <= MAX_TOTAL_BYTES,
        "the documents are larger than 256 KiB together",
    )?;
    let mut seen = BTreeSet::new();
    let mut errors = Vec::new();
    let mut bundle = ConfigBundle::default();
    for OnboardingFile { path, content } in files {
        let (dir, id) = split_path(path).ok_or(Error::InvalidArgument(
            "each path must match ^(realms|apps)/[a-z0-9][a-z0-9_-]{0,63}\\.yaml$",
        ))?;
        check(seen.insert(path), "a path is given more than once")?;
        let parsed = if dir == "realms" {
            parse(content, id, |realm: &sso_policy::model::RealmConfig| {
                &realm.realm_id
            })
            .map(|realm| drop(bundle.realms.insert(id.to_owned(), realm)))
        } else {
            parse(content, id, |app: &sso_policy::model::AppConfig| {
                &app.app_id
            })
            .map(|app| drop(bundle.apps.insert(id.to_owned(), app)))
        };
        if let Err(message) = parsed {
            errors.push(DocumentError {
                path: path.clone(),
                message,
            });
        }
    }
    if errors.is_empty()
        && let Err(err) = bundle.validate()
    {
        errors.push(inconsistency(&err));
    }
    // An incomplete bundle would be judged wrongly, so it is not judged at all.
    let violations = if errors.is_empty() {
        violations(evaluator, &bundle)?
    } else {
        Vec::new()
    };
    let valid = errors.is_empty() && violations.is_empty();
    Ok(ValidationReport {
        valid,
        config_sha256: valid.then(|| bundle.config_sha256()).transpose()?,
        errors,
        violations,
    })
}
