//! Request parameters. OAuth 2.1 forbids repeating a parameter, so a duplicate is an error
//! rather than "first wins" or "last wins" (which two parsers could disagree on).

use std::collections::HashMap;

use axum::Form;
use axum::extract::rejection::FormRejection;

use crate::error::OAuthError;

/// A form body as ordered pairs, so that repeated parameters stay visible.
pub(crate) type FormPairs = Result<Form<Vec<(String, String)>>, FormRejection>;

#[derive(Clone)]
pub(crate) struct Params(HashMap<String, String>);

impl Params {
    pub(crate) fn from_pairs(pairs: Vec<(String, String)>) -> Result<Self, OAuthError> {
        let mut map = HashMap::with_capacity(pairs.len());
        for (name, value) in pairs {
            if map.insert(name, value).is_some() {
                return Err(OAuthError::invalid_request("a parameter is repeated"));
            }
        }
        Ok(Self(map))
    }

    pub(crate) fn from_form(form: FormPairs) -> Result<Self, OAuthError> {
        let Form(pairs) =
            form.map_err(|_| OAuthError::invalid_request("the body is not a URL-encoded form"))?;
        Self::from_pairs(pairs)
    }

    /// Forgets what a provider without the extensions does not know: `resource`,
    /// `request_uri` and `dpop_jkt` ([`OidcConfig::extensions`](crate::OidcConfig::extensions)).
    pub(crate) fn known_to(mut self, extensions: bool) -> Self {
        if !extensions {
            self.0.remove("resource");
            self.0.remove("request_uri");
            self.0.remove("dpop_jkt");
        }
        self
    }

    pub(crate) fn into_pairs(self) -> Vec<(String, String)> {
        self.0.into_iter().collect()
    }

    /// The value of `name`. An empty value counts as absent.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    pub(crate) fn require(&self, name: &str) -> Result<&str, OAuthError> {
        self.get(name).ok_or(OAuthError::invalid_request(
            "a required parameter is missing",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::Params;
    use crate::error::ErrorCode;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn repeated_parameter_is_rejected() {
        let err = Params::from_pairs(pairs(&[("client_id", "a"), ("client_id", "b")])).err();
        assert_eq!(err.map(|e| e.code), Some(ErrorCode::InvalidRequest));
    }

    #[test]
    fn empty_value_is_absent() {
        let params = Params::from_pairs(pairs(&[("code_challenge", ""), ("state", "s")])).unwrap();
        assert_eq!(params.get("code_challenge"), None);
        assert!(params.require("code_challenge").is_err());
        assert_eq!(params.get("state"), Some("s"));
    }
}
