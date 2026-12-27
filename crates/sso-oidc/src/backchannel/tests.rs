use std::sync::Arc;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{BackchannelLogoutDispatcher, LogoutUriRefusal, PlainHttpTransport, is_public};
use crate::error::ErrorCode;
use crate::tokens::{IdClaims, TokenUse};

fn production() -> BackchannelLogoutDispatcher {
    BackchannelLogoutDispatcher::new(Arc::new(PlainHttpTransport))
}

#[tokio::test]
async fn internal_addresses_are_never_called() {
    use LogoutUriRefusal::{Credentials, ForbiddenAddress, Malformed, NotHttps};
    let cases = [
        ("https://10.0.0.5/logout", ForbiddenAddress),
        ("https://127.0.0.1/logout", ForbiddenAddress),
        (
            "https://169.254.169.254/latest/meta-data/",
            ForbiddenAddress,
        ),
        ("https://100.64.0.1/logout", ForbiddenAddress),
        ("https://0.0.0.0/logout", ForbiddenAddress),
        ("https://[::1]/logout", ForbiddenAddress),
        ("https://[::ffff:10.0.0.5]/logout", ForbiddenAddress),
        ("https://[fd00:ec2::254]/logout", ForbiddenAddress),
        ("https://[64:ff9b::a00:5]/logout", ForbiddenAddress),
        ("http://8.8.8.8/logout", NotHttps),
        ("http://127.0.0.1:8080/logout", ForbiddenAddress),
        ("https://user:secret@8.8.8.8/logout", Credentials),
        ("https://8.8.8.8@10.0.0.5/logout", Credentials),
        ("https://8.8.8.8/logout#fragment", Malformed),
        ("https://8.8.8.8\\@10.0.0.5/logout", Malformed),
        ("https://8.8.8.8:0/logout", Malformed),
        ("https://[not-an-address]/logout", Malformed),
        ("https:///logout", Malformed),
        ("HTTPS://8.8.8.8/logout", Malformed),
        ("file:///etc/passwd", Malformed),
        ("https://8.8.8.8/log out", Malformed),
        ("", Malformed),
    ];
    for (uri, refusal) in cases {
        assert_eq!(production().resolve(uri).await, Err(refusal), "{uri}");
    }

    let dispatcher = production();
    let target = dispatcher.resolve("https://8.8.8.8/rp/logout?tenant=a");
    let target = target.await.unwrap();
    assert!(target.https && target.host == "8.8.8.8" && target.path == "/rp/logout?tenant=a");
    assert_eq!(target.addr, "8.8.8.8:443".parse().unwrap());
    let target = dispatcher.resolve("https://[2001:4860:4860::8888]:8443");
    let target = target.await.unwrap();
    assert_eq!(
        (&*target.host, &*target.path),
        ("[2001:4860:4860::8888]:8443", "/")
    );
}

#[tokio::test]
async fn loopback_test_mode_opens_loopback_and_nothing_else() {
    let dispatcher = BackchannelLogoutDispatcher::loopback_test_mode();
    for uri in [
        "http://127.0.0.1:8080/logout",
        "http://[::1]:8080/logout",
        "https://127.0.0.1/x",
    ] {
        assert!(dispatcher.resolve(uri).await.is_ok(), "{uri}");
    }
    for (uri, refusal) in [
        ("http://10.0.0.5/logout", LogoutUriRefusal::ForbiddenAddress),
        (
            "http://169.254.169.254/logout",
            LogoutUriRefusal::ForbiddenAddress,
        ),
        ("http://8.8.8.8/logout", LogoutUriRefusal::NotHttps),
    ] {
        assert_eq!(dispatcher.resolve(uri).await, Err(refusal), "{uri}");
    }
    // The timeout can be shortened, never extended.
    let long = dispatcher.with_timeout(std::time::Duration::from_secs(60));
    assert_eq!(long.timeout, BackchannelLogoutDispatcher::TIMEOUT);
}

#[test]
fn only_public_addresses_are_public() {
    let public = "8.8.8.8 1.1.1.1 2001:4860:4860::8888 ::ffff:8.8.8.8 \
         192.88.98.1 168.63.129.17 2003::1 2001:200::1 3fff:1000::1";
    let internal = "10.255.255.255 172.31.0.1 192.168.0.1 127.8.8.8 169.254.0.1 100.127.0.1 \
         192.0.0.1 198.18.0.1 224.0.0.1 240.0.0.1 255.255.255.255 0.1.2.3 192.0.2.1 :: ::1 \
         ::10.0.0.5 fc00::1 fdff::1 febf::1 ff02::1 2001:db8::1 \
         192.88.99.1 168.63.129.16 ::ffff:168.63.129.16 2002:808:808::1 2001::1 2001:2::1 \
         3fff::1 fec0::1 100::1 4000::1 64:ff9b::808:808 64:ff9b:1::1";
    for (addresses, expected) in [(public, true), (internal, false)] {
        for address in addresses.split(' ') {
            assert_eq!(is_public(address.parse().unwrap()), expected, "{address}");
        }
    }
}

#[tokio::test]
async fn end_session_needs_a_real_hint_and_an_exactly_registered_return_address() {
    const RETURN: &str = "https://app.example.com/signed-out";
    let now = OffsetDateTime::now_utc();
    let state = crate::tests::state(now);
    // Issued two days ago and long expired: still a valid hint.
    let issued = now - Duration::days(2);
    let claims = |realm: &str| IdClaims {
        iss: state.issuer(realm),
        sub: Uuid::now_v7(),
        aud: "app-a".to_owned(),
        exp: (issued + Duration::seconds(300)).unix_timestamp(),
        iat: issued.unix_timestamp(),
        auth_time: issued.unix_timestamp(),
        nonce: None,
        acr: None,
        amr: Vec::new(),
        sid: Some("sid-1".to_owned()),
        locale: "ko-KR".to_owned(),
        token_use: TokenUse::Id,
    };
    let expected = claims("ecosystem");
    let hint = state.sign("ecosystem", &expected).unwrap();
    let registered = |client_id: &str| {
        assert_eq!(client_id, "app-a");
        vec![RETURN.to_owned()]
    };
    let validate = |params: &[(&str, &str)]| {
        let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
        let pairs = params.iter().map(owned).collect();
        state.validate_end_session("ecosystem", pairs, registered)
    };

    let hinted = [("id_token_hint", hint.as_str()), ("client_id", "app-a")];
    let ended = validate(&[
        hinted[0],
        hinted[1],
        ("post_logout_redirect_uri", RETURN),
        ("state", "a b&c"),
    ]);
    let ended = ended.unwrap();
    assert_eq!(ended.hint, Some(expected));
    let location = ended.post_logout_redirect.unwrap();
    assert_eq!(location.as_str(), format!("{RETURN}?state=a%20b%26c"));
    let bare = validate(&[]).unwrap();
    assert_eq!((bare.hint, bare.post_logout_redirect), (None, None));
    assert!(validate(&hinted).unwrap().post_logout_redirect.is_none());

    let other_realm = state.sign("admin", &claims("admin")).unwrap();
    let forged = format!("{hint}x");
    let refused: [&[(&str, &str)]; 8] = [
        &[
            hinted[0],
            (
                "post_logout_redirect_uri",
                "https://evil.example/signed-out",
            ),
        ],
        &[
            hinted[0],
            (
                "post_logout_redirect_uri",
                "https://app.example.com/signed-out/",
            ),
        ],
        &[
            hinted[0],
            (
                "post_logout_redirect_uri",
                "https://app.example.com/signed-out?x=1",
            ),
        ],
        &[("post_logout_redirect_uri", RETURN)],
        &[hinted[0], ("client_id", "app-b")],
        &[("id_token_hint", other_realm.as_str())],
        &[("id_token_hint", forged.as_str())],
        &[("id_token_hint", "not.a.jwt")],
    ];
    for params in refused {
        let error = validate(params).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{params:?}");
    }
}
