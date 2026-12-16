use jacs_mcp::protocol;

#[test]
fn capabilities_follow_the_host_even_if_a_sibling_broadens_core_features() {
    let report = protocol::capabilities();
    assert_eq!(report["a2a"]["directMlDsa87"], cfg!(feature = "a2a"));
    assert_eq!(report["a2a"]["scopedMlDsa87"], cfg!(feature = "a2a"));
    assert_eq!(report["a2a"]["scopedEs256"], cfg!(feature = "a2a-es256"));
    assert_eq!(report["hybrid"]["requiresBoth"], true);
    assert_eq!(report["rsa"], false);
}

#[cfg(feature = "a2a")]
#[test]
fn disabled_scope_precedes_route_validation_but_direct_es256_is_always_forbidden() {
    use jacs_core::SigningAlgorithm::Es256;
    use std::path::Path;
    let verify = |kid| {
        protocol::verify(
            Path::new("missing"),
            "https://agent.example/card",
            Es256,
            kid,
            &serde_json::Value::Null,
        )
        .unwrap_err()
        .code()
    };
    assert_eq!(verify(None), "ScopeMismatch");
    #[cfg(not(feature = "a2a-es256"))]
    assert_eq!(verify(Some("invalid")), "ProfileUnavailable");
}

#[cfg(all(feature = "mcp", feature = "a2a"))]
#[test]
fn session_checks_policy_before_credentials_and_credentials_before_files() {
    use jacs_core::SigningAlgorithm::{Es256, Pq2025};
    use jacs_mcp::{JacsMcpServer, vault::VaultError};
    let start = |algorithm, kid| {
        JacsMcpServer::a2a(
            "missing".into(),
            zeroize::Zeroizing::new(String::new()),
            "https://agent.example/card".into(),
            algorithm,
            kid,
        )
        .err()
        .expect("empty credentials must fail")
    };
    assert_eq!(start(Es256, None).code(), "ScopeMismatch");
    #[cfg(not(feature = "a2a-es256"))]
    assert_eq!(
        start(Es256, Some("invalid".into())).code(),
        "ProfileUnavailable"
    );
    assert!(matches!(
        start(Pq2025, None),
        protocol::ProtocolError::Vault(VaultError::InvalidPassword)
    ));
}
