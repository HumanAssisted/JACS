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

#[cfg(all(feature = "a2a", not(feature = "a2a-es256")))]
#[test]
fn disabled_scope_precedes_route_validation_but_direct_es256_is_always_forbidden() {
    use jacs_core::SigningAlgorithm::Es256;
    use std::path::Path;
    let verify = |kid| {
        protocol::verify(
            Path::new("missing"),
            "invalid",
            Es256,
            kid,
            &serde_json::Value::Null,
        )
        .unwrap_err()
        .code()
    };
    assert_eq!(verify(None), "ScopeMismatch");
    assert_eq!(verify(Some("invalid")), "ProfileUnavailable");
}
