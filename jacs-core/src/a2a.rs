//! Bounded A2A 1.0 JSON-RPC Agent Cards. Policy and trust inputs come from
//! the caller. The wire never selects a key, algorithm, origin or authority.

use crate::canonical::canonicalize_json_try;
use crate::identity::{decode_binary, encode_binary, invalid};
use crate::{CoreError, DetachedSigner, Pq2025Signer, SigningAlgorithm, jose};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use url::Url;

pub(crate) struct CardBinding<'a> {
    pub agent_id: &'a str,
    pub version: &'a str,
    pub card_uri: &'a str,
    pub scoped: bool,
}

pub(crate) fn public_jwk(
    algorithm: SigningAlgorithm,
    public_key: &[u8],
) -> Result<Value, CoreError> {
    match algorithm {
        SigningAlgorithm::Pq2025 => {
            Pq2025Signer::canonical_public_key(public_key)?;
            jose::mldsa87_public_jwk(public_key)
        }
        #[cfg(feature = "a2a-es256")]
        SigningAlgorithm::Es256 => {
            use sha2::{Digest, Sha256};

            crate::P256Signer::canonical_verifying_key(public_key)?;
            // RFC 7638 hashes only the required public EC members.
            let mut jwk = json!({
                "kty": "EC", "crv": "P-256",
                "x": encode_binary(&public_key[1..33]),
                "y": encode_binary(&public_key[33..]),
            });
            let thumbprint = Sha256::digest(canonicalize_json_try(&jwk)?.as_bytes());
            jwk["kid"] = json!(encode_binary(&thumbprint));
            jwk["alg"] = json!("ES256");
            jwk["use"] = json!("sig");
            Ok(jwk)
        }
        #[cfg(not(feature = "a2a-es256"))]
        SigningAlgorithm::Es256 => Err(CoreError::ProfileUnavailable),
        _ => Err(CoreError::ScopeMismatch),
    }
}

// Accept one unambiguous spelling of each HTTPS endpoint. No DNS lookup,
// credentials, IP literals, percent escapes, dot segments or default ports.
fn endpoint(uri: &str) -> Result<Url, CoreError> {
    if uri.len() > 2048 {
        return Err(CoreError::ScopeMismatch);
    }
    let url = Url::parse(uri).map_err(|_| CoreError::ScopeMismatch)?;
    let domain = url.domain().ok_or(CoreError::ScopeMismatch)?;
    if url.as_str() != uri
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
        || url.query().is_some()
        || url.fragment().is_some()
        || domain.len() > 253
        || !domain.contains('.')
        || domain.ends_with(".localhost")
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || url.path().contains("//")
        || !url
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
    {
        return Err(CoreError::ScopeMismatch);
    }
    Ok(url)
}

pub(crate) fn validate_card_uri(uri: &str) -> Result<(), CoreError> {
    endpoint(uri).map(|_| ())
}

fn bounded(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.trim() == text && !text.contains(char::is_control)
}

fn text(value: &Value, max: usize) -> Result<&str, CoreError> {
    value
        .as_str()
        .filter(|s| bounded(s, max))
        .ok_or_else(|| invalid("invalid A2A text field"))
}

fn fields(object: &Value, count: usize) -> Result<(), CoreError> {
    if !object.as_object().is_some_and(|m| m.len() == count) {
        return Err(invalid("unexpected A2A object fields"));
    }
    Ok(())
}

fn string_list(value: &Value) -> Result<(), CoreError> {
    let entries = value
        .as_array()
        .filter(|a| (1..=16).contains(&a.len()))
        .ok_or_else(|| invalid("invalid A2A string list"))?;
    let mut seen = BTreeSet::new();
    for item in entries {
        if !seen.insert(text(item, 128)?) {
            return Err(invalid("duplicate A2A list item"));
        }
    }
    Ok(())
}

// Check the closed shape and sizes before cloning or canonicalizing. Every
// field is required, including proto optional booleans with false presence.
// The ordinary extension boolean 'required' is omitted at its default.
pub(crate) fn validate_shape(
    card: &Value,
    binding: &CardBinding<'_>,
    extensions: Option<&Value>,
) -> Result<(), CoreError> {
    let caps = &card["capabilities"];
    if let Some(expected) = extensions {
        fields(card, 9)?;
        fields(caps, 4)?;
        if card["version"] != binding.version || &caps["extensions"] != expected {
            return Err(CoreError::ScopeMismatch);
        }
    } else {
        fields(card, 7)?;
        fields(caps, 3)?;
    }
    if caps["streaming"] != false
        || caps["pushNotifications"] != false
        || caps["extendedAgentCard"] != false
    {
        return Err(invalid("unsupported A2A capabilities"));
    }
    text(&card["name"], 160)?;
    text(&card["description"], 2048)?;
    string_list(&card["defaultInputModes"])?;
    string_list(&card["defaultOutputModes"])?;
    let interfaces = card["supportedInterfaces"]
        .as_array()
        .filter(|a| a.len() == 1)
        .ok_or_else(|| invalid("expected one A2A interface"))?;
    let interface = &interfaces[0];
    fields(interface, 3)?;
    if interface["protocolBinding"] != "JSONRPC" || interface["protocolVersion"] != "1.0" {
        return Err(invalid("expected an A2A 1.0 JSON-RPC interface"));
    }
    let url = endpoint(text(&interface["url"], 2048)?)?;
    if url.origin() != endpoint(binding.card_uri)?.origin() {
        return Err(CoreError::ScopeMismatch);
    }
    let skills = card["skills"]
        .as_array()
        .filter(|a| (1..=32).contains(&a.len()))
        .ok_or_else(|| invalid("invalid A2A skills"))?;
    let mut ids = BTreeSet::new();
    for skill in skills {
        fields(skill, 4)?;
        if !ids.insert(text(&skill["id"], 128)?) {
            return Err(invalid("duplicate A2A skill identifier"));
        }
        text(&skill["name"], 160)?;
        text(&skill["description"], 2048)?;
        string_list(&skill["tags"])?;
    }
    Ok(())
}

fn profile(
    binding: &CardBinding<'_>,
    algorithm: SigningAlgorithm,
    public_key: &[u8],
) -> Result<(String, Value), CoreError> {
    if !binding.scoped && algorithm != SigningAlgorithm::Pq2025 {
        return Err(CoreError::ScopeMismatch);
    }
    if !bounded(binding.agent_id, 256) || !bounded(binding.version, 256) {
        return Err(CoreError::ScopeMismatch);
    }
    validate_card_uri(binding.card_uri)?;
    let jwk = public_jwk(algorithm, public_key)?;
    let kid = text(&jwk["kid"], 128)?;
    let extensions = if binding.scoped {
        json!([{"uri":"urn:jacs:a2a-scoped-v1","params":{
            "jacsId":binding.agent_id, "jacsVersion":binding.version,
            "jacsScopedKid":kid, "agentCardUri":binding.card_uri
        }}])
    } else {
        // Keep the archived root verifier's exact three provenance members.
        json!([
            {"uri":"urn:jacs:provenance-v1","params":{
                "jacsId":binding.agent_id, "jacsVersion":binding.version, "jacsRootKid":kid
            }},
            {"uri":"urn:jacs:a2a-card-v1","params":{"agentCardUri":binding.card_uri}}
        ])
    };
    Ok((kid.to_owned(), extensions))
}

fn canonical_payload(unsigned: &Value) -> Result<String, CoreError> {
    let payload = canonicalize_json_try(unsigned)?;
    if payload.len() > 64 * 1024 {
        return Err(invalid("A2A card exceeds the canonical payload limit"));
    }
    Ok(payload)
}

fn signing_input(
    unsigned: &Value,
    algorithm: SigningAlgorithm,
    kid: &str,
) -> Result<String, CoreError> {
    let payload = canonical_payload(unsigned)?;
    match algorithm {
        SigningAlgorithm::Pq2025 => jose::mldsa87_jws_signing_input(payload.as_bytes(), kid),
        #[cfg(feature = "a2a-es256")]
        SigningAlgorithm::Es256 => {
            let header = canonicalize_json_try(&json!({"alg":"ES256", "kid":kid, "typ":"JOSE"}))?;
            Ok(format!(
                "{}.{}",
                encode_binary(header.as_bytes()),
                encode_binary(payload.as_bytes())
            ))
        }
        _ => Err(CoreError::ScopeMismatch),
    }
}

fn verify_bytes(
    algorithm: SigningAlgorithm,
    key: &[u8],
    input: &str,
    signature: &[u8],
) -> Result<(), CoreError> {
    match algorithm {
        SigningAlgorithm::Pq2025 => Pq2025Signer::verify(key, input.as_bytes(), signature),
        #[cfg(feature = "a2a-es256")]
        SigningAlgorithm::Es256 => crate::P256Signer::verify(key, input.as_bytes(), signature),
        _ => Err(CoreError::ScopeMismatch),
    }
}

fn protected(input: &str) -> Result<&str, CoreError> {
    input
        .split_once('.')
        .map(|(header, _)| header)
        .ok_or_else(|| invalid("invalid JWS input"))
}

pub(crate) fn sign(
    template: &Value,
    binding: &CardBinding<'_>,
    signer: &dyn DetachedSigner,
) -> Result<Value, CoreError> {
    let algorithm = signer.algorithm();
    let key = signer.public_key();
    let (kid, extensions) = profile(binding, algorithm, key)?;
    validate_shape(template, binding, None)?;
    let mut card = template.clone();
    card["version"] = json!(binding.version);
    card["capabilities"]["extensions"] = extensions;
    let input = signing_input(&card, algorithm, &kid)?;
    let signature = signer.sign(input.as_bytes())?;
    verify_bytes(algorithm, key, &input, &signature)?;
    card["signatures"] = json!([{
        "protected":protected(&input)?, "signature":encode_binary(&signature)
    }]);
    Ok(card)
}

pub(crate) fn verify(
    card: &Value,
    binding: &CardBinding<'_>,
    algorithm: SigningAlgorithm,
    public_key: &[u8],
) -> Result<(), CoreError> {
    let (kid, extensions) = profile(binding, algorithm, public_key)?;
    validate_shape(card, binding, Some(&extensions))?;
    let signatures = card["signatures"]
        .as_array()
        .filter(|a| a.len() == 1)
        .ok_or_else(|| invalid("expected one A2A signature"))?;
    let entry = &signatures[0];
    fields(entry, 2)?;
    let header = text(&entry["protected"], 256)?;
    let signature = decode_binary(text(&entry["signature"], 6200)?)?;
    let mut unsigned = card.clone();
    unsigned
        .as_object_mut()
        .ok_or_else(|| invalid("invalid A2A card"))?
        .remove("signatures");
    // Check only against independent pins. RFC 7515 covers the received
    // protected bytes, including member order and any insignificant whitespace.
    let fields = crate::strict_json::parse_strict_json_slice(&decode_binary(header)?)?;
    let expected_alg = match algorithm {
        SigningAlgorithm::Pq2025 => jose::ML_DSA_87,
        #[cfg(feature = "a2a-es256")]
        SigningAlgorithm::Es256 => "ES256",
        _ => return Err(CoreError::ScopeMismatch),
    };
    if fields["alg"] != expected_alg
        || fields["kid"] != kid
        || fields.get("typ").is_some_and(|typ| typ != "JOSE")
        || !fields.as_object().is_some_and(|map| {
            map.keys()
                .all(|name| matches!(name.as_str(), "alg" | "kid" | "typ"))
        })
    {
        return Err(invalid("unexpected A2A protected header"));
    }
    let input = format!(
        "{header}.{}",
        encode_binary(canonical_payload(&unsigned)?.as_bytes())
    );
    verify_bytes(algorithm, public_key, &input, &signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: CardBinding<'static> = CardBinding {
        agent_id: "agent-a",
        version: "release-1",
        card_uri: "https://agent.example/.well-known/agent-card.json",
        scoped: false,
    };
    const SCOPED: CardBinding<'static> = CardBinding {
        scoped: true,
        ..ROOT
    };

    fn template() -> Value {
        json!({
            "name":"Report café 雪", "description":"Return one report",
            "supportedInterfaces":[{"url":"https://agent.example/a2a",
                "protocolBinding":"JSONRPC","protocolVersion":"1.0"}],
            "capabilities":{"streaming":false,"pushNotifications":false,"extendedAgentCard":false},
            "defaultInputModes":["text/plain"],"defaultOutputModes":["application/json"],
            "skills":[{"id":"report","name":"Report","description":"Return a report","tags":["report"]}]
        })
    }

    #[test]
    fn direct_jws_covers_exact_wire_and_scope_is_pinned_independently() {
        let signer = Pq2025Signer::generate().unwrap();
        let key = signer.public_key();
        let alg = signer.algorithm();
        let jwk = jose::mldsa87_public_jwk(key).unwrap();
        let mut card = sign(&template(), &ROOT, &signer).unwrap();
        verify(&card, &ROOT, alg, key).unwrap();
        let mut expected = template();
        expected["version"] = json!(ROOT.version);
        expected["capabilities"]["extensions"] = json!([
            {"uri":"urn:jacs:provenance-v1","params":{
                "jacsId":ROOT.agent_id,"jacsVersion":ROOT.version,"jacsRootKid":jwk["kid"]
            }},
            {"uri":"urn:jacs:a2a-card-v1","params":{"agentCardUri":ROOT.card_uri}}
        ]);
        let payload = canonicalize_json_try(&expected).unwrap();
        let entry = &card["signatures"][0];
        let compact = format!(
            "{}.{}.{}",
            entry["protected"].as_str().unwrap(),
            encode_binary(payload.as_bytes()),
            entry["signature"].as_str().unwrap()
        );
        assert_eq!(
            jose::verify_mldsa87_jws(&compact, key, jwk["kid"].as_str()).unwrap(),
            payload.as_bytes()
        );

        for binding in [
            SCOPED,
            CardBinding {
                agent_id: "agent-b",
                ..ROOT
            },
            CardBinding {
                version: "release-2",
                ..ROOT
            },
            CardBinding {
                card_uri: "https://agent.example/another-card.json",
                ..ROOT
            },
        ] {
            assert!(matches!(
                verify(&card, &binding, alg, key),
                Err(CoreError::ScopeMismatch)
            ));
        }
        let scoped = sign(&template(), &SCOPED, &signer).unwrap();
        verify(&scoped, &SCOPED, alg, key).unwrap();
        assert!(verify(&scoped, &ROOT, alg, key).is_err());
        assert_eq!(
            scoped["capabilities"]["extensions"],
            json!([{
                "uri":"urn:jacs:a2a-scoped-v1","params":{
                    "jacsId":ROOT.agent_id,"jacsVersion":ROOT.version,
                    "jacsScopedKid":jwk["kid"],"agentCardUri":ROOT.card_uri
                }
            }])
        );
        card["signatures"] = scoped["signatures"].clone();
        assert!(matches!(
            verify(&card, &ROOT, alg, key),
            Err(CoreError::SignatureInvalid(_))
        ));
    }

    #[test]
    fn rejects_substitution_and_even_valid_signatures_using_key_discovery() {
        let signer = Pq2025Signer::generate().unwrap();
        let card = sign(&template(), &ROOT, &signer).unwrap();
        let check = |value: &Value| verify(value, &ROOT, signer.algorithm(), signer.public_key());
        let entry = &card["signatures"][0];
        let signature = entry["signature"].as_str().unwrap();
        for (pointer, value) in [
            ("/name", json!("Some other service")),
            (
                "/supportedInterfaces/0/url",
                json!("https://agent.example/other"),
            ),
            ("/signatures", json!([])),
            ("/signatures", json!([entry, entry])),
            ("/signatures/0/signature", json!(format!("{signature}="))),
            ("/signatures/0/protected", json!("e30")),
            (
                "/capabilities/extensions/0/params/jacsRootKid",
                json!("different"),
            ),
        ] {
            let mut changed = card.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(check(&changed).is_err(), "{pointer}");
        }
        let mut changed = card.clone();
        changed["signatures"][0]["header"] = json!({});
        assert!(check(&changed).is_err());
        let mut unsigned = card;
        unsigned.as_object_mut().unwrap().remove("signatures");
        let header = json!({"alg":"ML-DSA-87", "typ":"JOSE", "jku":"https://agent.example/other",
            "kid":unsigned["capabilities"]["extensions"][0]["params"]["jacsRootKid"]});
        let protected = encode_binary(canonicalize_json_try(&header).unwrap().as_bytes());
        let input = format!(
            "{protected}.{}",
            encode_binary(canonicalize_json_try(&unsigned).unwrap().as_bytes())
        );
        let raw = signer.sign(input.as_bytes()).unwrap();
        unsigned["signatures"] = json!([{"protected":protected,"signature":encode_binary(&raw)}]);
        assert!(matches!(
            check(&unsigned),
            Err(CoreError::MalformedDocument(_))
        ));
    }

    #[test]
    fn verification_authenticates_the_received_protected_bytes_and_requires_unique_pins() {
        let signer = Pq2025Signer::generate().unwrap();
        let mut card = sign(&template(), &ROOT, &signer).unwrap();
        card.as_object_mut().unwrap().remove("signatures");
        let kid = &card["capabilities"]["extensions"][0]["params"]["jacsRootKid"];
        let payload = encode_binary(canonical_payload(&card).unwrap().as_bytes());
        let check = |header: String| {
            let protected = encode_binary(header.as_bytes());
            let raw = signer
                .sign(format!("{protected}.{payload}").as_bytes())
                .unwrap();
            let mut signed = card.clone();
            signed["signatures"] = json!([{"protected":protected,"signature":encode_binary(&raw)}]);
            verify(&signed, &ROOT, signer.algorithm(), signer.public_key())
        };
        check(format!(
            r#"{{"kid":{kid}, "typ":"JOSE", "alg":"ML-DSA-87"}}"#
        ))
        .unwrap();
        check(format!(r#"{{"alg":"ML-DSA-87","kid":{kid}}}"#)).unwrap();
        for extra in [
            r#""alg":"none""#,
            r#""kid":"other""#,
            r#""typ":null"#,
            r#""b64":true"#,
            r#""jwk":{}"#,
        ] {
            assert!(check(format!(r#"{{{extra},"alg":"ML-DSA-87","kid":{kid}}}"#)).is_err());
        }
    }

    #[test]
    fn templates_are_closed_bounded_and_same_origin() {
        let signer = Pq2025Signer::generate().unwrap();
        let refuse = |value: &Value| assert!(sign(value, &ROOT, &signer).is_err());
        let mut extra = template();
        extra["version"] = json!(ROOT.version);
        refuse(&extra);
        extra = template();
        extra["capabilities"]["extensions"] = json!([]);
        refuse(&extra);
        extra = template();
        extra["skills"][0]["extra"] = json!(null);
        refuse(&extra);
        let skill = &template()["skills"][0];
        for (pointer, value) in [
            (
                "/supportedInterfaces/0/url",
                json!("https://other.example/a2a"),
            ),
            (
                "/supportedInterfaces/0/url",
                json!("https://agent.example:8443/a2a"),
            ),
            ("/supportedInterfaces/0/protocolVersion", json!("0.3")),
            ("/capabilities/streaming", json!(true)),
            ("/capabilities/extendedAgentCard", json!(null)),
            ("/defaultInputModes", json!([])),
            ("/skills", json!([skill, skill])),
            ("/skills/0/tags", json!(["repeat", "repeat"])),
            ("/description", json!("x".repeat(2049))),
        ] {
            let mut changed = template();
            *changed.pointer_mut(pointer).unwrap() = value;
            refuse(&changed);
        }
        let mut oversized = template();
        oversized["skills"] = Value::Array(
            (0..32)
                .map(|i| {
                    let mut item = skill.clone();
                    item["id"] = json!(i.to_string());
                    item["description"] = json!("x".repeat(2048));
                    item
                })
                .collect(),
        );
        refuse(&oversized);
    }

    #[test]
    fn card_and_interface_require_canonical_https_dns_urls() {
        validate_card_uri("https://agent.example:8443/agent-card.json").unwrap();
        for bad in [
            "http://agent.example/card",
            "https://localhost/card",
            "https://127.0.0.1/card",
            "https://[::1]/card",
            "https://user@agent.example/card",
            "https://AGENT.example/card",
            "https://agent.example./card",
            "https://agent.example:443/card",
            "https://agent.example/card?",
            "https://agent.example/card#x",
            "https://agent.example/a/../card",
            "https://agent.example/c%61rd",
            "https://agent.example//card",
            "https://agent.example/a%2fb",
        ] {
            assert!(validate_card_uri(bad).is_err(), "{bad}");
        }
    }

    #[cfg(not(feature = "a2a-es256"))]
    #[test]
    fn disabled_es256_has_no_public_key_adapter() {
        assert!(matches!(
            public_jwk(SigningAlgorithm::Es256, &[]),
            Err(CoreError::ProfileUnavailable)
        ));
    }

    #[cfg(feature = "a2a-es256")]
    #[test]
    fn es256_is_scoped_and_requires_canonical_low_s() {
        use p256::ecdsa::Signature;
        let signer = crate::P256Signer::generate().unwrap();
        let key = signer.public_key();
        let alg = signer.algorithm();
        assert!(matches!(
            sign(&template(), &ROOT, &signer),
            Err(CoreError::ScopeMismatch)
        ));
        let mut card = sign(&template(), &SCOPED, &signer).unwrap();
        verify(&card, &SCOPED, alg, key).unwrap();
        let entry = &mut card["signatures"][0];
        let raw = decode_binary(entry["signature"].as_str().unwrap()).unwrap();
        assert_eq!(raw.len(), 64);
        let low = Signature::from_slice(&raw).unwrap();
        let high = Signature::from_scalars(low.r(), -low.s()).unwrap();
        assert_eq!(high.normalize_s(), low);
        entry["signature"] = json!(encode_binary(&high.to_bytes()));
        assert!(matches!(
            verify(&card, &SCOPED, alg, key),
            Err(CoreError::SignatureInvalid(_))
        ));
    }
}
