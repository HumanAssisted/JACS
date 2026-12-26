//! The DNS record vectors that JACS and haiai share. See `tests/fixtures/README.md`
//! at the repository root.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use jacs::crypt::hash::{hash_bytes, hash_public_key};
use jacs::dns::bootstrap::{self as dns, DigestEncoding};
use jacs_core::{SigningAlgorithm, dns_record::agent_dns_record};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../../tests/fixtures/dns_record_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("vector has no {field}: {value}"))
}

fn list<'a>(value: &'a Value, field: &str) -> &'a Vec<Value> {
    let list = value[field].as_array().unwrap();
    assert!(!list.is_empty(), "vector has no {field}");
    list
}

fn raw_key(valid: &Value) -> Vec<u8> {
    B64.decode(text(valid, "public_key_raw_base64")).unwrap()
}

/// Every agent of the file: with the key in the armor that JACS writes, and as SPKI.
fn agents(vectors: &Value) -> Vec<&Value> {
    ["valid", "valid_spki"]
        .into_iter()
        .flat_map(|name| list(vectors, name))
        .collect()
}

/// The raw key of the valid entry that `key_from` names.
fn key_from(vectors: &Value, entry: &Value) -> Vec<u8> {
    list(vectors, "valid")
        .iter()
        .find(|valid| valid["algorithm"] == entry["key_from"])
        .map(raw_key)
        .unwrap()
}

#[test]
fn the_shared_file_is_unchanged() {
    assert_eq!(
        hash_bytes(VECTORS.as_bytes()),
        "05b3fcee313fa776791c4812c916ab4c81d932198bf98f9093633ef1a78e7dd8",
        "haiai holds the same file: change both together, then update this digest"
    );
}

#[test]
fn valid_records_are_built_and_accepted() {
    let vectors = vectors();
    let domain = text(&vectors, "domain");
    assert_eq!(
        dns::record_owner(domain),
        format!("{}.", text(&vectors, "record_name"))
    );
    for valid in agents(&vectors) {
        let (id, key) = (text(valid, "agent_id"), raw_key(valid));
        let digest = dns::try_pubkey_digest_b64(&key).unwrap();
        let base64 = dns::build_agent_dns_txt(id, &digest, DigestEncoding::Base64);
        let hex = dns::build_agent_dns_txt(
            id,
            &dns::try_pubkey_digest_hex(&key).unwrap(),
            DigestEncoding::Hex,
        );
        let uri = format!("https://{domain}/.well-known/jacs-pubkey.json");
        let with_uri =
            dns::build_agent_dns_txt_with_uri(id, &digest, DigestEncoding::Base64, Some(&uri))
                .unwrap();
        let record = dns::build_dns_record(domain, 3600, id, &digest, DigestEncoding::Base64);
        assert_eq!(base64, text(valid, "txt_value"));
        assert_eq!(hex, text(valid, "txt_value_hex"));
        assert_eq!(with_uri, text(valid, "txt_value_with_uri"));
        assert_eq!(dns::emit_plain_bind(&record), text(valid, "zone_line"));
        assert_eq!(
            hash_public_key(&key),
            text(valid, "signature_public_key_hash")
        );
        for txt in [base64, hex, with_uri] {
            let fields = dns::parse_agent_txt(&txt).unwrap();
            assert!(dns::record_matches_public_key(&fields, &key), "{txt}");
            dns::match_agent_txt_record(&[txt], domain, id, &key).unwrap();
        }
    }
}

#[test]
fn invalid_records_are_refused() {
    let vectors = vectors();
    let key = raw_key(&vectors["valid"][0]);
    for invalid in list(&vectors, "invalid") {
        let txt = text(invalid, "txt_value").to_string();
        let name = text(invalid, "name");
        assert!(dns::parse_agent_txt(&txt).is_err(), "{name}");
        assert!(
            dns::match_agent_txt_record(
                &[txt],
                "agent.example.com",
                text(invalid, "agent_id"),
                &key
            )
            .is_err(),
            "{name}"
        );
    }
    let older = &vectors["older_haiai_form"];
    for field in ["txt_value", "never_accepted_txt_value"] {
        let txt = text(older, field).to_string();
        assert!(dns::parse_agent_txt(&txt).is_err(), "{field}");
        assert!(
            dns::match_agent_txt_record(
                &[txt],
                "agent.example.com",
                text(older, "agent_id"),
                &key_from(&vectors, older)
            )
            .is_err(),
            "{field}"
        );
    }
}

#[test]
fn a_record_for_other_key_bytes_does_not_match() {
    let vectors = vectors();
    for wrong in list(&vectors, "valid_form_but_wrong_key") {
        let (txt, name) = (text(wrong, "txt_value"), text(wrong, "name"));
        let key = key_from(&vectors, wrong);
        let fields = dns::parse_agent_txt(txt).unwrap();
        assert!(!dns::record_matches_public_key(&fields, &key), "{name}");
        assert!(
            dns::match_agent_txt_record(
                &[txt.to_string()],
                "agent.example.com",
                text(wrong, "agent_id"),
                &key
            )
            .is_err(),
            "{name}"
        );
    }
}

/// Other tools write a key as SPKI. It is the same key, so it has the same record.
#[test]
fn an_spki_entry_holds_the_raw_key_and_the_record_of_that_key() {
    let vectors = vectors();
    let mut seen = Vec::new();
    for spki in list(&vectors, "valid_spki") {
        let algorithm = text(spki, "algorithm");
        let der = B64
            .decode(text(spki, "public_key_spki_der_base64"))
            .unwrap();
        assert_eq!(
            pem::parse(text(spki, "public_key_pem")).unwrap().contents(),
            der
        );
        assert!(der.len() > raw_key(spki).len() && der.ends_with(&raw_key(spki)));
        seen.push((algorithm, der.len()));
        for valid in list(&vectors, "valid") {
            if valid["algorithm"] == spki["algorithm"] {
                for (field, value) in valid.as_object().unwrap() {
                    assert!(
                        field == "public_key_pem" || &spki[field] == value,
                        "{algorithm} {field}"
                    );
                }
            }
        }
    }
    assert_eq!(
        seen,
        [
            ("pq2025", 2614),
            ("mldsa87-ecdsa-p384-sha512", 2710),
            ("ed25519", 44),
            ("es256", 91)
        ]
    );
}

/// A caller may hold the key as PEM text or as SPKI DER. The record still describes the
/// raw key.
#[test]
fn a_key_in_another_form_gives_the_answers_of_the_raw_key() {
    let vectors = vectors();
    for valid in agents(&vectors) {
        let (id, raw) = (text(valid, "agent_id"), raw_key(valid));
        let pem = text(valid, "public_key_pem");
        let records = [text(valid, "txt_value").to_string()];
        let der = valid["public_key_spki_der_base64"]
            .as_str()
            .map(|der| B64.decode(der).unwrap());
        let utf_16 = format!("\u{feff}{pem}").encode_utf16().collect::<Vec<_>>();
        let forms = [
            pem.as_bytes().to_vec(),
            pem.replace('\n', "\r\n").into_bytes(),
            format!("\n  {pem}\n").into_bytes(),
            // Some editors start a file with a byte order mark, and some tools with text.
            format!("\u{feff}{pem}").into_bytes(),
            utf_16.iter().flat_map(|unit| unit.to_le_bytes()).collect(),
            format!("subject=agent\n{pem}").into_bytes(),
        ];
        for key in forms.iter().chain(&der) {
            assert_eq!(
                dns::try_pubkey_digest_b64(key).unwrap(),
                dns::try_pubkey_digest_b64(&raw).unwrap()
            );
            assert_eq!(
                dns::try_pubkey_digest_hex(key).unwrap(),
                dns::try_pubkey_digest_hex(&raw).unwrap()
            );
            dns::match_agent_txt_record(&records, "agent.example.com", id, key).unwrap();
            for fingerprint in [
                dns::pubkey_digest_b64(&raw),
                dns::pubkey_digest_hex(&raw).to_uppercase(),
                hash_public_key(&raw),
                // Fingerprints of the given form itself, as in earlier versions.
                hash_public_key(key),
                hash_bytes(key),
            ] {
                dns::verify_pubkey_via_dns_or_embedded(key, id, None, Some(&fingerprint), false)
                    .unwrap();
            }
        }
        for other in agents(&vectors) {
            let key = text(other, "public_key_pem").as_bytes();
            let same = other["algorithm"] == valid["algorithm"];
            assert_eq!(
                dns::match_agent_txt_record(&records, "agent.example.com", id, key).is_ok(),
                same
            );
            let fingerprint = dns::pubkey_digest_b64(&raw);
            assert_eq!(
                dns::verify_pubkey_via_dns_or_embedded(key, id, None, Some(&fingerprint), false)
                    .is_ok(),
                same
            );
        }
    }
    for wrong in list(&vectors, "valid_form_but_wrong_key") {
        let fields = dns::parse_agent_txt(text(wrong, "txt_value")).unwrap();
        let of = list(&vectors, "valid")
            .iter()
            .find(|valid| valid["algorithm"] == wrong["key_from"])
            .unwrap();
        assert!(
            !dns::record_matches_public_key(&fields, text(of, "public_key_pem").as_bytes()),
            "{}",
            text(wrong, "name")
        );
    }
}

/// PEM text or SPKI without a usable key is an error. Its own digest would give a record
/// that no verifier accepts.
#[test]
fn a_key_that_cannot_be_decoded_is_an_error() {
    let vectors = vectors();
    let refused: Vec<(&str, Vec<u8>)> = list(&vectors, "refused_keys")
        .iter()
        .map(|key| {
            (
                text(key, "name"),
                text(key, "public_key_pem").as_bytes().to_vec(),
            )
        })
        .collect();
    let mut refused_der: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, key) in &refused {
        if let Ok(parsed) = pem::parse(key) {
            refused_der.push((format!("{name} (DER)"), parsed.into_contents()));
        }
    }
    let mut all_refused: Vec<(String, Vec<u8>)> = refused
        .into_iter()
        .map(|(n, k)| (n.to_string(), k))
        .collect();
    all_refused.extend(refused_der);
    let pq2025 = text(&vectors["valid_spki"][0], "public_key_pem");
    let pq2025_der = pem::parse(pq2025).unwrap().into_contents();
    let certificate = pq2025.replace("PUBLIC KEY", "CERTIFICATE");
    all_refused.extend([
        ("another label".to_string(), certificate.into_bytes()),
        ("two keys".to_string(), pq2025.repeat(2).into_bytes()),
        ("no key".to_string(), b"-----BEGIN PUBLIC KEY-----".to_vec()),
        (
            "pq2025 SPKI truncated to raw key length (2592)".to_string(),
            pq2025_der[..2592].to_vec(),
        ),
    ]);
    for (name, key) in &all_refused {
        assert!(dns::try_pubkey_digest_sha256_bytes(key).is_err(), "{name}");
        assert!(dns::try_pubkey_digest_b64(key).is_err(), "{name}");
        assert!(dns::try_pubkey_digest_hex(key).is_err(), "{name}");
        assert!(
            dns::build_agent_dns_record(
                "agent.example.com",
                3600,
                "agent",
                key,
                DigestEncoding::Base64
            )
            .is_err(),
            "{name}"
        );
        // Not even a record or a fingerprint of the text itself matches.
        let digest = B64.encode(jacs::crypt::hash::hash_bytes_raw(key));
        let record = dns::build_agent_dns_txt("agent", &digest, DigestEncoding::Base64);
        let fields = dns::parse_agent_txt(&record).unwrap();
        assert!(!dns::record_matches_public_key(&fields, key), "{name}");
        assert!(
            dns::match_agent_txt_record(&[record], "agent.example.com", "agent", key).is_err(),
            "{name}"
        );
        assert!(
            dns::verify_pubkey_via_dns_or_embedded(key, "agent", None, Some(&digest), false)
                .is_err(),
            "{name}"
        );
    }
}

/// Bytes that are neither PEM text nor SPKI are the key itself, as in earlier versions.
#[test]
fn other_bytes_are_hashed_as_they_are() {
    for key in [
        b"key".as_slice(),
        b"",
        &[0xff; 32],
        &[0xff, 0xfe, 0x30],
        &[0x30; 44],
        &[0x80; 2592],
        "J3nTS01CycHG0C+hfSWcRlmVxcLUOYaty5b/244uf48=".as_bytes(),
    ] {
        assert_eq!(dns::try_pubkey_digest_hex(key).unwrap(), hash_bytes(key));
        assert_eq!(dns::pubkey_digest_hex(key), hash_bytes(key));
    }
}

#[test]
fn record_sets_give_the_stated_answer() {
    let vectors = vectors();
    for set in list(&vectors, "record_sets") {
        let records: Vec<String> = list(set, "records")
            .iter()
            .map(|record| record.as_str().unwrap().to_string())
            .collect();
        let key = key_from(&vectors, set);
        let found =
            dns::match_agent_txt_record(&records, "agent.example.com", text(set, "agent_id"), &key);
        assert_eq!(
            found.is_ok(),
            set["matches"].as_bool().unwrap(),
            "{}: {found:?}",
            text(set, "name")
        );
    }
}

/// `jacs dns` of the portable CLI uses the builder of `jacs-core`.
#[test]
fn the_portable_builder_takes_the_same_domains_and_gives_the_same_record() {
    let vectors = vectors();
    let valid = &vectors["valid"][0];
    let (id, key) = (text(valid, "agent_id"), raw_key(valid));
    let algorithm = SigningAlgorithm::from_wire_str(text(valid, "algorithm")).unwrap();
    let digest = dns::pubkey_digest_b64(&key);
    let label = "a".repeat(63);
    // "_v1.agent.jacs." takes 15 of the 253 bytes that a name can have.
    let longest = [label.as_str(), &label, &label, &"a".repeat(46)].join(".");
    let mut accepted = 0;
    for domain in [
        "example.com",
        "agent.example.com.",
        "xn--bcher-kva.example",
        "localhost",
        "1.2.3",
        &longest,
        "",
        ".",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "127.0.0.1",
        "127.0.0.1.",
        "::1",
        "[::1]",
        "-bad.example",
        "bad-.example",
        "a..example",
        ".example.com",
        "example.com..",
        "_v1.agent.jacs.example.com",
        "example.com 3600 IN TXT",
        "example.com\n",
        "b\u{fc}cher.example",
        &format!("{label}a.example"),
        &format!("{longest}a"),
    ] {
        let portable = agent_dns_record(domain, id, algorithm, &key);
        let native = dns::validate_agent_domain(domain);
        assert_eq!(portable.is_ok(), native.is_ok(), "{domain:?}: {native:?}");
        if let Ok(portable) = portable {
            accepted += 1;
            let native = dns::build_dns_record(domain, 3600, id, &digest, DigestEncoding::Base64);
            assert_eq!(format!("{}.", portable.name), native.owner);
            assert_eq!(portable.value, native.txt);
        }
    }
    assert_eq!(accepted, 6);
}
