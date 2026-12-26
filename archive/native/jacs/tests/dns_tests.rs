use jacs::dns::bootstrap as dns;

#[test]
fn test_pubkey_digest_encoding() {
    let pk: Vec<u8> = b"test-public-key-bytes".to_vec();
    let b64 = dns::pubkey_digest_b64(&pk);
    let hex = dns::pubkey_digest_hex(&pk);
    // Precomputed SHA-256 for input (raw bytes)
    assert_eq!(
        hex,
        "5f48189c30fe3e016110848e1370efcb956db36fa1f9621889e3e95fa683a9ff"
    );
    assert_eq!(b64, "X0gYnDD+PgFhEISOE3Dvy5Vts2+h+WIYiePpX6aDqf8=");
}

#[test]
fn test_build_and_parse_txt_b64() {
    let agent_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let digest = "X0gYnDD+PgFhEISOE3Dvy5Vts2+h+WIYiePpX6aDqf8=";
    let txt = dns::build_agent_dns_txt(agent_id, digest, dns::DigestEncoding::Base64);
    assert!(txt.contains("v=jacs"));
    assert!(txt.contains("jacs_agent_id=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    assert!(txt.contains("alg=SHA-256"));
    assert!(txt.contains("enc=base64"));
    assert!(txt.contains("jac_public_key_hash=X0gYnDD+"));
    let parsed = dns::parse_agent_txt(&txt).expect("parse");
    assert_eq!(parsed.v, "jacs");
    assert_eq!(parsed.jacs_agent_id, agent_id);
    assert_eq!(parsed.alg, "SHA-256");
    assert!(matches!(parsed.enc, dns::DigestEncoding::Base64));
    assert_eq!(parsed.digest, digest);
}

#[test]
fn test_build_and_parse_txt_hex() {
    let agent_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    let digest = "5f48189c30fe3e016110848e1370efcb956db36fa1f9621889e3e95fa683a9ff";
    let txt = dns::build_agent_dns_txt(agent_id, digest, dns::DigestEncoding::Hex);
    let parsed = dns::parse_agent_txt(&txt).expect("parse");
    assert_eq!(parsed.jacs_agent_id, agent_id);
    assert!(matches!(parsed.enc, dns::DigestEncoding::Hex));
    assert_eq!(parsed.digest, digest);
}

#[test]
fn test_record_owner() {
    assert_eq!(
        dns::record_owner("example.com"),
        "_v1.agent.jacs.example.com."
    );
    assert_eq!(
        dns::record_owner("example.com."),
        "_v1.agent.jacs.example.com."
    );
}

#[test]
fn test_emitters() {
    let rr = dns::build_dns_record(
        "example.com",
        3600,
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "HASH",
        dns::DigestEncoding::Base64,
    );
    let plain = dns::emit_plain_bind(&rr);
    assert!(plain.contains("IN TXT \"v=jacs;"));
    let r53 = dns::emit_route53_change_batch(&rr);
    assert!(r53.contains("\"TXT\""));
    let gcloud = dns::emit_gcloud_dns(&rr, "Z");
    assert!(gcloud.contains("gcloud dns record-sets transaction add"));
    let azure = dns::emit_azure_cli(&rr, "RG", "example.com", "_v1.agent.jacs");
    assert!(azure.contains("az network dns record-set txt create"));
    let cf = dns::emit_cloudflare_curl(&rr, "ZONE");
    assert!(cf.contains("client/v4/zones/ZONE/dns_records"));
}

/// The commands for an ordinary record, byte for byte as JACS 0.17.0 prints them.
#[test]
fn commands_for_an_ordinary_record_do_not_change() {
    let rr = dns::build_dns_record(
        "example.com",
        600,
        "id",
        "a/b+c=",
        dns::DigestEncoding::Base64,
    );
    let txt = "v=jacs; jacs_agent_id=id; alg=SHA-256; enc=base64; jac_public_key_hash=a/b+c=";
    assert_eq!(
        dns::emit_gcloud_dns(&rr, "YOUR_ZONE_NAME"),
        format!(
            "gcloud dns record-sets transaction start --zone YOUR_ZONE_NAME\n\
             gcloud dns record-sets transaction add --zone YOUR_ZONE_NAME \\\n  \
             --name _v1.agent.jacs.example.com. --ttl 600 --type TXT \\\n  '\"{txt}\"'\n\
             gcloud dns record-sets transaction execute --zone YOUR_ZONE_NAME"
        )
    );
    for (group, zone, expected_group) in [
        ("$RESOURCE_GROUP", "example.com", "\"$RESOURCE_GROUP\""),
        ("YOUR_RG", "example.com.", "YOUR_RG"),
    ] {
        assert_eq!(
            dns::emit_azure_cli(&rr, group, zone, "_v1.agent.jacs"),
            format!(
                "az network dns record-set txt create -g {expected_group} -z example.com \
                 -n _v1.agent.jacs --ttl 600\n\
                 az network dns record-set txt add-record -g {expected_group} -z example.com \
                 -n _v1.agent.jacs \\\n  --value \"{txt}\""
            )
        );
    }
    for zone_id in ["YOUR_ZONE_ID", "$ZONE_ID"] {
        assert_eq!(
            dns::emit_cloudflare_curl(&rr, zone_id),
            format!(
                "curl -X POST \"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records\" \\\n  \
                 -H \"Authorization: Bearer ${{API_TOKEN}}\" -H \"Content-Type: application/json\" \\\n  \
                 --data '{{\n    \"type\":\"TXT\",\n    \"name\":\"_v1.agent.jacs.example.com\",\n    \
                 \"content\":\"\\\"{txt}\\\"\",\n    \"ttl\":600,\n    \"proxied\":false\n  }}'"
            )
        );
    }
    assert_eq!(
        dns::emit_route53_change_batch(&rr),
        format!(
            r#"{{
  "Comment": "UPSERT JACS agent TXT",
  "Changes": [{{
    "Action": "UPSERT",
    "ResourceRecordSet": {{
      "Name": "_v1.agent.jacs.example.com.",
      "Type": "TXT",
      "TTL": 600,
      "ResourceRecords": [{{ "Value": "\"{txt}\"" }}]
    }}
  }}]
}}"#
        )
    );
}

/// The commands that a shell runs for `script`, each as the list of its arguments.
#[cfg(unix)]
fn shell_commands(script: &str) -> Vec<Vec<String>> {
    let recorder = "record() { printf '%s\\001' \"$@\"; printf '\\002'; }\n\
                    az() { record \"$@\"; }\ngcloud() { record \"$@\"; }\ncurl() { record \"$@\"; }\n";
    let output = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("{recorder}{script}"))
        .env("ZONE", "my zone *")
        .env("API_TOKEN", "token")
        .output()
        .unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}\n{script}"
    );
    let output = String::from_utf8(output.stdout).unwrap();
    let commands = output.split_terminator('\u{2}');
    commands
        .map(|command| {
            command
                .split_terminator('\u{1}')
                .map(String::from)
                .collect()
        })
        .collect()
}

/// A shell passes every name and text on as it is, whatever characters it has.
#[cfg(unix)]
#[test]
fn a_shell_reads_nothing_in_the_values_of_the_commands() {
    let text = "it's \"$(echo run)\" `echo run` $HOME ${HOME} \\ \\\\ !x ; echo run # 'y'";
    for (txt, zone, zone_value) in [
        (text.to_string(), text, text),
        (
            format!("{text} {}", "long ".repeat(80)),
            "$ZONE",
            "my zone *",
        ),
        ("plain".to_string(), "${ZONE}", "my zone *"),
        ("plain".to_string(), "${ZONE}${ZONE}", "${ZONE}${ZONE}"),
        ("plain".to_string(), "zone", "zone"),
        ("plain".to_string(), "$(echo run)", "$(echo run)"),
        ("plain".to_string(), "$ZONE;echo run", "$ZONE;echo run"),
    ] {
        let rr = dns::DnsRecord {
            owner: format!("{text}."),
            ttl: 600,
            txt: txt.clone(),
        };
        let line = dns::emit_plain_bind(&rr);
        let zone_file_text = line.split_once(" IN TXT ").unwrap().1;
        let commands = shell_commands(&dns::emit_gcloud_dns(&rr, zone));
        assert_eq!(commands.len(), 3);
        assert!(
            commands
                .iter()
                .all(|command| command[4..6] == ["--zone", zone_value])
        );
        assert_eq!(commands[1][6..8], ["--name", &rr.owner]);
        assert_eq!(commands[1].last().unwrap(), zone_file_text);

        let commands = shell_commands(&dns::emit_azure_cli(&rr, zone, "example.com", zone));
        assert_eq!(commands.len(), 2);
        for command in &commands {
            let from_group = &command[command.iter().position(|a| a == "-g").unwrap()..];
            assert_eq!(
                from_group[..6],
                ["-g", zone_value, "-z", "example.com", "-n", zone_value]
            );
        }
        assert_eq!(commands[1][commands[1].len() - 2..], ["--value", &txt]);

        let commands = shell_commands(&dns::emit_cloudflare_curl(&rr, zone));
        assert_eq!(commands.len(), 1);
        assert_eq!(
            commands[0][2],
            format!("https://api.cloudflare.com/client/v4/zones/{zone_value}/dns_records")
        );
        assert_eq!(commands[0][4], "Authorization: Bearer token");
        let data: serde_json::Value = serde_json::from_str(commands[0].last().unwrap()).unwrap();
        assert_eq!(data["name"], text);
        assert_eq!(data["content"], zone_file_text);

        let batch: serde_json::Value =
            serde_json::from_str(&dns::emit_route53_change_batch(&rr)).unwrap();
        let set = &batch["Changes"][0]["ResourceRecordSet"];
        assert_eq!(set["Name"], rr.owner.as_str());
        assert_eq!(set["ResourceRecords"][0]["Value"], zone_file_text);
    }
}

#[test]
fn a_record_is_built_only_for_a_dns_name_and_a_plain_agent_id() {
    let build = |domain: &str, id: &str| {
        dns::build_agent_dns_record(domain, 600, id, b"key", dns::DigestEncoding::Base64)
    };
    let record = build("example.com", "agent").unwrap();
    assert_eq!(record.owner, "_v1.agent.jacs.example.com.");
    assert_eq!(build("example.com.", "agent").unwrap(), record);
    let hex = dns::build_agent_dns_record(
        "example.com",
        600,
        "agent",
        b"key",
        dns::DigestEncoding::Hex,
    );
    for record in [&record, &hex.unwrap()] {
        let fields = dns::parse_agent_txt(&record.txt).unwrap();
        assert!(dns::record_matches_public_key(&fields, b"key"));
    }
    for domain in [
        "",
        ".",
        "https://example.com",
        "example.com..",
        "a b.example",
        "$(id).example",
    ] {
        let error = build(domain, "agent").unwrap_err().to_string();
        assert!(
            error.contains("bare DNS hostname such as agent.example.com"),
            "{error}"
        );
    }
    for id in [
        "",
        "two words",
        "agent; uri=https://other.example",
        "agent; note=x",
        "agent\n",
    ] {
        assert!(build("example.com", id).is_err(), "{id:?}");
    }
}

#[test]
fn a_configured_domain_gives_its_dns_name() {
    for (configured, name) in [
        ("agent.example.com", Some("agent.example.com")),
        ("agent.example.com.", Some("agent.example.com.")),
        ("https://agent.example.com", Some("agent.example.com")),
        ("HTTPS://agent.example.com", Some("agent.example.com")),
        ("https://agent.example.com:8443/", Some("agent.example.com")),
        ("http://agent.example.com", Some("agent.example.com")),
        ("HTTP://agent.example.com/", Some("agent.example.com")),
        ("localhost", Some("localhost")),
        ("", None),
        ("127.0.0.1", None),
        ("[::1]", None),
        ("https://127.0.0.1:8443", None),
        ("https://[::1]/", None),
        ("https://", None),
        ("https://user:pass@agent.example.com", None),
        ("https://agent.example.com/path", None),
        ("https://agent.example.com?q=1", None),
        ("https://agent.example.com#frag", None),
        ("ftp://agent.example.com", None),
        ("two words", None),
    ] {
        assert_eq!(
            dns::configured_dns_domain(configured).as_deref(),
            name,
            "{configured}"
        );
    }
}

#[test]
fn setup_instructions_need_a_dns_name() {
    use jacs::simple::{SimpleAgent, advanced::get_setup_instructions};
    let (agent, _) = SimpleAgent::ephemeral(Some("ed25519")).unwrap();
    let setup = |domain: &str| {
        get_setup_instructions(&agent, domain, 600).map(|setup| {
            let mut setup = serde_json::to_value(setup).unwrap();
            // It has the current time.
            setup
                .as_object_mut()
                .unwrap()
                .remove("well_known_json")
                .unwrap();
            setup
        })
    };
    let expected = setup("agent.example.com").unwrap();
    assert_eq!(setup("agent.example.com.").unwrap(), expected);
    let azure = expected["provider_commands"]["azure"].as_str().unwrap();
    assert!(azure.contains(" -z agent.example.com -n "), "{azure}");
    for domain in [
        "",
        "https://agent.example.com",
        "agent.example.com/path",
        "127.0.0.1",
        "$(id)",
    ] {
        assert!(setup(domain).is_err(), "{domain}");
    }
}

#[test]
fn test_verify_pubkey_via_embedded_fallback() {
    let pk: Vec<u8> = b"test-public-key-bytes".to_vec();
    let hex = dns::pubkey_digest_hex(&pk);
    // No domain -> fallback to embedded hex
    dns::verify_pubkey_via_dns_or_embedded(
        &pk,
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        None,
        Some(&hex),
        false,
    )
    .expect("embedded ok");

    // Mismatch should fail
    let err = dns::verify_pubkey_via_dns_or_embedded(
        &pk,
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        None,
        Some("deadbeef"),
        false,
    )
    .unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("embedded fingerprint mismatch"),
        "Expected embedded fingerprint mismatch error, got: {}",
        err_msg
    );
}

#[test]
fn legacy_version_cannot_be_used_for_discovery() {
    let txt = dns::build_agent_dns_txt(
        "agent",
        &dns::pubkey_digest_b64(b"key"),
        dns::DigestEncoding::Base64,
    )
    .replace("v=jacs", "v=hai.ai");
    assert!(dns::parse_agent_txt(&txt).is_err());
    assert!(dns::find_jacs_txt_record(vec![txt], "example.test").is_err());
}

#[test]
fn fingerprints_decode_to_exact_raw_key_digest() {
    let key = [0xff, 0xfe, b'\r', b'k'];
    let legacy = jacs::crypt::hash::hash_public_key(&key);
    assert_ne!(legacy, dns::pubkey_digest_hex(&key));
    for (digest, encoding) in [
        (dns::pubkey_digest_b64(&key), dns::DigestEncoding::Base64),
        (
            dns::pubkey_digest_hex(&key).to_uppercase(),
            dns::DigestEncoding::Hex,
        ),
    ] {
        let fields =
            dns::parse_agent_txt(&dns::build_agent_dns_txt("agent", &digest, encoding)).unwrap();
        assert!(dns::record_matches_public_key(&fields, &key));
        assert!(!dns::record_matches_public_key(&fields, b"other"));
    }
    let fields = dns::parse_agent_txt(&dns::build_agent_dns_txt(
        "agent",
        &legacy,
        dns::DigestEncoding::Hex,
    ))
    .unwrap();
    assert!(!dns::record_matches_public_key(&fields, &key));
}

#[test]
fn malformed_or_ambiguous_txt_tags_are_rejected() {
    let valid = dns::build_agent_dns_txt(
        "agent",
        &dns::pubkey_digest_b64(b"key"),
        dns::DigestEncoding::Base64,
    );
    for invalid in [
        valid.replace("SHA-256", "SHA-1"),
        valid.replace("v=jacs", "v=jacs-extra"),
        valid.replace("enc=base64", "enc=BASE64"),
        valid.replace("jacs_agent_id=agent", "jacs_agent_id="),
        valid.replace("jacs_agent_id=agent", "jacs_agent_id=two agents"),
        format!("{valid}; v=jacs"),
        format!("{valid}; uri="),
        format!("{valid}; malformed"),
        valid.replace(&dns::pubkey_digest_b64(b"key"), "AAAA"),
        valid.trim_end_matches('=').to_string(),
        valid.replace("enc=base64", "enc=hex"),
        format!("{valid}\n"),
    ] {
        assert!(
            dns::parse_agent_txt(&invalid).is_err(),
            "accepted {invalid}"
        );
    }
    for digest in ["a".repeat(63), "a".repeat(65), "z".repeat(64)] {
        assert!(
            dns::parse_agent_txt(&dns::build_agent_dns_txt(
                "agent",
                &digest,
                dns::DigestEncoding::Hex
            ))
            .is_err()
        );
    }
}

#[test]
fn optional_uri_is_validated_and_rotation_keeps_exact_identity_and_key() {
    let record = |id, key: &[u8], uri| {
        dns::build_agent_dns_txt_with_uri(
            id,
            &dns::pubkey_digest_b64(key),
            dns::DigestEncoding::Base64,
            uri,
        )
        .unwrap()
    };
    let old_uri = "https://keys.example.test/old";
    let records = vec![
        record("other-agent", b"other", None),
        "v=jacs; jacs_agent_id=unrelated-agent; enc=unknown; jac_public_key_hash=malformed".into(),
        record("agent", b"old", Some(old_uri)),
        record("agent", b"new", Some("https://keys.example.test/new")),
    ];
    let selected = dns::select_agent_txt_records(&records, "example.test", "agent").unwrap();
    assert_eq!(selected.len(), 2);
    assert_eq!(
        dns::match_agent_txt_record(&records, "example.test", "agent", b"old")
            .unwrap()
            .uri
            .as_deref(),
        Some(old_uri)
    );
    assert!(dns::match_agent_txt_record(&records, "example.test", "agent", b"new").is_ok());
    assert!(dns::match_agent_txt_record(&records, "example.test", "agent", b"other").is_err());
    assert!(dns::select_agent_txt_records(&records, "example.test", "absent-agent").is_err());
    assert!(dns::find_jacs_txt_record(records.clone(), "example.test").is_err());
    let mut conflict = records.clone();
    conflict.push(record(
        "agent",
        b"old",
        Some("https://keys.example.test/conflict"),
    ));
    assert!(dns::select_agent_txt_records(&conflict, "example.test", "agent").is_err());
    let malformed = vec![format!("{}; jacs_agent_id=agent", records[0])];
    assert!(dns::select_agent_txt_records(&malformed, "example.test", "agent").is_err());
    // Encoding aliases cannot disguise a conflicting locator for the same digest.
    let mut conflict = records.clone();
    conflict.push(dns::build_agent_dns_txt(
        "agent",
        &dns::pubkey_digest_hex(b"old"),
        dns::DigestEncoding::Hex,
    ));
    assert!(dns::select_agent_txt_records(&conflict, "example.test", "agent").is_err());
    for uri in [
        "http://keys.example.test/key",
        "https://user@keys.example.test/key",
        "https://keys.example.test/key#fragment",
        "not a URL",
        "https://keys.example.test/a b",
    ] {
        assert!(
            dns::build_agent_dns_txt_with_uri(
                "agent",
                &dns::pubkey_digest_b64(b"key"),
                dns::DigestEncoding::Base64,
                Some(uri)
            )
            .is_err()
        );
    }
}
