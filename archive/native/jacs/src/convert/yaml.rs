//! JSON <-> YAML conversion for JACS documents.
//!
//! Provides lossless round-trip conversion between JSON and YAML, with the
//! guarantee that the RFC 8785 canonical JSON is byte-identical before and
//! after the round-trip.

use crate::error::JacsError;
use crate::protocol::canonicalize_json_try;
use serde::Deserialize;
use serde::de::{Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

/// Convert a JSON string to YAML.
///
/// Parses the input as JSON, then serializes it as YAML. The resulting YAML
/// can be converted back to JSON with [`yaml_to_jacs`].
///
/// # Errors
///
/// Returns `JacsError::ConversionError` if the input is not valid JSON.
pub fn jacs_to_yaml(json_str: &str) -> Result<String, JacsError> {
    let value: serde_json::Value = jacs_core::strict_json::parse_strict_json(json_str)
        .map_err(|e| JacsError::conversion("JSON", "YAML", format!("invalid JSON input: {}", e)))?;

    serde_saphyr::to_string(&value).map_err(|e| {
        JacsError::conversion("JSON", "YAML", format!("YAML serialization failed: {}", e))
    })
}

/// Parse YAML into a `serde_json::Value`, rejecting bare scalars.
///
/// Shared helper used by [`yaml_to_jacs`] and [`yaml_to_jacs_canonical`] to
/// avoid duplicating the YAML parsing and validation logic.
fn parse_yaml_value(yaml_str: &str) -> Result<Value, JacsError> {
    crate::schema::utils::check_document_size(yaml_str).map_err(|error| {
        JacsError::conversion(
            "YAML",
            "JSON",
            format!("input size policy rejected: {error}"),
        )
    })?;

    // Preserve the JSON-shaped YAML 1.2 contract explicitly: this parser's
    // defaults otherwise expand merge keys, infer YAML 1.1 booleans, and ignore
    // unsupported tags. Keep its finite depth/node/alias budgets enabled and
    // avoid including source snippets in conversion errors.
    let options = serde_saphyr::options! {
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        merge_keys: serde_saphyr::MergeKeyPolicy::Error,
        strict_booleans: true,
        // Historical conversion preserved !!binary text; never decode it
        // into different covered JSON bytes during a parser migration.
        ignore_binary_tag_for_string: true,
        reject_unsupported_tags: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::Reject,
        with_snippet: false,
    };
    let value = serde_saphyr::from_str_with_options::<StrictYamlValue>(yaml_str, options)
        .map(|strict| strict.0)
        .map_err(|error| {
            let reason = match &error {
                serde_saphyr::Error::DuplicateMappingKey { .. } => {
                    "duplicate YAML mapping key".to_owned()
                }
                serde_saphyr::Error::MergeKeyNotAllowed { .. } => {
                    "YAML merge keys ('<<') are not allowed at signing boundaries".to_owned()
                }
                serde_saphyr::Error::MultipleDocuments { .. } => {
                    "multiple YAML documents are not allowed".to_owned()
                }
                _ => error.to_string(),
            };
            JacsError::conversion("YAML", "JSON", format!("invalid YAML input: {reason}"))
        })?;

    // Reject bare scalars -- JACS documents must be objects (or at minimum arrays)
    if !value.is_object() && !value.is_array() {
        return Err(JacsError::conversion(
            "YAML",
            "JSON",
            "YAML must deserialize to a JSON object or array, not a bare scalar",
        ));
    }

    jacs_core::strict_json::validate_i_json_numbers(&value).map_err(|error| {
        JacsError::conversion(
            "YAML",
            "JSON",
            format!("non-interoperable numeric value: {error}"),
        )
    })?;

    Ok(value)
}

/// True if the YAML holds text that its value leaves out, such as a comment or
/// the name of an anchor. How the value is written, with any quotes, escapes or
/// brackets, makes no difference. Expects YAML that [`yaml_to_jacs`] accepts.
pub(crate) fn leaves_out_text(yaml_str: &str) -> bool {
    use serde_saphyr::granit_parser::{Scanner, StrInput, TokenType};

    // Blank out what is part of the value, and look at what remains.
    let mut rest: Vec<char> = yaml_str.chars().collect();
    for token in Scanner::new(StrInput::new(yaml_str)) {
        let Ok(token) = token else { return true };
        let (span, token) = token.into_parts();
        let Some(source) = rest.get_mut(span.start.index()..span.end.index()) else {
            return true;
        };
        match token {
            // The parser accepts only the tags of the YAML standard.
            TokenType::Scalar(..)
            | TokenType::Tag(..)
            | TokenType::VersionDirective(1, 0..=2)
            | TokenType::StreamStart
            | TokenType::StreamEnd
            | TokenType::DocumentStart
            | TokenType::DocumentEnd
            | TokenType::BlockSequenceStart
            | TokenType::BlockMappingStart
            | TokenType::BlockEntry
            | TokenType::BlockEnd
            | TokenType::FlowSequenceStart
            | TokenType::FlowSequenceEnd
            | TokenType::FlowMappingStart
            | TokenType::FlowMappingEnd
            | TokenType::FlowEntry
            | TokenType::Key
            | TokenType::Value => source.fill(' '),
            // Anchors, aliases, all other directives, and comments, if the
            // scanner reports them.
            _ => return true,
        }
    }
    // The scanner leaves these marks out of its tokens: `:` after a key, `-`
    // before an item, and the first line of a block text, such as `|2-`.
    // Anything else is a comment or another text that no token holds.
    rest.iter()
        .any(|c| !c.is_whitespace() && !":-|>+0123456789".contains(*c))
}

/// JSON-shaped YAML value decoded without ever materializing duplicate map
/// keys. YAML merge keys are rejected because their override semantics differ
/// across implementations and therefore cannot define portable signed bytes.
struct StrictYamlValue(Value);

impl<'de> Deserialize<'de> for StrictYamlValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictYamlVisitor)
    }
}

struct StrictYamlVisitor;

impl<'de> Visitor<'de> for StrictYamlVisitor {
    type Value = StrictYamlValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a YAML value representable without ambiguity as JSON")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictYamlValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(StrictYamlValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        StrictYamlValue::deserialize(deserializer)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictYamlValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StrictYamlValue(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StrictYamlValue(Value::Number(Number::from(value))))
    }

    fn visit_i128<E>(self, value: i128) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        let value =
            i64::try_from(value).map_err(|_| E::custom("YAML integer exceeds JSON range"))?;
        self.visit_i64(value)
    }

    fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        let value =
            u64::try_from(value).map_err(|_| E::custom("YAML integer exceeds JSON range"))?;
        self.visit_u64(value)
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(StrictYamlValue)
            .ok_or_else(|| E::custom("non-finite YAML numbers are not valid JSON"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictYamlValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictYamlValue(Value::String(value)))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::with_capacity(sequence.size_hint().unwrap_or(0));
        while let Some(value) = sequence.next_element::<StrictYamlValue>()? {
            values.push(value.0);
        }
        Ok(StrictYamlValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut mapping: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::with_capacity(mapping.size_hint().unwrap_or(0));
        while let Some(key) = mapping.next_key::<StrictYamlValue>()? {
            let Value::String(key) = key.0 else {
                return Err(A::Error::custom(
                    "YAML mapping keys must be strings for portable JSON conversion",
                ));
            };
            if key == "<<" {
                return Err(A::Error::custom(
                    "YAML merge keys ('<<') are not allowed at signing boundaries",
                ));
            }
            if values.contains_key(&key) {
                return Err(A::Error::custom(format!(
                    "duplicate YAML mapping key '{key}'"
                )));
            }
            let value = mapping.next_value::<StrictYamlValue>()?;
            values.insert(key, value.0);
        }
        Ok(StrictYamlValue(Value::Object(values)))
    }
}

/// Convert a YAML string to pretty-printed JSON.
///
/// Parses the YAML input into a `serde_json::Value`, then serializes it as
/// pretty-printed JSON. This is the human-friendly output; for verification
/// purposes, use [`yaml_to_jacs_canonical`].
///
/// # Errors
///
/// Returns `JacsError::ConversionError` if:
/// - The input is not valid YAML
/// - The YAML deserializes to a non-object/non-array top-level value (bare scalar)
pub fn yaml_to_jacs(yaml_str: &str) -> Result<String, JacsError> {
    let value = parse_yaml_value(yaml_str)?;
    serde_json::to_string_pretty(&value).map_err(|e| {
        JacsError::conversion("YAML", "JSON", format!("JSON serialization failed: {}", e))
    })
}

/// Convert a YAML string to canonical JSON (RFC 8785 / JCS).
///
/// This is the same as [`yaml_to_jacs`] but outputs deterministically-sorted,
/// compact JSON suitable for hash computation and signature verification.
///
/// # Errors
///
/// Same as [`yaml_to_jacs`].
pub fn yaml_to_jacs_canonical(yaml_str: &str) -> Result<String, JacsError> {
    let value = parse_yaml_value(yaml_str)?;
    canonicalize_json_try(&value).map_err(JacsError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::canonicalize_json;

    /// Helper: assert that JSON -> YAML -> JSON round-trip preserves canonical form.
    fn assert_canonical_round_trip(json_str: &str) {
        let original: serde_json::Value =
            serde_json::from_str(json_str).expect("test input should be valid JSON");
        let original_canonical = canonicalize_json(&original);

        let yaml = jacs_to_yaml(json_str).expect("jacs_to_yaml should succeed");
        let round_tripped =
            yaml_to_jacs_canonical(&yaml).expect("yaml_to_jacs_canonical should succeed");

        assert_eq!(
            original_canonical, round_tripped,
            "Canonical JSON mismatch after YAML round-trip.\nOriginal: {}\nRound-tripped: {}",
            original_canonical, round_tripped
        );
    }

    #[test]
    fn yaml_round_trip_simple_object() {
        assert_canonical_round_trip(r#"{"key": "value"}"#);
    }

    #[test]
    fn yaml_round_trip_nested_object() {
        assert_canonical_round_trip(
            r#"{"outer": {"inner": {"deep": [1, 2, 3]}, "sibling": "value"}}"#,
        );
    }

    #[test]
    fn yaml_round_trip_null_values() {
        assert_canonical_round_trip(r#"{"key": null}"#);
    }

    #[test]
    fn yaml_round_trip_boolean_not_stringified() {
        let json_str = r#"{"flag": true}"#;
        let yaml = jacs_to_yaml(json_str).unwrap();
        let back = yaml_to_jacs(&yaml).unwrap();
        let value: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert!(
            value["flag"].is_boolean(),
            "Boolean should remain a boolean, not become a string"
        );
        assert_eq!(value["flag"], true);
    }

    #[test]
    fn yaml_round_trip_integer_preserved() {
        let json_str = r#"{"count": 42}"#;
        let yaml = jacs_to_yaml(json_str).unwrap();
        let back = yaml_to_jacs(&yaml).unwrap();
        let value: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert!(value["count"].is_number());
        assert_eq!(value["count"], 42);
    }

    #[test]
    fn yaml_round_trip_empty_object() {
        assert_canonical_round_trip(r#"{}"#);
    }

    #[test]
    fn yaml_round_trip_array() {
        assert_canonical_round_trip(r#"[1, "two", null, true]"#);
    }

    #[test]
    fn yaml_to_jacs_invalid_yaml_returns_error() {
        let result = yaml_to_jacs("{{{{ not yaml ::::");
        assert!(result.is_err());
        let err = result.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Conversion from YAML to JSON failed"),
            "Error should mention conversion direction: {}",
            msg
        );
    }

    #[test]
    fn yaml_to_jacs_rejects_duplicate_mapping_keys_at_every_depth() {
        for yaml in [
            "decision: allow\ndecision: deny\n",
            "outer:\n  id: one\n  id: two\n",
        ] {
            let error = yaml_to_jacs(yaml).expect_err("duplicate YAML key must fail closed");
            assert!(
                error.to_string().contains("duplicate YAML mapping key"),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn yaml_to_jacs_rejects_merge_keys_and_multiple_documents() {
        let merge = "defaults: &defaults\n  decision: allow\nresult:\n  <<: *defaults\n";
        let error = yaml_to_jacs(merge).expect_err("merge keys are parser-ambiguous");
        assert!(
            error.to_string().contains("merge keys"),
            "unexpected error: {error}"
        );

        let multiple = "---\na: 1\n---\nb: 2\n";
        let error = yaml_to_jacs(multiple).expect_err("multiple documents must fail");
        assert!(
            error.to_string().contains("multiple YAML documents"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn yaml_12_plain_scalars_and_bounded_aliases_preserve_json_values() {
        let value: Value = serde_json::from_str(&yaml_to_jacs(
            "yes_word: yes\noff_word: off\nboolean: true\nempty: null\noriginal: &item {message: hello}\ncopy: *item\n",
        ).unwrap()).unwrap();
        assert_eq!(value["yes_word"], "yes");
        assert_eq!(value["off_word"], "off");
        assert_eq!(value["boolean"], true);
        assert!(value["empty"].is_null());
        assert_eq!(value["original"], value["copy"]);
        let tagged: Value = serde_json::from_str(
            &yaml_to_jacs("binary: !!binary c2VjcmV0\ntext: !!str true\n").unwrap(),
        )
        .unwrap();
        assert_eq!(tagged["binary"], "c2VjcmV0");
        assert_eq!(tagged["text"], "true");
    }

    #[test]
    fn yaml_untrusted_tags_keys_and_nonfinite_numbers_fail_closed() {
        for yaml in [
            "value: !include /etc/passwd\n",
            "value: !custom arbitrary\n",
            "value: !<tag:example.com,2026:custom> arbitrary\n",
            "1: non-string-key\n",
            "? [one, two]\n: composite-key\n",
            "value: .nan\n",
            "value: .inf\n",
            "value: -.inf\n",
            "value: 1e999\n",
            "value: &cycle [*cycle]\n",
        ] {
            for result in [yaml_to_jacs(yaml), yaml_to_jacs_canonical(yaml)] {
                assert!(
                    matches!(result, Err(JacsError::ConversionError { .. })),
                    "accepted {yaml:?}"
                );
            }
        }
    }

    #[test]
    fn yaml_resource_limits_reject_deep_input_and_alias_expansion() {
        let deep = format!("root: {}0{}", "[".repeat(80), "]".repeat(80));
        assert!(
            yaml_to_jacs(&deep).is_err(),
            "parser depth budget must remain enabled"
        );
        let mut aliases = "a0: &a0 [0]\n".to_owned();
        for level in 1..80 {
            aliases.push_str(&format!("a{level}: &a{level} [*a{}]\n", level - 1));
        }
        assert!(
            yaml_to_jacs(&aliases).is_err(),
            "nested alias replay must be bounded"
        );
    }

    #[test]
    fn yaml_errors_do_not_echo_source_snippets() {
        let error = yaml_to_jacs("credential: test-only-secret-value\nbroken: [\n").unwrap_err();
        assert!(!error.to_string().contains("test-only-secret-value"));
    }

    #[test]
    fn yaml_to_jacs_bare_scalar_returns_error() {
        let result = yaml_to_jacs("just a string");
        assert!(result.is_err());
        let err = result.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("bare scalar"),
            "Error should mention bare scalar: {}",
            msg
        );
    }

    #[test]
    fn jacs_to_yaml_invalid_json_returns_error() {
        let result = jacs_to_yaml("{not valid json}");
        assert!(result.is_err());
        let err = result.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Conversion from JSON to YAML failed"),
            "Error should mention conversion direction: {}",
            msg
        );
    }

    #[test]
    fn yaml_output_is_valid_yaml() {
        let json_str = r#"{"hello": "world", "count": 42}"#;
        let yaml = jacs_to_yaml(json_str).unwrap();
        // The YAML output should be parseable back by serde_saphyr
        let _: serde_json::Value =
            serde_saphyr::from_str(&yaml).expect("YAML output should be valid YAML");
    }

    #[test]
    fn yaml_round_trip_unicode() {
        assert_canonical_round_trip(r#"{"name": "\u00e9"}"#);
        assert_canonical_round_trip(r#"{"emoji": "Hello \ud83c\udf0d"}"#);
        assert_canonical_round_trip(r#"{"cjk": "\u4e16\u754c"}"#);
    }

    // =========================================================================
    // Edge case tests (Task 006)
    // =========================================================================

    #[test]
    fn yaml_float_one_point_zero_round_trips() {
        // 1.0 in JSON is a float. YAML may normalize it.
        // serde_json::Value::Number distinguishes integer from float.
        let json_str = r#"{"val": 1.0}"#;
        let original: serde_json::Value = serde_json::from_str(json_str).unwrap();
        let original_canonical = canonicalize_json(&original);

        let yaml = jacs_to_yaml(json_str).unwrap();
        let back = yaml_to_jacs(&yaml).unwrap();
        let reconstituted: serde_json::Value = serde_json::from_str(&back).unwrap();
        let reconstituted_canonical = canonicalize_json(&reconstituted);

        // Note: serde_json_canonicalizer may normalize 1.0 to 1 (both are valid JSON numbers).
        // The key invariant is that the CANONICAL forms match, not the pretty-printed forms.
        assert_eq!(
            original_canonical, reconstituted_canonical,
            "Canonical JSON should match for float 1.0"
        );
    }

    #[test]
    fn yaml_integer_stays_integer() {
        let json_str = r#"{"val": 42}"#;
        let yaml = jacs_to_yaml(json_str).unwrap();
        let back = yaml_to_jacs(&yaml).unwrap();
        let value: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert!(
            value["val"].is_number(),
            "42 should remain a number after YAML round-trip"
        );
        assert_eq!(value["val"], 42);
    }

    #[test]
    fn yaml_string_true_not_coerced_to_bool() {
        // The string "true" in JSON must not become boolean true in YAML.
        // Since we go JSON -> Value -> YAML -> Value, and serde_json::Value
        // knows that "true" is a String, serde_saphyr should quote it.
        let json_str = r#"{"val": "true"}"#;
        let yaml = jacs_to_yaml(json_str).unwrap();
        let back = yaml_to_jacs(&yaml).unwrap();
        let value: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert!(
            value["val"].is_string(),
            "String 'true' should remain a string, got {:?}",
            value["val"]
        );
        assert_eq!(value["val"].as_str().unwrap(), "true");
    }

    #[test]
    fn yaml_string_yes_not_coerced_to_bool() {
        let json_str = r#"{"val": "yes"}"#;
        let yaml = jacs_to_yaml(json_str).unwrap();
        let back = yaml_to_jacs(&yaml).unwrap();
        let value: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert!(
            value["val"].is_string(),
            "String 'yes' should remain a string, got {:?}",
            value["val"]
        );
        assert_eq!(value["val"].as_str().unwrap(), "yes");
    }

    #[test]
    fn yaml_string_null_not_coerced() {
        let json_str = r#"{"val": "null"}"#;
        let yaml = jacs_to_yaml(json_str).unwrap();
        let back = yaml_to_jacs(&yaml).unwrap();
        let value: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert!(
            value["val"].is_string(),
            "String 'null' should remain a string, got {:?}",
            value["val"]
        );
        assert_eq!(value["val"].as_str().unwrap(), "null");
    }

    #[test]
    fn yaml_max_safe_integer_preserved() {
        let json_str = r#"{"val": 9007199254740991}"#;
        assert_canonical_round_trip(json_str);
    }

    #[test]
    fn yaml_negative_zero() {
        // -0.0 in JSON. Document behavior -- canonical JSON may normalize.
        let json_str = r#"{"val": -0.0}"#;
        let original: serde_json::Value = serde_json::from_str(json_str).unwrap();
        let original_canonical = canonicalize_json(&original);

        let yaml = jacs_to_yaml(json_str).unwrap();
        let back_canonical = yaml_to_jacs_canonical(&yaml).unwrap();

        // The canonical forms should match (both normalize -0 the same way)
        assert_eq!(
            original_canonical, back_canonical,
            "Canonical form of -0.0 should be consistent after round-trip"
        );
    }

    #[test]
    fn yaml_empty_string() {
        assert_canonical_round_trip(r#"{"val": ""}"#);
    }

    #[test]
    fn yaml_deeply_nested_object() {
        // 10 levels of nesting
        let json_str =
            r#"{"l1":{"l2":{"l3":{"l4":{"l5":{"l6":{"l7":{"l8":{"l9":{"l10":"deep"}}}}}}}}}}"#;
        assert_canonical_round_trip(json_str);
    }

    #[test]
    fn yaml_mixed_array_types() {
        assert_canonical_round_trip(r#"[1, "two", null, true, [3], {"four": 4}]"#);
    }

    #[test]
    fn yaml_special_json_keys() {
        assert_canonical_round_trip(r#"{"@context": "http://example.com", "$schema": "test"}"#);
    }

    #[test]
    fn yaml_multiline_string_value() {
        let json_str = r#"{"text": "line1\nline2\nline3"}"#;
        assert_canonical_round_trip(json_str);
    }

    #[test]
    fn yaml_escaped_characters() {
        let json_str = r#"{"val": "tab\there\nnewline"}"#;
        assert_canonical_round_trip(json_str);
    }

    #[test]
    fn yaml_rejects_integers_outside_the_i_json_safe_range() {
        let unsafe_yaml = "amount: 9007199254740993\n";

        for result in [
            yaml_to_jacs(unsafe_yaml),
            yaml_to_jacs_canonical(unsafe_yaml),
        ] {
            let error = result.expect_err("unsafe YAML integer must not cross into JSON");
            assert!(
                error.to_string().contains("safe integer range"),
                "unexpected unsafe-number conversion error: {error}"
            );
        }
    }

    /// One value for each way to write a scalar or a collection.
    const EVERY_STYLE: &str = r##"%YAML 1.2
---
plain: a b
  c
single: 'it''s # 1'
"double": "\u0041 \"&x\" \
  *y"
literal: |-
  # 1
   % 2
folded: >2+
   a
  b

flow: {a: [1, 'b', "c"], d: ~, ? e : !!str 5}
? key
: - 1.5
  -
  - - true
...
"##;

    #[test]
    fn no_way_to_write_a_value_counts_as_text_that_is_left_out() {
        let value = parse_yaml_value(EVERY_STYLE).expect("valid YAML");
        assert_eq!(
            value,
            serde_json::json!({
                "plain": "a b c",
                "single": "it's # 1",
                "double": "A \"&x\" *y",
                "literal": "# 1\n % 2",
                "folded": " a\nb\n\n",
                "flow": {"a": [1, "b", "c"], "d": null, "e": "5"},
                "key": [1.5, null, [true]]
            })
        );
        for yaml in [
            EVERY_STYLE,
            &EVERY_STYLE.replace('\n', "\r\n"),
            &value.to_string(),
            &serde_json::to_string_pretty(&value).unwrap(),
            &serde_saphyr::to_string(&value).unwrap(),
        ] {
            assert_eq!(parse_yaml_value(yaml).expect(yaml), value);
            assert!(!leaves_out_text(yaml), "{yaml}");
        }
    }

    /// Whatever is added anywhere either changes the value or is found.
    #[test]
    fn text_that_the_value_leaves_out_is_found_at_every_position() {
        let value = parse_yaml_value(EVERY_STYLE).expect("valid YAML");
        let mut found = std::collections::BTreeSet::new();
        for (position, _) in EVERY_STYLE.char_indices() {
            for text in [
                "#Pay 5",
                " #Pay 5",
                "#Pay 5\n",
                " # Pay 5\n",
                "\n#Pay 5\n",
                "\t#Pay 5",
                "&Pay-5 ",
                "&Pay-5\n",
                "*Pay-5 ",
                "!Pay-5 ",
                "!!Pay-5 ",
                "!<Pay-5> ",
                "%PAY 5\n",
                "%TAG !p! Pay-5\n",
                "%YAML 1.5\n",
                "%YAML 5.1\n",
                "%PAY 5\n---\n",
                "%TAG ! Pay-5\n---\n",
                "Pay 5",
                "Pay 5\n",
                "Pay: 5\n",
                "\n---\nPay: 5\n",
                "...\nPay: 5\n",
                "\0Pay 5",
                "\u{feff}",
                "\u{7f}",
            ] {
                let (before, after) = EVERY_STYLE.split_at(position);
                let yaml = format!("{before}{text}{after}");
                if parse_yaml_value(&yaml).is_ok_and(|other| other == value) {
                    assert!(leaves_out_text(&yaml), "{yaml}");
                    found.insert(text);
                }
            }
        }
        // The test is only worth something if the parser accepts such text.
        for text in ["#Pay 5\n", " #Pay 5", "&Pay-5 "] {
            assert!(found.contains(text), "{text:?} was never accepted");
        }
        println!("accepted by the parser and found: {found:?}");
    }
}
