package jacs

// Method enumeration parity test for the Go binding.
//
// Validates that all methods listed in
// binding-core/tests/fixtures/method_parity.json are exposed on the
// Go JacsSimpleAgent struct, with documented exclusions and Go-style
// name mappings.
//
// This is a *structural* test (method names), not a *behavioral* test.
// It complements, not duplicates, simple_agent_parity_test.go.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const methodFixtureRelPath = "../binding-core/tests/fixtures/method_parity.json"

type methodParityFixture struct {
	AllMethodsFlat      []string            `json:"all_methods_flat"`
	FeatureGatedMethods map[string][]string `json:"feature_gated_methods"`
}

func loadMethodParityFixture(t *testing.T) methodParityFixture {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixturePath := filepath.Join(filepath.Dir(thisFile), methodFixtureRelPath)

	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("failed to read method_parity.json at %s: %v", fixturePath, err)
	}

	var f methodParityFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("failed to parse method_parity.json: %v", err)
	}
	return f
}

// Methods that are intentionally not exposed in Go (with reasons).
var excludedFromGo = map[string]string{
	// inner_ref returns a raw Rust reference; not meaningful across CGo FFI
	"inner_ref": "raw Rust reference, not FFI-safe",
	// from_agent wraps a Rust SimpleAgent; not callable from Go
	"from_agent": "Rust-internal constructor",
	// load_with_info is an internal Rust helper; Go uses LoadSimpleAgent()
	"load_with_info": "internal helper, Go uses LoadSimpleAgent",
	// Conversion methods are not exposed via the CGo FFI layer.
	// They would require additional C wrapper functions.
	"to_yaml":     "not exposed via CGo FFI",
	"from_yaml":   "not exposed via CGo FFI",
	"to_html":     "not exposed via CGo FFI",
	"from_html":   "not exposed via CGo FFI",
	"rotate_keys": "not exposed via CGo FFI",
}

// Rust snake_case -> Go PascalCase method name mapping.
// Constructors are package-level functions, not methods on *JacsSimpleAgent.
var goNameMap = map[string]string{
	"create":                            "NewSimpleAgent",              // constructor (package-level)
	"load":                              "LoadSimpleAgent",             // constructor (package-level)
	"ephemeral":                         "EphemeralSimpleAgent",        // constructor (package-level)
	"create_with_params":                "CreateSimpleAgentWithParams", // constructor (package-level)
	"get_agent_id":                      "GetAgentID",
	"key_id":                            "KeyID",
	"is_strict":                         "IsStrict",
	"config_path":                       "ConfigPath",
	"export_agent":                      "ExportAgent",
	"get_public_key_pem":                "GetPublicKeyPEM",
	"get_public_key_base64":             "GetPublicKeyBase64",
	"diagnostics":                       "Diagnostics",
	"forget_unlocked_key":               "ForgetUnlockedKey",
	"set_keep_key_unlocked":             "SetKeepKeyUnlocked",
	"verify_self":                       "VerifySelf",
	"verify_json":                       "Verify",
	"verify_with_key_json":              "VerifyWithKey",
	"verify_by_id_json":                 "VerifyByID",
	"sign_message_json":                 "SignMessage",
	"sign_raw_bytes_base64":             "SignRawBytes",
	"sign_file_json":                    "SignFile",
	"build_auth_header":                 "BuildAuthHeader",
	"build_request_auth_header":         "BuildRequestAuthHeader",
	"canonicalize_json":                 "CanonicalizeJSON",
	"sign_response":                     "SignResponse",
	"encode_verify_payload":             "EncodeVerifyPayload",
	"decode_verify_payload":             "DecodeVerifyPayload",
	"extract_document_id":               "ExtractDocumentID",
	"prepare_signed_event_replay_json":  "PrepareSignedEventReplay",
	"unwrap_signed_event":               "UnwrapSignedEvent",
	"export_w3c_did":                    "ExportW3cDid",
	"export_w3c_did_document_json":      "ExportW3cDidDocument",
	"export_w3c_agent_description_json": "ExportW3cAgentDescription",
	"generate_w3c_well_known_json":      "GenerateW3cWellKnown",
	"sign_w3c_request_json":             "SignW3cRequest",
	"verify_w3c_request_json":           "VerifyW3cRequest",
	// Inline text + media (Task 12): suffix-stripped names. Short aliases
	// (SignText / VerifyText) also exist on *JacsSimpleAgent but the parity
	// name is the suffix-stripped one shown here.
	"sign_text_file_json":          "SignTextFile",
	"verify_text_file_json":        "VerifyTextFile",
	"sign_image_json":              "SignImage",
	"verify_image_json":            "VerifyImage",
	"extract_media_signature_json": "ExtractMediaSignature",
	// Stateless retained public-evidence verification (no JacsSimpleAgent handle).
	// The C ABI keeps an explicit unsupported stub in default native builds;
	// human_approval-tagged behavioral tests require the real optional feature.
	"verify_human_approved_document_json": "VerifyHumanApprovedDocument",
	// ES256 compatibility key + ecosystem exports (P2 Tasks 002-004c).
	// export_a2a_agent_card_json / export_agreement_v2_as_vc_json are
	// feature-gated in Rust (a2a / agreements) but included in the default
	// Go native lib.
	"add_compat_key_json":                   "AddCompatKey",
	"issue_compat_binding_json":             "IssueCompatBinding",
	"export_compatibility_jwks_json":        "ExportCompatibilityJwks",
	"export_compatibility_key_binding_json": "ExportCompatibilityKeyBinding",
	"export_ap2_mandate_json":               "ExportAp2Mandate",
	"export_a2a_agent_card_json":            "ExportA2aAgentCard",
	"export_agreement_v2_as_vc_json":        "ExportAgreementV2AsVc",
	// Agreement v2 (feature-gated in Rust, included in the default Go native lib).
	"create_agreement_v2_json":                    "CreateAgreementV2",
	"apply_agreement_v2_json":                     "ApplyAgreementV2",
	"sign_agreement_v2_json":                      "SignAgreementV2",
	"verify_agreement_v2_json":                    "VerifyAgreementV2",
	"detect_agreement_v2_branch_conflict_json":    "DetectAgreementV2BranchConflict",
	"merge_agreement_v2_transcript_branches_json": "MergeAgreementV2TranscriptBranches",
	"resolve_agreement_v2_branch_conflict_json":   "ResolveAgreementV2BranchConflict",
}

// Constructors and the stateless public verifier are package-level functions,
// not methods on *JacsSimpleAgent. References make removals compile-time errors.
var goPackageFuncs = map[string]interface{}{
	"NewSimpleAgent":              NewSimpleAgent,
	"LoadSimpleAgent":             LoadSimpleAgent,
	"EphemeralSimpleAgent":        EphemeralSimpleAgent,
	"CreateSimpleAgentWithParams": CreateSimpleAgentWithParams,
	"VerifyHumanApprovedDocument": VerifyHumanApprovedDocument,
}

func (f methodParityFixture) parityMethods() []string {
	methods := append([]string{}, f.AllMethodsFlat...)
	for _, gated := range f.FeatureGatedMethods {
		methods = append(methods, gated...)
	}
	return methods
}

// TestMethodParityAgainstFixture validates that all expected methods exist
// on Go's JacsSimpleAgent.
func TestMethodParityAgainstFixture(t *testing.T) {
	fixture := loadMethodParityFixture(t)

	// Get all methods on *JacsSimpleAgent via reflection
	agentType := reflect.TypeOf(&JacsSimpleAgent{})
	instanceMethods := make(map[string]bool)
	for i := 0; i < agentType.NumMethod(); i++ {
		instanceMethods[agentType.Method(i).Name] = true
	}

	missing := []string{}
	for _, rustName := range fixture.parityMethods() {
		if _, excluded := excludedFromGo[rustName]; excluded {
			continue
		}

		goName, mapped := goNameMap[rustName]
		if !mapped {
			missing = append(missing, rustName+" (no goNameMap entry)")
			continue
		}

		if _, packageFunction := goPackageFuncs[goName]; packageFunction {
			// Package-level functions are verified by the references above.
			continue
		}

		if !instanceMethods[goName] {
			missing = append(missing, rustName+" -> "+goName)
		}
	}

	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("Go JacsSimpleAgent is missing %d methods from method_parity.json:\n%s\n\n"+
			"If a method was intentionally excluded, add it to excludedFromGo.\n"+
			"If it has a different Go name, add it to goNameMap.",
			len(missing), formatLines(missing))
	}
}

func TestPublicSimpleProtocolRoundTrip(t *testing.T) {
	algorithm := "ed25519"
	agent, _, err := EphemeralSimpleAgent(&algorithm)
	if err != nil {
		t.Fatalf("create simple agent: %v", err)
	}
	defer agent.Close()

	t.Setenv("JACS_REJECT_UNBOUND_AUTH_HEADER", "")
	legacy, err := agent.BuildAuthHeader()
	if err != nil || !strings.HasPrefix(legacy, "JACS ") {
		t.Fatalf("legacy auth header: header=%q err=%v", legacy, err)
	}

	body := []byte(`{"include_test":false}`)
	header, err := agent.BuildRequestAuthHeader(
		"POST",
		"https://hai.ai/api/v1/agents/hello",
		body,
		"hai.ai",
	)
	if err != nil || !strings.HasPrefix(header, "JACS v2.") {
		t.Fatalf("request-bound auth header: header=%q err=%v", header, err)
	}

	envelope, err := agent.SignResponse(`{"type":"connected"}`)
	if err != nil {
		t.Fatalf("sign response: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(envelope), &parsed); err != nil {
		t.Fatalf("parse response envelope: %v", err)
	}
	signature := parsed["jacsSignature"].(map[string]interface{})
	signerID := signature["agentID"].(string)
	pem, err := agent.GetPublicKeyPEM()
	if err != nil {
		t.Fatalf("get public key: %v", err)
	}
	keysJSON, _ := json.Marshal(map[string]string{signerID: pem})
	verifiedJSON, err := agent.UnwrapSignedEvent(envelope, string(keysJSON))
	if err != nil {
		t.Fatalf("unwrap signed event: %v", err)
	}
	var verified map[string]interface{}
	if err := json.Unmarshal([]byte(verifiedJSON), &verified); err != nil {
		t.Fatalf("parse verification result: %v", err)
	}
	if verified["verified"] != true {
		t.Fatalf("expected verified result: %s", verifiedJSON)
	}
}

func TestPublicSimpleRequestAuthHashesExactBinaryBody(t *testing.T) {
	algorithm := "ed25519"
	agent, _, err := EphemeralSimpleAgent(&algorithm)
	if err != nil {
		t.Fatalf("create simple agent: %v", err)
	}
	defer agent.Close()

	body := []byte{0x00, 0xff, 0x80, 0x00, 0x7f}
	header, err := agent.BuildRequestAuthHeader(
		"POST",
		"https://hai.ai/api/v1/jobs",
		body,
		"hai.ai",
	)
	if err != nil {
		t.Fatalf("build binary request auth header: %v", err)
	}
	segments := strings.Split(strings.TrimPrefix(header, "JACS v2."), ".")
	if len(segments) != 2 {
		t.Fatalf("unexpected request auth segment count: %d", len(segments))
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		t.Fatalf("decode request auth claims: %v", err)
	}
	var claims struct {
		ContentDigest string `json:"contentDigest"`
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatalf("parse request auth claims: %v", err)
	}
	digest := sha256.Sum256(body)
	expected := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	if claims.ContentDigest != expected {
		t.Fatalf("binary content digest = %q, want %q", claims.ContentDigest, expected)
	}
}

// TestMethodParityExclusionsAreValid verifies every excluded method exists in the fixture.
func TestMethodParityExclusionsAreValid(t *testing.T) {
	fixture := loadMethodParityFixture(t)
	allMethods := make(map[string]bool)
	for _, m := range fixture.parityMethods() {
		allMethods[m] = true
	}

	invalid := []string{}
	for excluded := range excludedFromGo {
		if !allMethods[excluded] {
			invalid = append(invalid, excluded)
		}
	}

	if len(invalid) > 0 {
		t.Errorf("excludedFromGo contains methods not in the fixture: %v. Remove stale exclusions.", invalid)
	}
}

// TestMethodParityNameMapCoversAll verifies the name map covers all non-excluded methods.
func TestMethodParityNameMapCoversAll(t *testing.T) {
	fixture := loadMethodParityFixture(t)

	unmapped := []string{}
	for _, rustName := range fixture.parityMethods() {
		if _, excluded := excludedFromGo[rustName]; excluded {
			continue
		}
		if _, mapped := goNameMap[rustName]; !mapped {
			unmapped = append(unmapped, rustName)
		}
	}

	if len(unmapped) > 0 {
		t.Errorf("Methods without goNameMap entry: %v. Add a mapping.", unmapped)
	}
}

// TestMethodParityExclusionsAreStillNeeded checks if excluded methods
// have since been exposed on *JacsSimpleAgent. If a method was excluded
// because it wasn't in the CGo FFI layer but has since been added, this
// test fails to prompt removal of the exclusion.
func TestMethodParityExclusionsAreStillNeeded(t *testing.T) {
	agentType := reflect.TypeOf(&JacsSimpleAgent{})

	// Only check conversion-method exclusions (the ones likely to change).
	// internal-only exclusions (inner_ref, from_agent, load_with_info) will
	// never appear as Go methods.
	conversionExclusions := map[string]string{
		"to_yaml":   "ToYaml",
		"from_yaml": "FromYaml",
		"to_html":   "ToHtml",
		"from_html": "FromHtml",
	}

	newlyAvailable := []string{}
	for rustName, goName := range conversionExclusions {
		_, found := agentType.MethodByName(goName)
		if found {
			newlyAvailable = append(newlyAvailable, rustName+" -> "+goName)
		}
	}

	if len(newlyAvailable) > 0 {
		sort.Strings(newlyAvailable)
		t.Errorf("Excluded methods are now available on *JacsSimpleAgent. "+
			"Remove them from excludedFromGo and verify they work:\n%s",
			formatLines(newlyAvailable))
	}
}

func formatLines(items []string) string {
	result := ""
	for _, item := range items {
		result += "  - " + item + "\n"
	}
	return result
}
