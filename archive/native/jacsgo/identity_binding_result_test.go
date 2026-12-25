package jacs

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestVerificationResultBindingStatusDefaultsUnavailable(t *testing.T) {
	for _, input := range []string{
		`{"valid":true,"identity_bound":true}`,
		`{"valid":false,"identity_binding_status":"locally_enrolled","identity_bound":true}`,
		`{"valid":true,"identity_binding_status":"unknown","identity_bound":true}`,
	} {
		var result VerificationResult
		if err := json.Unmarshal([]byte(input), &result); err != nil {
			t.Fatal(err)
		}
		if result.IdentityBound || result.IdentityBindingStatus != "unavailable" {
			t.Fatalf("missing or inapplicable binding evidence must remain unavailable: %+v", result)
		}
	}
}

func TestVerificationResultBindingBooleanIsDerived(t *testing.T) {
	var result VerificationResult
	if err := json.Unmarshal([]byte(`{"valid":true,"identity_binding_status":"locally_enrolled","identity_bound":false}`), &result); err != nil {
		t.Fatal(err)
	}
	if !result.IdentityBound || result.PolicyAccepted {
		t.Fatal("local binding evidence must not become policy acceptance")
	}
}

// A valid result names the sections that somebody added after signing.
func TestVerifyNamesTheSectionsThatTheSignatureLeavesOut(t *testing.T) {
	agent := newEphemeralAgent(t, "ed25519")
	signed, err := agent.SignMessage(map[string]interface{}{"amount": 100})
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]interface{}
	if err := json.Unmarshal([]byte(signed.Raw), &document); err != nil {
		t.Fatal(err)
	}
	check := func(raw string, want []string) {
		t.Helper()
		result, err := agent.Verify(raw)
		if err != nil || !result.Valid {
			t.Fatalf("Verify: %v %+v", err, result)
		}
		if !reflect.DeepEqual(result.UnsignedSections, want) ||
			!reflect.DeepEqual(unsignedSections(document), want) {
			t.Fatalf("got %v and %v, want %v",
				result.UnsignedSections, unsignedSections(document), want)
		}
	}
	check(signed.Raw, nil)

	document["jacsRegistration"] = document["jacsSignature"]
	delete(document, "jacsSha256")
	canonical, err := json.Marshal(document) // sorted keys, no special characters
	if err != nil {
		t.Fatal(err)
	}
	document["jacsSha256"] = fmt.Sprintf("%x", sha256.Sum256(canonical))
	extended, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	check(string(extended), []string{"jacsRegistration"})
}

func TestUnsignedSectionsAgreeWithTheNativeLibrary(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "../binding-core/tests/fixtures/unsigned_sections.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		About    string                 `json:"about"`
		Document map[string]interface{} `json:"document"`
		Sections []string               `json:"sections"`
	}
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("read the cases: %v", err)
	}
	for _, c := range cases {
		if got := unsignedSections(c.Document); strings.Join(got, ",") != strings.Join(c.Sections, ",") {
			t.Errorf("%s: got %v, want %v", c.About, got, c.Sections)
		}
	}
}
