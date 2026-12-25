package jacs

// NOTE: This test deliberately does NOT `import "C"`. cgo is not supported in
// in-package (_test.go, package jacs) test files (golang/go#4030); doing so
// fails `go vet`/`go build`/`go test -c` with "use of cgo in test not
// supported". We read C strings back through the cGoString helper in cstr.go.

import (
	"errors"
	"reflect"
	"testing"
)

func TestCStringRoundTrip(t *testing.T) {
	c, free, err := cString("hello")
	if err != nil {
		t.Fatalf("cString: %v", err)
	}
	defer free()
	if got := cGoString(c); got != "hello" {
		t.Fatalf("cString round-trip = %q, want %q", got, "hello")
	}
}

func TestCStringOptNil(t *testing.T) {
	c, free, err := cStringOpt(nil)
	if c != nil || err != nil {
		t.Fatalf("cStringOpt(nil) = %v, %v, want a nil C string", c, err)
	}
	// The returned free func must be safe to call (no panic) for the nil case.
	free()
}

func TestCStringOptSome(t *testing.T) {
	s := "world"
	c, free, err := cStringOpt(&s)
	if err != nil {
		t.Fatalf("cStringOpt: %v", err)
	}
	defer free()
	if c == nil {
		t.Fatalf("cStringOpt(&s) returned nil C string")
	}
	if got := cGoString(c); got != "world" {
		t.Fatalf("cStringOpt(&s) = %q, want %q", got, "world")
	}
}

// The native library would only see "text", see cString.
const textWithNulByte = "text\x00tail"

// setTextWithNulByte sets a string or *string and reports false for other types.
func setTextWithNulByte(value reflect.Value) bool {
	text := textWithNulByte
	switch value.Type() {
	case reflect.TypeOf(text):
		value.SetString(text)
	case reflect.TypeOf(&text):
		value.Set(reflect.ValueOf(&text))
	default:
		return false
	}
	return true
}

func TestTextWithNulByteIsRefused(t *testing.T) {
	skipIfLibraryMissing(t)
	agent, err := NewJacsAgent()
	if err != nil {
		t.Fatalf("NewJacsAgent: %v", err)
	}
	defer agent.Close()

	functions := map[string]reflect.Value{}
	for name, function := range map[string]interface{}{
		"CheckAgreement":              CheckAgreement,
		"CreateAgent":                 CreateAgent,
		"CreateAgreement":             CreateAgreement,
		"CreateDocument":              CreateDocument,
		"CreateSimpleAgentWithParams": CreateSimpleAgentWithParams,
		"EphemeralSimpleAgent":        EphemeralSimpleAgent,
		"HashString":                  HashString,
		"LegacyLoad":                  LegacyLoad,
		"LoadSimpleAgent":             LoadSimpleAgent,
		"NewSimpleAgent":              NewSimpleAgent,
		"RunAudit":                    RunAudit,
		"SignAgent":                   SignAgent,
		"SignAgreement":               SignAgreement,
		"SignString":                  SignString,
		"UpdateAgent":                 UpdateAgent,
		"UpdateDocument":              UpdateDocument,
		"VerifyAgent":                 VerifyAgent,
		"VerifyDocument":              VerifyDocument,
		"VerifyDocumentStandalone":    VerifyDocumentStandalone,
		"VerifyHumanApprovedDocument": VerifyHumanApprovedDocument,
		"VerifyResponse":              VerifyResponse,
		"VerifyResponseWithAgentID":   VerifyResponseWithAgentID,
		"VerifySignature":             VerifySignature,
		"VerifyString":                VerifyString,
	} {
		functions[name] = reflect.ValueOf(function)
	}
	// Every exported method, also ones that are added later.
	for _, value := range []interface{}{newEphemeralAgent(t, "ed25519"), agent} {
		receiver := reflect.ValueOf(value)
		for i := 0; i < receiver.NumMethod(); i++ {
			name := receiver.Type().Method(i).Name
			if name == "UnwrapSignedEventWithReplayStore" {
				continue // needs a replay store before it reads the text
			}
			functions[receiver.Type().Elem().Name()+"."+name] = receiver.Method(i)
		}
	}

	refused := 0
	for name, function := range functions {
		for i := 0; i < function.Type().NumIn(); i++ {
			arguments := make([]reflect.Value, function.Type().NumIn())
			for j := range arguments {
				arguments[j] = reflect.New(function.Type().In(j)).Elem()
			}
			if !setTextWithNulByte(arguments[i]) {
				continue
			}
			results := function.Call(arguments)
			err, _ := results[len(results)-1].Interface().(error)
			if !errors.Is(err, errNulByte) {
				t.Errorf("%s accepted a NUL byte in argument %d: %v", name, i+1, err)
			}
			refused++
		}
	}

	for i := 0; i < reflect.TypeOf(Config{}).NumField(); i++ {
		config := reflect.New(reflect.TypeOf(Config{})).Elem()
		if !setTextWithNulByte(config.Field(i)) {
			continue
		}
		if _, err := CreateConfig(config.Interface().(Config)); !errors.Is(err, errNulByte) {
			t.Errorf("CreateConfig accepted a NUL byte in %s: %v", config.Type().Field(i).Name, err)
		}
		refused++
	}
	t.Logf("checked %d text arguments", refused)
}

func TestSignedDocumentWithTextAfterNulByteIsNotValid(t *testing.T) {
	skipIfLibraryMissing(t)
	agent := newEphemeralAgent(t, "ed25519")
	// JSON escapes a NUL byte, so content may contain one.
	signed, err := agent.SignMessage(map[string]string{"text": textWithNulByte})
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	if result, err := agent.Verify(signed.Raw); err != nil || !result.Valid {
		t.Fatalf("Verify(document) = %+v, %v, want valid", result, err)
	}
	if result, err := agent.Verify(signed.Raw + "\x00tail"); result != nil || !errors.Is(err, errNulByte) {
		t.Fatalf("Verify(document with a tail) = %+v, %v, want %v", result, err, errNulByte)
	}
}
