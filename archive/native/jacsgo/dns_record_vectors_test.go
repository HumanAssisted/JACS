package jacs

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These tests check what the DNS helpers tell an owner to publish. The package has no
// record reader of its own, so buildDNSRecord and readDNSRecord are test code.
// dns_record_vectors.json, which JACS and haiai share, proves that they build and
// refuse what the native code does.

type dnsRecordVectors struct {
	Domain     string            `json:"domain"`
	RecordName string            `json:"record_name"`
	Valid      []dnsAgentVector  `json:"valid"`
	ValidSPKI  []dnsAgentVector  `json:"valid_spki"`
	Invalid    []dnsRecordVector `json:"invalid"`
	WrongKey   []dnsRecordVector `json:"valid_form_but_wrong_key"`
	Sets       []struct {
		dnsRecordVector
		Records []string `json:"records"`
		Matches bool     `json:"matches"`
	} `json:"record_sets"`
}

type dnsAgentVector struct {
	Algorithm       string `json:"algorithm"`
	AgentID         string `json:"agent_id"`
	PublicKey       []byte `json:"public_key_raw_base64"`
	PublicKeyPEM    string `json:"public_key_pem"`
	TXTValue        string `json:"txt_value"`
	TXTValueHex     string `json:"txt_value_hex"`
	TXTValueWithURI string `json:"txt_value_with_uri"`
	ZoneLine        string `json:"zone_line"`
}

type dnsRecordVector struct {
	Name     string `json:"name"`
	AgentID  string `json:"agent_id"`
	KeyFrom  string `json:"key_from"`
	TXTValue string `json:"txt_value"`
}

func loadDNSRecordVectors(t *testing.T) dnsRecordVectors {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "../../../tests/fixtures/dns_record_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors dnsRecordVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Valid) == 0 || len(vectors.ValidSPKI) == 0 || len(vectors.Invalid) == 0 || len(vectors.WrongKey) == 0 || len(vectors.Sets) == 0 {
		t.Fatal("the vector file has an empty list")
	}
	return vectors
}

func (v dnsRecordVectors) key(t *testing.T, algorithm string) []byte {
	t.Helper()
	for _, valid := range v.Valid {
		if valid.Algorithm == algorithm {
			return valid.PublicKey
		}
	}
	t.Fatalf("no %s key in the vectors", algorithm)
	return nil
}

func buildDNSRecord(agentID string, key []byte, encoding string) string {
	digest := sha256.Sum256(key)
	text := base64.StdEncoding.EncodeToString(digest[:])
	if encoding == "hex" {
		text = hex.EncodeToString(digest[:])
	}
	return "v=jacs; jacs_agent_id=" + agentID + "; alg=SHA-256; enc=" + encoding + "; jac_public_key_hash=" + text
}

// readDNSRecord returns the agent ID and key digest of a record. ok is false for a
// value that verifiers refuse.
func readDNSRecord(txt string) (agentID string, digest []byte, ok bool) {
	fields := map[string]string{}
	for _, part := range strings.Split(txt, ";") {
		name, value, _ := strings.Cut(part, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if _, duplicate := fields[name]; duplicate || value == "" {
			return "", nil, false
		}
		fields[name] = value
	}
	if fields["v"] != "jacs" || fields["alg"] != "SHA-256" || fields["jacs_agent_id"] == "" {
		return "", nil, false
	}
	if uri, present := fields["uri"]; present && !strings.HasPrefix(uri, "https://") {
		return "", nil, false
	}
	var err error
	switch fields["enc"] {
	case "base64":
		digest, err = base64.StdEncoding.DecodeString(fields["jac_public_key_hash"])
	case "hex":
		digest, err = hex.DecodeString(fields["jac_public_key_hash"])
	default:
		return "", nil, false
	}
	return fields["jacs_agent_id"], digest, err == nil && len(digest) == sha256.Size
}

// dnsRecordsMatch refuses the whole set for one broken record of this agent. Records of
// other agents do not count.
func dnsRecordsMatch(records []string, agentID string, key []byte) bool {
	expected := sha256.Sum256(key)
	found := false
	for _, record := range records {
		if !strings.HasPrefix(record, "v=jacs;") || !strings.Contains(record, agentID) {
			continue
		}
		_, digest, ok := readDNSRecord(record)
		if !ok {
			return false
		}
		found = found || bytes.Equal(digest, expected[:])
	}
	return found
}

func TestDNSRecordVectors(t *testing.T) {
	vectors := loadDNSRecordVectors(t)
	for _, valid := range append(vectors.Valid, vectors.ValidSPKI...) {
		if block, _ := pem.Decode([]byte(valid.PublicKeyPEM)); block == nil || !bytes.HasSuffix(block.Bytes, valid.PublicKey) {
			t.Errorf("%s: the PEM text holds another key", valid.Algorithm)
		}
		value := buildDNSRecord(valid.AgentID, valid.PublicKey, "base64")
		for _, pair := range [][2]string{
			{valid.TXTValue, value},
			{valid.TXTValueHex, buildDNSRecord(valid.AgentID, valid.PublicKey, "hex")},
			{valid.TXTValueWithURI, value + "; uri=https://" + vectors.Domain + "/.well-known/jacs-pubkey.json"},
			{valid.ZoneLine, vectors.RecordName + `. 3600 IN TXT "` + value + `"`},
		} {
			if pair[0] != pair[1] {
				t.Errorf("%s: vector %q, built %q", valid.Algorithm, pair[0], pair[1])
			}
		}
		for _, record := range []string{valid.TXTValue, valid.TXTValueHex, valid.TXTValueWithURI} {
			if !dnsRecordsMatch([]string{record}, valid.AgentID, valid.PublicKey) {
				t.Errorf("%s: refused %q", valid.Algorithm, record)
			}
		}
	}
	for _, invalid := range vectors.Invalid {
		if _, _, ok := readDNSRecord(invalid.TXTValue); ok {
			t.Errorf("%s: accepted %q", invalid.Name, invalid.TXTValue)
		}
	}
	for _, wrong := range vectors.WrongKey {
		if _, _, ok := readDNSRecord(wrong.TXTValue); !ok {
			t.Errorf("%s: the form is valid", wrong.Name)
		}
		if dnsRecordsMatch([]string{wrong.TXTValue}, wrong.AgentID, vectors.key(t, wrong.KeyFrom)) {
			t.Errorf("%s: matched", wrong.Name)
		}
	}
	for _, set := range vectors.Sets {
		if got := dnsRecordsMatch(set.Records, set.AgentID, vectors.key(t, set.KeyFrom)); got != set.Matches {
			t.Errorf("%s: matches = %v, want %v", set.Name, got, set.Matches)
		}
	}
}

// withinAMinute fails instead of hanging when a helper waits for its own lock.
func withinAMinute(t *testing.T, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("the helper did not return")
	}
}

func rawPublicKey(t *testing.T, publicKeyPEM string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(publicKeyPEM))
	// The Ed25519 agent of withLoadedAgent has a raw key of 32 bytes. It is the end of
	// the decoded text, with or without an algorithm header.
	if block == nil || len(block.Bytes) < 32 {
		t.Fatalf("not a PEM public key: %q", publicKeyPEM)
	}
	return block.Bytes[len(block.Bytes)-32:]
}

func TestGetDnsRecordIsTheRecordThatVerifiersAccept(t *testing.T) {
	vectors := loadDNSRecordVectors(t)
	withLoadedAgent(t, func(t *testing.T, info *AgentInfo) {
		publicKeyPEM, err := GetPublicKeyPEM()
		if err != nil {
			t.Fatal(err)
		}
		value := buildDNSRecord(info.AgentID, rawPublicKey(t, publicKeyPEM), "base64")
		// A TTL of zero means the default.
		for ttl, text := range map[uint32]string{0: "3600", 600: "600"} {
			record, err := GetDnsRecord(vectors.Domain, ttl)
			if err != nil {
				t.Fatal(err)
			}
			if want := vectors.RecordName + ". " + text + ` IN TXT "` + value + `"`; record != want {
				t.Errorf("GetDnsRecord(%d) = %q, want %q", ttl, record, want)
			}
		}
		for _, domain := range []string{"", "https://agent.example.com", "$(id)"} {
			if record, err := GetDnsRecord(domain, 0); err == nil || !strings.Contains(err.Error(), "bare DNS hostname") {
				t.Errorf("GetDnsRecord(%q) = %q, %v", domain, record, err)
			}
		}
		// The same record as the native instructions, which the Rust tests give to the resolver.
		setupJSON, err := globalAgent.GetSetupInstructions(vectors.Domain, 600)
		if err != nil {
			t.Fatal(err)
		}
		var setup map[string]interface{}
		if err := json.Unmarshal([]byte(setupJSON), &setup); err != nil {
			t.Fatal(err)
		}
		if setup["dns_record_value"] != value || setup["dns_owner"] != vectors.RecordName+"." {
			t.Errorf("setup instructions: %v %v", setup["dns_owner"], setup["dns_record_value"])
		}
	})
}

func TestCreateGivesTheRecordNameAndTheBareValue(t *testing.T) {
	vectors := loadDNSRecordVectors(t)
	withLoadedAgent(t, func(t *testing.T, _ *AgentInfo) {
		info, err := Create("go-dns-agent", &CreateAgentOptions{
			Password:      testPrivateKeyPassword,
			Algorithm:     "ring-Ed25519",
			DataDirectory: "dns_data",
			KeyDirectory:  "dns_keys",
			ConfigPath:    "dns.config.json",
			Domain:        vectors.Domain,
		})
		if err != nil {
			t.Fatal(err)
		}
		agentID, _, ok := readDNSRecord(info.DNSRecordValue)
		if !ok || agentID != info.AgentID || info.DNSRecordName != vectors.RecordName {
			t.Errorf("name %q, value %q", info.DNSRecordName, info.DNSRecordValue)
		}
		if want := info.DNSRecordName + `. 3600 IN TXT "` + info.DNSRecordValue + `"`; info.DNSRecord != want {
			t.Errorf("DNSRecord = %q, want %q", info.DNSRecord, want)
		}
	})
}

func TestGetWellKnownJsonIsTheDocumentThatVerifiersAccept(t *testing.T) {
	withLoadedAgent(t, func(t *testing.T, info *AgentInfo) {
		var document map[string]interface{}
		var err error
		withinAMinute(t, func() { document, err = GetWellKnownJson() })
		if err != nil {
			t.Fatal(err)
		}
		publicKeyPEM, err := GetPublicKeyPEM()
		if err != nil {
			t.Fatal(err)
		}
		signed, err := SignMessage(map[string]int{"n": 1})
		if err != nil {
			t.Fatal(err)
		}
		var envelope struct {
			Signature map[string]interface{} `json:"jacsSignature"`
		}
		if err := json.Unmarshal([]byte(signed.Raw), &envelope); err != nil {
			t.Fatal(err)
		}
		// What a resolver compares with the signature of a document.
		for field, signatureField := range map[string]string{
			"agentId":       "agentID",
			"agentVersion":  "agentVersion",
			"algorithm":     "signingAlgorithm",
			"publicKeyHash": "publicKeyHash",
		} {
			if want := envelope.Signature[signatureField]; want == nil || document[field] != want {
				t.Errorf("%s = %v, want %v", field, document[field], want)
			}
		}
		if document["agentId"] != info.AgentID || document["algorithm"] != "ring-Ed25519" {
			t.Errorf("wrong agent or algorithm: %v", document)
		}
		// What it compares with the DNS record.
		if document["publicKey"] != publicKeyPEM {
			t.Errorf("publicKey = %v, want %v", document["publicKey"], publicKeyPEM)
		}
		if timestamp, _ := document["timestamp"].(string); timestamp == "" {
			t.Error("timestamp is missing")
		}
	})
}
