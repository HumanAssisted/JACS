package jacs

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func nativeFixturesRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(thisFile)
	candidates := []string{
		filepath.Clean(filepath.Join(dir, "..", "jacs", "tests", "fixtures")),
		filepath.Clean(filepath.Join(dir, "..", "archive", "native", "jacs", "tests", "fixtures")),
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	t.Skip("native fixtures directory not found")
	return ""
}

func TestCompositeVerifyRustCrossLanguageFixture(t *testing.T) {
	skipIfLibraryMissing(t)
	fixturesRoot := nativeFixturesRoot(t)
	crossDir := filepath.Join(fixturesRoot, "cross-language")

	signedBytes, err := os.ReadFile(filepath.Join(crossDir, "mldsa87_ecdsa_p384_sha512_signed.json"))
	if err != nil {
		t.Fatalf("read composite signed fixture: %v", err)
	}
	metaBytes, err := os.ReadFile(filepath.Join(crossDir, "mldsa87_ecdsa_p384_sha512_metadata.json"))
	if err != nil {
		t.Fatalf("read composite metadata fixture: %v", err)
	}
	rawKey, err := os.ReadFile(filepath.Join(crossDir, "mldsa87_ecdsa_p384_sha512_public_key.pem"))
	if err != nil {
		t.Fatalf("read composite public key fixture: %v", err)
	}
	if len(rawKey) != 2689 {
		t.Fatalf("composite public key length = %d; want 2689", len(rawKey))
	}

	var meta struct {
		Algorithm        string `json:"algorithm"`
		SigningAlgorithm string `json:"signing_algorithm"`
		AgentID          string `json:"agent_id"`
		PublicKeyHash    string `json:"public_key_hash"`
	}
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		t.Fatalf("unmarshal composite metadata: %v", err)
	}
	if meta.SigningAlgorithm != "mldsa87-ecdsa-p384-sha512" {
		t.Fatalf("signing_algorithm = %q; want mldsa87-ecdsa-p384-sha512", meta.SigningAlgorithm)
	}

	// Build isolated local key cache matching standalone verifier layout.
	cacheDir := t.TempDir()
	pkDir := filepath.Join(cacheDir, "public_keys")
	if err := os.MkdirAll(pkDir, 0o700); err != nil {
		t.Fatalf("mkdir public_keys: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkDir, meta.PublicKeyHash+".pem"), rawKey, 0o600); err != nil {
		t.Fatalf("write cached public key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkDir, meta.PublicKeyHash+".enc_type"), []byte(meta.SigningAlgorithm), 0o600); err != nil {
		t.Fatalf("write cached enc_type: %v", err)
	}

	t.Setenv("JACS_MAX_IAT_SKEW_SECONDS", "0")
	res, err := VerifyStandalone(string(signedBytes), &VerifyOptions{
		KeyResolution: "local",
		DataDirectory: cacheDir,
		KeyDirectory:  cacheDir,
	})
	if err != nil {
		t.Fatalf("VerifyStandalone failed: %v", err)
	}
	if !res.Valid {
		t.Fatalf("VerifyStandalone returned valid=false; errors=%v", res.Errors)
	}
	if res.SignerID != meta.AgentID {
		t.Fatalf("signer_id = %q; want %q", res.SignerID, meta.AgentID)
	}
}

func TestCompositeVerifyWasmCompatStoredFixtureAndTamperRejection(t *testing.T) {
	skipIfLibraryMissing(t)
	fixturesRoot := nativeFixturesRoot(t)
	compatDir := filepath.Join(fixturesRoot, "wasm_compat")

	pubBin, err := os.ReadFile(filepath.Join(compatDir, "mldsa87-ecdsa-p384-sha512.public.bin"))
	if err != nil {
		t.Fatalf("read composite public.bin: %v", err)
	}
	if len(pubBin) != 2689 {
		t.Fatalf("composite public.bin length = %d; want 2689", len(pubBin))
	}
	pubPem, err := os.ReadFile(filepath.Join(compatDir, "mldsa87-ecdsa-p384-sha512.public.pem"))
	if err != nil {
		t.Fatalf("read composite public.pem: %v", err)
	}
	if !strings.HasPrefix(string(pubPem), "-----BEGIN PUBLIC KEY-----\n") {
		t.Fatalf("composite public.pem missing SPKI PUBLIC KEY header")
	}
	docBytes, err := os.ReadFile(filepath.Join(compatDir, "mldsa87-ecdsa-p384-sha512.document.json"))
	if err != nil {
		t.Fatalf("read composite document.json: %v", err)
	}

	algo := "mldsa87-ecdsa-p384-sha512"
	verifier, _, err := EphemeralSimpleAgent(&algo)
	if err != nil {
		t.Fatalf("EphemeralSimpleAgent(%q): %v", algo, err)
	}
	defer verifier.Close()

	t.Setenv("JACS_MAX_IAT_SKEW_SECONDS", "0")
	pubB64 := base64.StdEncoding.EncodeToString(pubBin)
	ok, err := verifier.VerifyWithKey(string(docBytes), pubB64)
	if err != nil {
		t.Fatalf("VerifyWithKey failed: %v", err)
	}
	if !ok.Valid {
		t.Fatalf("stored composite document failed verification: %v", ok.Errors)
	}

	var tampered map[string]interface{}
	if err := json.Unmarshal(docBytes, &tampered); err != nil {
		t.Fatalf("unmarshal document.json: %v", err)
	}
	contentObj, okCast := tampered["content"].(map[string]interface{})
	if !okCast {
		t.Fatalf("expected content object in document.json")
	}
	contentObj["purpose"] = "tampered-go-composite"
	tamperedJSON, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("marshal tampered document: %v", err)
	}
	bad, err := verifier.VerifyWithKey(string(tamperedJSON), pubB64)
	if err == nil && bad.Valid {
		t.Fatalf("tampered composite document unexpectedly verified")
	}
}

func TestCompositeStoredKeysFixtureIntegrity(t *testing.T) {
	fixturesRoot := nativeFixturesRoot(t)
	keysDir := filepath.Join(fixturesRoot, "keys")

	enc, err := os.ReadFile(filepath.Join(keysDir, "jacs.private.composite.pem.enc"))
	if err != nil {
		t.Fatalf("read jacs.private.composite.pem.enc: %v", err)
	}
	if len(enc) <= 96 {
		t.Fatalf("encrypted composite key fixture too short: %d", len(enc))
	}
	if strings.Contains(string(enc), "BEGIN PRIVATE KEY") {
		t.Fatalf("encrypted composite key fixture must not contain plaintext PEM")
	}
	rawPub, err := os.ReadFile(filepath.Join(keysDir, "jacs.public.composite.pub"))
	if err != nil {
		t.Fatalf("read jacs.public.composite.pub: %v", err)
	}
	if len(rawPub) != 2689 {
		t.Fatalf("jacs.public.composite.pub length = %d; want 2689", len(rawPub))
	}
	pemPub, err := os.ReadFile(filepath.Join(keysDir, "test-composite-public.pem"))
	if err != nil {
		t.Fatalf("read test-composite-public.pem: %v", err)
	}
	if !strings.HasPrefix(string(pemPub), "-----BEGIN PUBLIC KEY-----\n") {
		t.Fatalf("test-composite-public.pem missing SPKI PUBLIC KEY header")
	}
}

func TestCompositeEphemeralSignVerifyAndInlineText(t *testing.T) {
	skipIfLibraryMissing(t)

	algo := "mldsa87-ecdsa-p384-sha512"
	agent, info, err := EphemeralSimpleAgent(&algo)
	if err != nil {
		t.Fatalf("EphemeralSimpleAgent(%q): %v", algo, err)
	}
	defer agent.Close()

	if info.Algorithm != algo {
		t.Fatalf("info.Algorithm = %q; want %q", info.Algorithm, algo)
	}
	pkB64, err := agent.GetPublicKeyBase64()
	if err != nil {
		t.Fatalf("GetPublicKeyBase64: %v", err)
	}
	pkBytes, err := base64.StdEncoding.DecodeString(pkB64)
	if err != nil {
		t.Fatalf("decode public key base64: %v", err)
	}
	if len(pkBytes) != 2689 {
		t.Fatalf("public key length = %d; want 2689", len(pkBytes))
	}
	pemText, err := agent.GetPublicKeyPEM()
	if err != nil {
		t.Fatalf("GetPublicKeyPEM: %v", err)
	}
	if !strings.HasPrefix(pemText, "-----BEGIN PUBLIC KEY-----\n") {
		t.Fatalf("unexpected SPKI PEM header: %q", pemText[:min(40, len(pemText))])
	}

	signed, err := agent.SignMessage(map[string]interface{}{
		"source":    "go",
		"algorithm": algo,
	})
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	verified, err := agent.VerifyWithKey(signed.Raw, pkB64)
	if err != nil {
		t.Fatalf("VerifyWithKey: %v", err)
	}
	if !verified.Valid {
		t.Fatalf("Go composite SignMessage/VerifyWithKey failed: %v", verified.Errors)
	}

	// Inline markdown sign & verify using Go composite agent.
	tmp := t.TempDir()
	docPath := filepath.Join(tmp, "go_composite.md")
	keyDir := filepath.Join(tmp, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("mkdir keyDir: %v", err)
	}
	if err := os.WriteFile(docPath, []byte("# Go Composite Inline\n\nBody.\n"), 0o600); err != nil {
		t.Fatalf("write markdown: %v", err)
	}
	agentID, err := agent.GetAgentID()
	if err != nil {
		t.Fatalf("GetAgentID: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, agentID+".public.pem"), []byte(pemText), 0o600); err != nil {
		t.Fatalf("write signer key: %v", err)
	}
	if err := agent.SignText(docPath, &SignTextOpts{NoBackup: true}); err != nil {
		t.Fatalf("SignText: %v", err)
	}
	inlineRes, err := agent.VerifyText(docPath, &VerifyTextOpts{KeyDir: keyDir})
	if err != nil {
		t.Fatalf("VerifyText: %v", err)
	}
	if inlineRes.Status != "signed" || len(inlineRes.Signatures) != 1 {
		t.Fatalf("unexpected inline verify result: %+v", inlineRes)
	}
	if inlineRes.Signatures[0].Status != "valid" || inlineRes.Signatures[0].Algorithm != algo {
		t.Fatalf("unexpected inline signature entry: %+v", inlineRes.Signatures[0])
	}
}
