package jacs

import (
	"os"
	"strings"
	"testing"
)

// An agent keeps its key unlocked after the first signature, but the password
// is needed for every signature.
func TestPasswordIsNeededForEverySignature(t *testing.T) {
	agent, _ := reencryptTestEnv(t)
	t.Setenv("JACS_KEYCHAIN_BACKEND", "disabled")
	t.Setenv("JACS_PASSWORD_FILE", "")
	os.Unsetenv("JACS_PASSWORD_FILE")

	config := "jacs.config.json"
	simple, err := LoadSimpleAgent(&config, nil)
	if err != nil {
		t.Fatalf("LoadSimpleAgent failed: %v", err)
	}
	defer simple.Close()

	signString := func() error { _, err := agent.SignString("text"); return err }
	signMessage := func() error { _, err := simple.SignMessage(map[string]int{"n": 1}); return err }
	password := os.Getenv("JACS_PRIVATE_KEY_PASSWORD")
	for _, call := range []struct {
		name, message string
		sign          func() error
	}{
		{"JacsAgent.SignString", "failed to sign string", signString},
		{"JacsSimpleAgent.SignMessage", "could not decrypt private key", signMessage},
	} {
		for _, wrong := range []string{"Wr0ng!TestP@ss", ""} {
			if err := call.sign(); err != nil {
				t.Fatalf("%s: %v", call.name, err)
			}
			os.Setenv("JACS_PRIVATE_KEY_PASSWORD", wrong)
			if wrong == "" {
				os.Unsetenv("JACS_PRIVATE_KEY_PASSWORD")
			}
			err := call.sign()
			os.Setenv("JACS_PRIVATE_KEY_PASSWORD", password)
			if err == nil || !strings.Contains(err.Error(), call.message) {
				t.Fatalf("%s with the password %q: %v", call.name, wrong, err)
			}
		}
	}
	if err := agent.ReencryptKey(password, "An0ther!TestP@ss"); err != nil {
		t.Fatalf("ReencryptKey failed: %v", err)
	}
	// As before: a loaded agent goes on with what it loaded.
	if err := signString(); err != nil {
		t.Fatalf("SignString after ReencryptKey: %v", err)
	}
}
