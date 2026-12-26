package jacs

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// unlockedKeyTestEnv loads one stored agent with both types.
func unlockedKeyTestEnv(t *testing.T) (*JacsAgent, *JacsSimpleAgent) {
	t.Helper()
	agent, _ := reencryptTestEnv(t)
	t.Setenv("JACS_KEYCHAIN_BACKEND", "disabled")
	for _, name := range []string{"JACS_PASSWORD_FILE", "JACS_KEEP_KEY_UNLOCKED"} {
		t.Setenv(name, "") // restores the old value at the end
		os.Unsetenv(name)
	}
	config := "jacs.config.json"
	simple, err := LoadSimpleAgent(&config, nil)
	if err != nil {
		t.Fatalf("LoadSimpleAgent failed: %v", err)
	}
	t.Cleanup(simple.Close)
	return agent, simple
}

func keyInMemory(t *testing.T, agent *JacsSimpleAgent) bool {
	t.Helper()
	var diagnostics struct {
		KeyInMemory *bool `json:"private_key_in_memory"`
	}
	err := json.Unmarshal([]byte(agent.Diagnostics()), &diagnostics)
	if err != nil || diagnostics.KeyInMemory == nil {
		t.Fatalf("no private_key_in_memory in %s", agent.Diagnostics())
	}
	return *diagnostics.KeyInMemory
}

func TestSimpleAgentKeepsItsKeyOnlyOnRequest(t *testing.T) {
	_, agent := unlockedKeyTestEnv(t)
	sign := func() {
		t.Helper()
		if _, err := agent.SignMessage(map[string]int{"n": 1}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want bool, when string) {
		t.Helper()
		if got := keyInMemory(t, agent); got != want {
			t.Fatalf("%s: key in memory is %v, want %v", when, got, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	sign()
	check(false, "default")
	must(agent.SetKeepKeyUnlocked(true))
	sign()
	check(true, "switched on")
	must(agent.ForgetUnlockedKey())
	check(false, "forgotten")
	sign()
	check(true, "signed again")
	must(agent.SetKeepKeyUnlocked(false))
	check(false, "switched off")
	sign()
	check(false, "signed while switched off")

	agent.Close()
	for _, err := range []error{agent.ForgetUnlockedKey(), agent.SetKeepKeyUnlocked(true)} {
		if !errors.Is(err, errSimpleAgentClosed) {
			t.Fatalf("closed agent: %v", err)
		}
	}
}

// fastest is the time of the fastest of a few signatures. With a kept key there
// is no key derivation, which takes most of the time of a signature.
func fastest(t *testing.T, sign func() error) time.Duration {
	t.Helper()
	best := time.Hour
	for i := 0; i < 5; i++ {
		start := time.Now()
		if err := sign(); err != nil {
			t.Fatal(err)
		}
		if spent := time.Since(start); spent < best {
			best = spent
		}
	}
	return best
}

func TestAgentAndPackageKeepTheKeyOnlyOnRequest(t *testing.T) {
	agent, _ := unlockedKeyTestEnv(t)
	config := "jacs.config.json"
	if err := Load(&config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		globalAgent.Close()
		globalAgent, agentInfo, globalKeepKey = nil, nil, nil
	})

	for _, call := range []struct {
		name   string
		sign   func() error
		keep   func(bool) error
		forget func() error
	}{
		{
			"JacsAgent",
			func() error { _, err := agent.SignString("text"); return err },
			agent.SetKeepKeyUnlocked,
			agent.ForgetUnlockedKey,
		},
		{
			"package",
			func() error { _, err := SignMessage("text"); return err },
			SetKeepKeyUnlocked,
			ForgetUnlockedKey,
		},
	} {
		byDefault := fastest(t, call.sign)
		if err := call.keep(true); err != nil {
			t.Fatal(err)
		}
		if call.name == "package" {
			// It also applies to an agent that is loaded later.
			if err := Load(&config); err != nil {
				t.Fatal(err)
			}
		}
		kept := fastest(t, call.sign)
		if kept*2 > byDefault {
			t.Errorf("%s: %v by default, %v with a kept key", call.name, byDefault, kept)
		}
		forgotten := fastest(t, func() error {
			if err := call.forget(); err != nil {
				return err
			}
			return call.sign()
		})
		if forgotten < kept*2 {
			t.Errorf("%s: %v with a kept key, %v with a forgotten key", call.name, kept, forgotten)
		}
		if err := call.keep(false); err != nil {
			t.Fatal(err)
		}
		if off := fastest(t, call.sign); off < kept*2 {
			t.Errorf("%s: %v with a kept key, %v switched off", call.name, kept, off)
		}
	}

	agent.Close()
	for _, err := range []error{agent.ForgetUnlockedKey(), agent.SetKeepKeyUnlocked(true)} {
		if !errors.Is(err, errAgentClosed) {
			t.Errorf("closed agent: %v", err)
		}
	}
}

func TestPackageHasNoKeyToKeepBeforeLoad(t *testing.T) {
	if globalAgent != nil {
		t.Skip("another test left an agent loaded")
	}
	for _, err := range []error{ForgetUnlockedKey(), SetKeepKeyUnlocked(true)} {
		if !errors.Is(err, ErrAgentNotLoaded) {
			t.Fatalf("no agent loaded: %v", err)
		}
	}
	if globalKeepKey != nil {
		t.Fatal("a failed call must not count for the next agent")
	}
}

// Also an agent that keeps its key needs the password for every signature.
func TestPasswordIsNeededForEverySignature(t *testing.T) {
	agent, simple := unlockedKeyTestEnv(t)
	if err := agent.SetKeepKeyUnlocked(true); err != nil {
		t.Fatal(err)
	}
	if err := simple.SetKeepKeyUnlocked(true); err != nil {
		t.Fatal(err)
	}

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
	newPassword := "An0ther!TestP@ss"
	if err := agent.ReencryptKey(password, newPassword); err != nil {
		t.Fatalf("ReencryptKey failed: %v", err)
	}
	// Re-encryption updates the in-memory encrypted key and clears the cached unlocked key:
	// signing with the old password must fail immediately, and the new password must work.
	if err := signString(); err == nil {
		t.Fatalf("SignString after ReencryptKey should reject the old password")
	}
	os.Setenv("JACS_PRIVATE_KEY_PASSWORD", newPassword)
	defer os.Setenv("JACS_PRIVATE_KEY_PASSWORD", password)
	if err := signString(); err != nil {
		t.Fatalf("SignString after ReencryptKey with new password: %v", err)
	}
}
