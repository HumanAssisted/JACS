package jacs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	copiedHandleHelperEnv    = "JACSGO_COPIED_HANDLE_HELPER"
	closeDuringCallHelperEnv = "JACSGO_CLOSE_DURING_CALL_HELPER"
)

// TestCopiedHandlesShareCloseState runs the unsafe copy/close sequence in a
// subprocess because the historical implementation copied a raw native
// handle and its mutex independently. Closing both copies could therefore
// double-free the Rust allocation and abort the entire Go test process.
func TestCopiedHandlesShareCloseState(t *testing.T) {
	skipIfLibraryMissing(t)

	for _, kind := range []string{"agent", "simple"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCopiedHandleHelper$")
			cmd.Env = append(os.Environ(), copiedHandleHelperEnv+"="+kind)
			output, err := cmd.CombinedOutput()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("copied %s handle subprocess exceeded 15-second deadlock deadline\n%s", kind, output)
			}
			if err != nil {
				t.Fatalf("copied %s handle subprocess failed: %v\n%s", kind, err, output)
			}
		})
	}
}

// TestCopiedHandleHelper is selected by TestCopiedHandlesShareCloseState in a
// subprocess. It intentionally copies each public wrapper by value, closes
// both copies concurrently, and verifies that either close invalidates both
// views without a crash, race, use-after-free, or double-free.
func TestCopiedHandleHelper(t *testing.T) {
	kind := os.Getenv(copiedHandleHelperEnv)
	if kind == "" {
		t.Skip("subprocess helper")
	}

	switch kind {
	case "agent":
		original, err := NewJacsAgent()
		if err != nil {
			t.Fatalf("NewJacsAgent: %v", err)
		}
		copied := *original
		closeCopiedAgentsConcurrently(original, &copied)
		if _, err := original.SignString("closed"); !errors.Is(err, errAgentClosed) {
			t.Fatalf("original SignString error = %v, want %v", err, errAgentClosed)
		}
		if _, err := copied.SignString("closed"); !errors.Is(err, errAgentClosed) {
			t.Fatalf("copied SignString error = %v, want %v", err, errAgentClosed)
		}
	case "simple":
		algo := "ed25519"
		original, _, err := EphemeralSimpleAgent(&algo)
		if err != nil {
			t.Fatalf("EphemeralSimpleAgent: %v", err)
		}
		copied := *original
		closeCopiedSimpleAgentsConcurrently(original, &copied)
		if _, err := original.GetAgentID(); !errors.Is(err, errSimpleAgentClosed) {
			t.Fatalf("original GetAgentID error = %v, want %v", err, errSimpleAgentClosed)
		}
		if _, err := copied.GetAgentID(); !errors.Is(err, errSimpleAgentClosed) {
			t.Fatalf("copied GetAgentID error = %v, want %v", err, errSimpleAgentClosed)
		}
	default:
		t.Fatalf("unknown helper kind %q", kind)
	}
}

func closeCopiedAgentsConcurrently(first, second *JacsAgent) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		first.Close()
	}()
	go func() {
		defer wg.Done()
		<-start
		second.Close()
	}()
	close(start)
	wg.Wait()
}

func closeCopiedSimpleAgentsConcurrently(first, second *JacsSimpleAgent) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		first.Close()
	}()
	go func() {
		defer wg.Done()
		<-start
		second.Close()
	}()
	close(start)
	wg.Wait()
}

// TestCloseRaceSimpleAgent exercises Close() concurrently with in-flight method
// calls on the same JacsSimpleAgent handle. Under -race, an unguarded Close()
// (freeing the handle while a method reads it) is a use-after-free / data race.
// With the RWMutex guard, Close() cannot free a handle a method is using and
// post-Close calls return a clean "is closed" error instead of crashing.
func TestCloseRaceSimpleAgent(t *testing.T) {
	skipIfLibraryMissing(t)
	algo := "ed25519"
	agent, _, err := EphemeralSimpleAgent(&algo)
	if err != nil {
		t.Fatalf("EphemeralSimpleAgent: %v", err)
	}

	var wg sync.WaitGroup
	const workers = 8
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				// Method calls may succeed or return "is closed" after Close;
				// neither may crash or race.
				_, _ = agent.GetAgentID()
				_ = agent.IsStrict()
				_, _ = agent.VerifySelf()
			}
		}()
	}

	// Close concurrently with the in-flight workers.
	closer := make(chan struct{})
	go func() {
		<-closer
		agent.Close()
	}()
	close(closer)

	wg.Wait()
	// Drain Close goroutine completion by closing again (idempotent under lock).
	agent.Close()

	// Post-close call must return an error, not crash.
	if _, err := agent.GetAgentID(); err == nil {
		t.Fatal("expected error after Close(), got nil")
	}
}

// TestCloseRaceJacsAgent does the same for the handle-based JacsAgent type.
func TestCloseRaceJacsAgent(t *testing.T) {
	skipIfLibraryMissing(t)
	agent, err := NewJacsAgent()
	if err != nil {
		t.Fatalf("NewJacsAgent: %v", err)
	}

	var wg sync.WaitGroup
	const workers = 8
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _ = agent.SignString("hello")
				_, _ = agent.GetJSON()
			}
		}()
	}

	closer := make(chan struct{})
	go func() {
		<-closer
		agent.Close()
	}()
	close(closer)

	wg.Wait()
	agent.Close()

	if _, err := agent.SignString("hello"); err == nil {
		t.Fatal("expected error after Close(), got nil")
	}
}

// callWithZeroArguments calls an exported method with the zero value of every
// parameter and returns its error, or nil for a method without one.
func callWithZeroArguments(method reflect.Value) error {
	arguments := make([]reflect.Value, method.Type().NumIn())
	for i := range arguments {
		arguments[i] = reflect.Zero(method.Type().In(i))
	}
	results := method.Call(arguments)
	err, _ := results[len(results)-1].Interface().(error)
	return err
}

// TestAgentMethodsHoldTheHandleLock covers every exported method, also ones
// that are added later. Close frees the native handle under the write lock, so
// each method has to take the read lock and check the handle before using it.
func TestAgentMethodsHoldTheHandleLock(t *testing.T) {
	skipIfLibraryMissing(t)
	simple := newEphemeralAgent(t, "ed25519")
	agent, err := NewJacsAgent()
	if err != nil {
		t.Fatalf("NewJacsAgent: %v", err)
	}
	defer agent.Close()

	for _, wrapper := range []struct {
		name   string
		value  reflect.Value
		mu     *sync.RWMutex
		close  func()
		closed error
	}{
		{"JacsSimpleAgent", reflect.ValueOf(simple), &simple.mu, simple.Close, errSimpleAgentClosed},
		{"JacsAgent", reflect.ValueOf(agent), &agent.mu, agent.Close, errAgentClosed},
	} {
		wrapper := wrapper
		t.Run(wrapper.name, func(t *testing.T) {
			methods := map[string]reflect.Value{}
			for i := 0; i < wrapper.value.NumMethod(); i++ {
				if name := wrapper.value.Type().Method(i).Name; name != "Close" {
					methods[name] = wrapper.value.Method(i)
				}
			}

			var writing atomic.Bool
			var wg sync.WaitGroup
			writing.Store(true)
			wrapper.mu.Lock()
			for name, method := range methods {
				wg.Add(1)
				go func(name string, method reflect.Value) {
					defer wg.Done()
					_ = callWithZeroArguments(method)
					if writing.Load() {
						t.Errorf("%s ran while the handle was locked for closing", name)
					}
				}(name, method)
			}
			time.Sleep(300 * time.Millisecond)
			writing.Store(false)
			wrapper.mu.Unlock()
			wg.Wait()

			wrapper.close()
			for name, method := range methods {
				outputs := method.Type().NumOut()
				if method.Type().Out(outputs-1).String() != "error" {
					continue
				}
				if err := callWithZeroArguments(method); !errors.Is(err, wrapper.closed) {
					t.Errorf("%s after Close() returned %v, want %v", name, err, wrapper.closed)
				}
			}
		})
	}
}

// TestCloseDuringSimpleAgentCalls closes agents while other goroutines sign
// and verify with them. A handle that is freed under a running native call
// ends the whole process, so the calls run in a subprocess.
func TestCloseDuringSimpleAgentCalls(t *testing.T) {
	skipIfLibraryMissing(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCloseDuringSimpleAgentCallsHelper$")
	cmd.Env = append(os.Environ(), closeDuringCallHelperEnv+"=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("process did not survive Close() during calls: %v\n%.4000s", err, output)
	}
}

func TestCloseDuringSimpleAgentCallsHelper(t *testing.T) {
	if os.Getenv(closeDuringCallHelperEnv) == "" {
		t.Skip("subprocess helper")
	}

	const workers = 8
	dir := t.TempDir()
	algo := "ed25519"
	for round := 0; round < 40; round++ {
		agent, _, err := EphemeralSimpleAgent(&algo)
		if err != nil {
			t.Fatalf("EphemeralSimpleAgent: %v", err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(workers)
		for worker := 0; worker < workers; worker++ {
			path := filepath.Join(dir, fmt.Sprintf("note-%d-%d.md", round, worker))
			if err := os.WriteFile(path, []byte("# note\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 4; i++ {
					for operation, err := range map[string]error{
						"SignText":     agent.SignText(path, &SignTextOpts{NoBackup: true}),
						"ExportW3cDid": second(agent.ExportW3cDid(strPtr(w3cOrigin))),
						"VerifyText":   second(agent.VerifyText(path, nil)),
					} {
						if err != nil && !errors.Is(err, errSimpleAgentClosed) {
							t.Errorf("%s returned %v", operation, err)
						}
					}
				}
			}()
		}
		close(start)
		time.Sleep(time.Duration(round*50) * time.Microsecond)
		agent.Close()
		wg.Wait()
	}
}

func second[T any](_ T, err error) error { return err }
