package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	testService = "secret-go-test"
	helperEnv   = "SECRET_TEST_HELPER_APP"
)

func keyring(t *testing.T) (*Store, context.Context) {
	t.Helper()

	if os.Getenv("SECRET_TEST") == "" {
		t.Skip("set SECRET_TEST")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	s, err := Open(ctx)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { s.Close() })

	return s, ctx
}

func later(t *testing.T, f func(ctx context.Context)) {
	t.Helper()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		f(ctx)
	})
}

func account(t *testing.T) string {
	return fmt.Sprintf("%s-%d", t.Name(), os.Getpid())
}

func roundTrip(t *testing.T, s *Store, ctx context.Context) {
	t.Helper()

	name := account(t)
	defer func() {
		bye, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		s.Delete(bye, testService, name)
	}()

	if _, err := s.Get(ctx, testService, name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before Set: %v", err)
	}

	if err := s.Delete(ctx, testService, name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete before Set: %v", err)
	}

	random := make([]byte, 4096)
	rand.Read(random)

	for _, secret := range [][]byte{[]byte("first"), []byte("second, longer than one block of sixteen"), {}, {0, 1, 2, 0xff, 0xfe}, random} {
		if err := s.Set(ctx, testService, name, secret); err != nil {
			t.Fatalf("Set %d bytes: %v", len(secret), err)
		}

		got, err := s.Get(ctx, testService, name)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("Get %d bytes: %x, %v", len(secret), got, err)
		}
	}

	if _, err := s.Get(ctx, testService, strings.ToLower(name)); !errors.Is(err, ErrNotFound) {
		t.Errorf("the account in lower case: %v", err)
	}

	if _, err := s.Get(ctx, strings.ToUpper(testService), name); !errors.Is(err, ErrNotFound) {
		t.Errorf("the service in upper case: %v", err)
	}

	if _, err := s.Get(ctx, testService, name+"-other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("another account: %v", err)
	}

	if err := s.Delete(ctx, testService, name); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Get(ctx, testService, name); !errors.Is(err, ErrNotFound) {
		t.Errorf("after Delete: %v", err)
	}
}

func TestStore(t *testing.T) {
	s, ctx := keyring(t)

	roundTrip(t, s, ctx)
}

func TestTwoStores(t *testing.T) {
	a, ctx := keyring(t)
	b, _ := keyring(t)

	name := account(t)
	later(t, func(ctx context.Context) { b.Delete(ctx, testService, name) })

	if err := a.Set(ctx, testService, name, []byte("shared")); err != nil {
		t.Fatal(err)
	}

	if got, err := b.Get(ctx, testService, name); err != nil || string(got) != "shared" {
		t.Errorf("second store: %q, %v", got, err)
	}

	if err := b.Delete(ctx, testService, name); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Get(ctx, testService, name); !errors.Is(err, ErrNotFound) {
		t.Errorf("first store after the second deleted: %v", err)
	}
}

func TestClosed(t *testing.T) {
	s, ctx := keyring(t)

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if err := s.Set(ctx, testService, "closed", []byte("x")); !errors.Is(err, ErrClosed) {
		t.Errorf("Set: %v", err)
	}

	if _, err := s.Get(ctx, testService, "closed"); !errors.Is(err, ErrClosed) {
		t.Errorf("Get: %v", err)
	}

	if _, err := s.Master(ctx, "closed"); !errors.Is(err, ErrClosed) {
		t.Errorf("Master: %v", err)
	}

	if err := s.Close(); !errors.Is(err, ErrClosed) {
		t.Errorf("second Close: %v", err)
	}
}

func TestConcurrent(t *testing.T) {
	s, ctx := keyring(t)

	name := account(t)
	later(t, func(ctx context.Context) {
		for i := range 8 {
			s.Delete(ctx, testService, fmt.Sprintf("%s-%d", name, i))
		}
	})

	done := make(chan error, 8)

	for i := range 8 {
		go func() {
			who := fmt.Sprintf("%s-%d", name, i)

			for k := range 20 {
				want := []byte(fmt.Sprintf("%d-%d", i, k))

				if err := s.Set(ctx, testService, who, want); err != nil {
					done <- err

					return
				}

				if got, err := s.Get(ctx, testService, who); err != nil || !bytes.Equal(got, want) {
					done <- fmt.Errorf("%s: %q, %v", who, got, err)

					return
				}

				if k == 10 {
					loseSession(s)
				}
			}

			done <- nil
		}()
	}

	for range 8 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestInvalidNames(t *testing.T) {
	s, ctx := keyring(t)

	if err := s.Set(ctx, "", "a", []byte("x")); err == nil {
		t.Error("empty service accepted")
	}

	if _, err := s.Get(ctx, "a\xff", "a"); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
}

func TestMaster(t *testing.T) {
	s, ctx := keyring(t)
	other, _ := keyring(t)

	app := account(t)
	defer forget(t, s, app)
	defer forget(t, s, app+"-other")

	first, err := s.Master(ctx, app)
	if err != nil || len(first) != 32 {
		t.Fatalf("first: %x, %v", first, err)
	}

	if again, err := s.Master(ctx, app); err != nil || !bytes.Equal(again, first) {
		t.Errorf("second call: %x, %v", again, err)
	}

	if again, err := other.Master(ctx, app); err != nil || !bytes.Equal(again, first) {
		t.Errorf("second store: %x, %v", again, err)
	}

	if different, err := s.Master(ctx, app+"-other"); err != nil || len(different) != 32 || bytes.Equal(different, first) {
		t.Errorf("another application: %x, %v", different, err)
	}

	defer forget(t, s, strings.ToLower(app))

	if lower, err := s.Master(ctx, strings.ToLower(app)); err != nil || len(lower) != 32 || bytes.Equal(lower, first) {
		t.Errorf("the name in lower case: %x, %v", lower, err)
	}

	if _, err := s.Get(ctx, app, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("the master secret is visible to Get: %v", err)
	}

	if _, err := s.Master(ctx, ""); err == nil {
		t.Error("empty application name accepted")
	}
}

func TestMasterRace(t *testing.T) {
	s, ctx := keyring(t)

	app := account(t)
	defer forget(t, s, app)

	const n = 12

	stores := make([]*Store, n)
	for i := range stores {
		stores[i], _ = keyring(t)
	}

	results := make(chan []byte, n)
	start := make(chan struct{})

	for _, st := range stores {
		go func() {
			<-start

			v, err := st.Master(ctx, app)
			if err != nil {
				t.Error(err)
			}

			results <- v
		}()
	}

	close(start)

	first := <-results
	for range n - 1 {
		if v := <-results; !bytes.Equal(v, first) {
			t.Errorf("two callers got %x and %x", first, v)
		}
	}

	if settled, err := s.Master(ctx, app); err != nil || !bytes.Equal(settled, first) {
		t.Errorf("afterwards: %x, %v", settled, err)
	}

	if n := forget(t, s, app); n != 1 {
		t.Errorf("%d items left", n)
	}
}

func TestHelperMaster(t *testing.T) {
	app := os.Getenv(helperEnv)
	if app == "" {
		t.Skip("helper of TestMasterProcesses")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	s, err := Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	v, err := s.Master(ctx, app)
	if err != nil {
		t.Fatal(err)
	}

	fmt.Printf("master=%s\n", hex.EncodeToString(v))
}

func TestMasterProcesses(t *testing.T) {
	s, ctx := keyring(t)

	app := account(t)
	defer forget(t, s, app)

	const n = 8

	results := make(chan string, n)

	for range n {
		go func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperMaster$", "-test.v")
			cmd.Env = append(os.Environ(), helperEnv+"="+app)

			out, err := cmd.CombinedOutput()
			if err != nil {
				results <- fmt.Sprintf("error: %v: %s", err, out)

				return
			}

			_, rest, _ := strings.Cut(string(out), "master=")
			value, _, _ := strings.Cut(rest, "\n")
			results <- strings.TrimSpace(value)
		}()
	}

	first := <-results
	if len(first) != 64 {
		t.Fatalf("first process: %s", first)
	}

	for range n - 1 {
		if v := <-results; v != first {
			t.Errorf("two processes got %s and %s", first, v)
		}
	}

	if settled, err := s.Master(ctx, app); err != nil || hex.EncodeToString(settled) != first {
		t.Errorf("afterwards: %x, %v", settled, err)
	}

	if n := forget(t, s, app); n != 1 {
		t.Errorf("%d items left", n)
	}
}
