//go:build unix && !darwin

package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const testService = "secret-go-test"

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

	if s.b.(*service).key == nil {
		t.Error("the session is not encrypted")
	}

	roundTrip(t, s, ctx)
}

func TestStorePlain(t *testing.T) {
	forcePlain = true
	defer func() { forcePlain = false }()

	s, ctx := keyring(t)

	if s.b.(*service).key != nil {
		t.Fatal("the session is encrypted")
	}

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

func TestLostSession(t *testing.T) {
	s, ctx := keyring(t)
	svc := s.b.(*service)

	name := account(t)
	later(t, func(ctx context.Context) { s.Delete(ctx, testService, name) })

	if svc.sessionGone(ctx) {
		t.Error("the open session counts as gone")
	}

	svc.session = "/org/freedesktop/secrets/session/gone"

	if !svc.sessionGone(ctx) {
		t.Error("the missing session counts as open")
	}

	if err := s.Set(ctx, testService, name, []byte("after a lost session")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	if svc.session == "/org/freedesktop/secrets/session/gone" {
		t.Error("the session was not opened again")
	}

	svc.session = "/org/freedesktop/secrets/session/gone"

	if got, err := s.Get(ctx, testService, name); err != nil || string(got) != "after a lost session" {
		t.Errorf("Get: %q, %v", got, err)
	}
}

func TestManySessions(t *testing.T) {
	if os.Getenv("SECRET_TEST") == "" {
		t.Skip("set SECRET_TEST")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	name := account(t)

	last, _ := keyring(t)
	later(t, func(ctx context.Context) { last.Delete(ctx, testService, name) })

	one := func(i int) {
		s, err := Open(ctx)
		if err != nil {
			t.Fatalf("store %d: %v", i, err)
		}
		defer s.Close()

		if err := s.Set(ctx, testService, name, []byte{byte(i)}); err != nil {
			t.Fatalf("store %d: %v", i, err)
		}

		if got, err := s.Get(ctx, testService, name); err != nil || len(got) != 1 || got[0] != byte(i) {
			t.Fatalf("store %d: %x, %v", i, got, err)
		}
	}

	for i := range 600 {
		one(i)
	}
}

func TestSecretTool(t *testing.T) {
	s, ctx := keyring(t)

	if _, err := exec.LookPath("secret-tool"); err != nil {
		t.Skip("no secret-tool")
	}

	name := account(t)
	later(t, func(ctx context.Context) { s.Delete(ctx, testService, name) })

	if err := s.Set(ctx, testService, name, []byte("written by us")); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command("secret-tool", "lookup", "service", testService, "username", name).Output()
	if err != nil || string(out) != "written by us" {
		t.Errorf("secret-tool read %q, %v", out, err)
	}

	store := exec.Command("secret-tool", "store", "--label", "secret-go test", "service", testService, "username", name)
	store.Stdin = strings.NewReader("written by libsecret")

	if out, err := store.CombinedOutput(); err != nil {
		t.Fatalf("secret-tool store: %v: %s", err, out)
	}

	if got, err := s.Get(ctx, testService, name); err != nil || string(got) != "written by libsecret" {
		t.Errorf("we read %q, %v", got, err)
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
	svc := s.b.(*service)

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
					s.mu.Lock()
					svc.session = "/org/freedesktop/secrets/session/gone"
					s.mu.Unlock()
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

func TestPlainAfterEncrypted(t *testing.T) {
	s, ctx := keyring(t)
	svc := s.b.(*service)

	if svc.key == nil {
		t.Fatal("the first session is not encrypted")
	}

	forcePlain = true
	defer func() { forcePlain = false }()

	if err := svc.openSession(ctx); err != nil {
		t.Fatal(err)
	}

	if svc.key != nil {
		t.Fatal("the key of the old session is still set")
	}

	roundTrip(t, s, ctx)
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

func forget(t *testing.T, s *Store, app string) {
	t.Helper()

	svc := s.b.(*service)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	items, err := svc.find(ctx, map[string]string{attrMaster: app}, true)
	if errors.Is(err, ErrNotFound) {
		return
	}

	if err != nil {
		t.Error(err)
	}

	for _, item := range items {
		if err := svc.erase(ctx, item); err != nil {
			t.Error(err)
		}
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

	if items, err := s.b.(*service).find(ctx, map[string]string{attrMaster: app}, true); err != nil || len(items) != 1 {
		t.Errorf("%d items left, %v", len(items), err)
	}
}

func TestMasterPortal(t *testing.T) {
	forcePortal = true
	defer func() { forcePortal = false }()

	s, ctx := keyring(t)

	first, err := s.Master(ctx, "secret-go-test-portal")
	if errors.Is(err, ErrUnsupported) {
		t.Skip("no Secret portal")
	}

	if err != nil || len(first) != 32 {
		t.Fatalf("first: %x, %v", first, err)
	}

	if again, err := s.Master(ctx, "secret-go-test-portal"); err != nil || !bytes.Equal(again, first) {
		t.Errorf("second call: %x, %v", again, err)
	}

	if different, err := s.Master(ctx, "secret-go-test-portal-2"); err != nil || bytes.Equal(different, first) {
		t.Errorf("another name: %x, %v", different, err)
	}
}

func TestSnapGroup(t *testing.T) {
	for groups, want := range map[string]bool{
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.secret-test-a.secretcli-702399c7.scope\n": true,
		"12:pids:/snap.x.y\n1:name=systemd:/user.slice/snap.firefox.firefox.1234.scope\n":                          true,
		"3:freezer:/snap.core\n":                                       true,
		"0::/user.slice/user-1000.slice/session-2.scope\n":             false,
		"0::/user.slice/user-1000.slice/app-snap.thing.scope\n":        false,
		"5:pids:/system.slice/snap.lxd.daemon.service\n0::/init.scope": false,
		"": false,
	} {
		if got := snapGroup(groups); got != want {
			t.Errorf("%q: %v", groups, got)
		}
	}
}
