//go:build unix && !darwin

package secret

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestStorePlain(t *testing.T) {
	forcePlain = true
	defer func() { forcePlain = false }()

	s, ctx := keyring(t)

	if s.b.(*service).key != nil {
		t.Fatal("the session is encrypted")
	}

	roundTrip(t, s, ctx)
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

func TestEncrypted(t *testing.T) {
	s, _ := keyring(t)

	if s.b.(*service).key == nil {
		t.Error("the session is not encrypted")
	}
}

func forget(t *testing.T, s *Store, app string) int {
	t.Helper()

	svc := s.b.(*service)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	items, err := svc.find(ctx, map[string]string{attrMaster: app}, true)
	if errors.Is(err, ErrNotFound) {
		return 0
	}

	if err != nil {
		t.Error(err)
	}

	for _, item := range items {
		if err := svc.erase(ctx, item); err != nil {
			t.Error(err)
		}
	}

	return len(items)
}

func loseSession(s *Store) {
	s.mu.Lock()
	s.b.(*service).session = "/org/freedesktop/secrets/session/gone"
	s.mu.Unlock()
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
