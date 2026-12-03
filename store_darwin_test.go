//go:build darwin

package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func forget(t *testing.T, s *Store, app string) int {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := erase(ctx, masterItem(app))
	if errors.Is(err, ErrNotFound) {
		return 0
	}

	if err != nil {
		t.Error(err)
	}

	return 1
}

func loseSession(*Store) {}

func TestMain(m *testing.M) {
	code := m.Run()

	if os.Getenv("SECRET_TEST") != "" && os.Getenv(helperEnv) == "" {
		out, err := exec.Command("security", "dump-keychain").Output()
		if err != nil {
			fmt.Println("security dump-keychain:", err)
			code = 1
		}

		for _, mark := range []string{`="` + testService + `"`, `"acct"<blob>="Test`} {
			if n := strings.Count(string(out), mark); n != 0 {
				fmt.Printf("%d items left matching %s\n", n, mark)
				code = 1
			}
		}
	}

	os.Exit(code)
}

func TestSecurityTool(t *testing.T) {
	s, ctx := keyring(t)

	name := account(t)
	later(t, func(ctx context.Context) { s.Delete(ctx, testService, name) })
	defer forget(t, s, name)

	if err := s.Set(ctx, testService, name, []byte("for the tool")); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command("security", "find-generic-password", "-s", testService, "-a", name).CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte(`"acct"<blob>="`+name+`"`)) {
		t.Errorf("security does not find the item: %v: %s", err, out)
	}

	if _, err := s.Master(ctx, name); err != nil {
		t.Fatal(err)
	}

	out, err = exec.Command("security", "find-generic-password", "-a", name, "-D", masterKind).CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte(`0x00000007 <blob>="`+name+`"`)) || !bytes.Contains(out, []byte(`"svce"<blob>=<NULL>`)) {
		t.Errorf("security does not find the master secret: %v: %s", err, out)
	}

	if err := s.Delete(ctx, testService, name); err != nil {
		t.Fatal(err)
	}

	if err := exec.Command("security", "find-generic-password", "-s", testService, "-a", name).Run(); err == nil {
		t.Error("security still finds the deleted item")
	}
}

func TestManyStores(t *testing.T) {
	_, ctx := keyring(t)

	name := account(t)

	const n = 8

	done := make(chan error, n)

	for i := range n {
		s, _ := keyring(t)
		who := fmt.Sprintf("%s-%d", name, i)
		later(t, func(ctx context.Context) { s.Delete(ctx, testService, who) })

		go func() {
			for k := range 10 {
				want := []byte(fmt.Sprintf("%d-%d", i, k))

				if err := s.Set(ctx, testService, who, want); err != nil {
					done <- err

					return
				}

				if got, err := s.Get(ctx, testService, who); err != nil || !bytes.Equal(got, want) {
					done <- fmt.Errorf("%s: %q, %v", who, got, err)

					return
				}
			}

			done <- nil
		}()
	}

	for range n {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
