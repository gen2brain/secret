package secret

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func forget(t *testing.T, s *Store, app string) int {
	t.Helper()

	err := erase(prefixMaster + fold(app))
	if errors.Is(err, ErrNotFound) {
		return 0
	}

	if err != nil {
		t.Error(err)
	}

	return 1
}

func loseSession(*Store) {}

func count(filter string) int {
	var (
		n    uint32
		list uintptr
	)

	f, _ := syscall.UTF16PtrFromString(filter)

	if ok, _, _ := procEnumerate.Call(uintptr(unsafe.Pointer(f)), 0, uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&list))); ok == 0 {
		return 0
	}

	procFree.Call(list)

	return int(n)
}

func TestMain(m *testing.M) {
	code := m.Run()

	if os.Getenv("SECRET_TEST") != "" && os.Getenv(helperEnv) == "" {
		for _, filter := range []string{testService + "*", prefixChunk + "*", prefixMaster + "Test*"} {
			if n := count(filter); n != 0 {
				fmt.Printf("%d credentials left matching %s\n", n, filter)
				code = 1
			}
		}
	}

	os.Exit(code)
}

func parts(name string) int {
	names, _ := list(prefixChunk + name + ":")

	return len(names)
}

func TestLarge(t *testing.T) {
	s, ctx := keyring(t)

	who := account(t)
	defer s.Delete(ctx, testService, who)

	name, _ := target(testService, who)

	for _, size := range []int{credMaxBlob, credMaxBlob + 1, 3 * credMaxBlob, 3*credMaxBlob + 7, 100000, 10, 0, 2*credMaxBlob - 1, credMaxBlob - 1} {
		secret := make([]byte, size)
		rand.Read(secret)

		if err := s.Set(ctx, testService, who, secret); err != nil {
			t.Fatalf("Set %d bytes: %v", size, err)
		}

		got, err := s.Get(ctx, testService, who)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("Get %d bytes: %d bytes, %v", size, len(got), err)
		}

		want := 0
		if size > credMaxBlob {
			want = (size + credMaxBlob - 1) / credMaxBlob
		}

		if n := parts(name); n != want {
			t.Errorf("%d bytes: %d parts, want %d", size, n, want)
		}
	}

	if err := s.Set(ctx, testService, who, make([]byte, 5*credMaxBlob)); err != nil {
		t.Fatal(err)
	}

	if err := s.Delete(ctx, testService, who); err != nil {
		t.Fatal(err)
	}

	if n := parts(name); n != 0 {
		t.Errorf("%d parts left after Delete", n)
	}

	if _, err := s.Get(ctx, testService, who); !errors.Is(err, ErrNotFound) {
		t.Errorf("after Delete: %v", err)
	}
}

func TestLooksLikeHeader(t *testing.T) {
	s, ctx := keyring(t)

	who := account(t)
	defer s.Delete(ctx, testService, who)

	secret := append([]byte(chunkMagic), bytes.Repeat([]byte{1, 0, 0, 0}, (chunkHeader-len(chunkMagic))/4+1)...)[:chunkHeader]

	if _, split := chunks(secret); !split {
		t.Fatal("the test secret does not look like a header")
	}

	if err := s.Set(ctx, testService, who, secret); err != nil {
		t.Fatal(err)
	}

	if got, err := s.Get(ctx, testService, who); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("got %x, %v", got, err)
	}
}

func TestDamaged(t *testing.T) {
	s, ctx := keyring(t)

	who := account(t)
	defer s.Delete(ctx, testService, who)

	name, _ := target(testService, who)

	if err := s.Set(ctx, testService, who, make([]byte, 3*credMaxBlob)); err != nil {
		t.Fatal(err)
	}

	head, err := read(name)
	if err != nil {
		t.Fatal(err)
	}

	gen := generation(head)

	if err := write(chunk(name, gen, 1), who, []byte("changed")); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Get(ctx, testService, who); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("changed part: %v", err)
	}

	if err := erase(chunk(name, gen, 2)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Get(ctx, testService, who); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("missing part: %v", err)
	}
}

func TestTargets(t *testing.T) {
	s, ctx := keyring(t)

	pairs := [][2]string{{"a:b", "c"}, {"a", "b:c"}, {`a\`, ":b:c"}, {`a\:b`, "c"}, {"a", ""}, {"ünï", "çödé 🔑"}, {"a*", "b*c"}, {"Case", "Name"}, {"case", "name"}, {"\u212a", "x"}, {"K", "x"}, {"k", "x"}, {"\u017f", "x"}, {"s", "x"}, {"S", "x"}, {"\u0131", "x"}, {"i", "x"}, {"I", "x"}, {"\u0130", "x"}, {"σ", "ς"}, {"ς", "σ"}, {"Σ", "Σ"}, {"^a", "A"}, {"A", "^a"}, {"^{dc}", "x"}, {"Ü", "x"}, {"ü", "x"}, {"ß", "x"}, {"ẞ", "x"}, {"a", strings.Repeat("long", 300)}}

	names := map[string]bool{}

	for i, p := range pairs {
		name, err := target(p[0], p[1])
		if err != nil || names[name] || strings.HasPrefix(name, ":") {
			t.Fatalf("pair %d: target %q, %v", i, name, err)
		}

		names[name] = true

		svc := testService + "-" + p[0]
		defer s.Delete(ctx, svc, p[1])

		if err := s.Set(ctx, svc, p[1], []byte{byte(i)}); err != nil {
			t.Fatalf("pair %d: %v", i, err)
		}
	}

	for i, p := range pairs {
		if got, err := s.Get(ctx, testService+"-"+p[0], p[1]); err != nil || len(got) != 1 || got[0] != byte(i) {
			t.Errorf("pair %d: %x, %v", i, got, err)
		}
	}

	if _, err := target("a\x00b", "c"); err == nil {
		t.Error("NUL accepted")
	}
}

func TestCmdkey(t *testing.T) {
	s, ctx := keyring(t)

	who := account(t)
	defer s.Delete(ctx, testService, who)

	if err := s.Set(ctx, testService, who, []byte("seen by cmdkey")); err != nil {
		t.Fatal(err)
	}

	name, _ := target(testService, who)

	out, err := exec.Command("cmdkey", "/list:"+name).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Target: "+name) {
		t.Errorf("cmdkey: %v: %s", err, out)
	}
}

func TestOrphans(t *testing.T) {
	s, ctx := keyring(t)

	who := account(t)
	defer s.Delete(ctx, testService, who)

	name, _ := target(testService, who)
	longer, _ := target(testService, who+":0123456789abcdef")
	stray := chunk(name, "0123456789abcdef", 3)
	other := chunk(longer, "0123456789abcdef", 0)

	defer erase(other)

	for _, n := range []string{stray, other} {
		if err := write(n, who, []byte("orphan")); err != nil {
			t.Fatal(err)
		}
	}

	if err := s.Delete(ctx, testService, who); !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete with only a stray part: %v", err)
	}

	if _, err := read(stray); !errors.Is(err, ErrNotFound) {
		t.Errorf("the stray part survived Delete: %v", err)
	}

	for _, size := range []int{3 * credMaxBlob, 10} {
		if err := write(stray, who, []byte("orphan")); err != nil {
			t.Fatal(err)
		}

		if err := s.Set(ctx, testService, who, make([]byte, size)); err != nil {
			t.Fatal(err)
		}

		if _, err := read(stray); !errors.Is(err, ErrNotFound) {
			t.Errorf("the stray part survived Set of %d bytes: %v", size, err)
		}
	}

	if _, err := read(other); err != nil {
		t.Errorf("the part of another name is gone: %v", err)
	}
}

func TestLargeRace(t *testing.T) {
	s, ctx := keyring(t)
	other, _ := keyring(t)

	who := account(t)
	defer s.Delete(ctx, testService, who)

	name, _ := target(testService, who)
	values := [][]byte{bytes.Repeat([]byte{1}, 4*credMaxBlob), bytes.Repeat([]byte{2}, 3*credMaxBlob+5), []byte("small")}

	if err := s.Set(ctx, testService, who, values[0]); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 3)

	for i, st := range []*Store{s, other} {
		go func() {
			for k := range 15 {
				if err := st.Set(ctx, testService, who, values[(i+k)%len(values)]); err != nil {
					done <- err

					return
				}
			}

			done <- nil
		}()
	}

	reader, _ := keyring(t)

	go func() {
		for range 60 {
			got, err := reader.Get(ctx, testService, who)
			if err != nil {
				done <- err

				return
			}

			if !bytes.Equal(got, values[0]) && !bytes.Equal(got, values[1]) && !bytes.Equal(got, values[2]) {
				done <- fmt.Errorf("a mixed value of %d bytes", len(got))

				return
			}
		}

		done <- nil
	}()

	for range 3 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}

	got, err := s.Get(ctx, testService, who)
	if err != nil {
		t.Fatal(err)
	}

	want := 0
	if len(got) > credMaxBlob {
		want = (len(got) + credMaxBlob - 1) / credMaxBlob
	}

	if n := parts(name); n != want {
		t.Errorf("%d parts for %d bytes, want %d", n, len(got), want)
	}
}

func TestLongNames(t *testing.T) {
	s, ctx := keyring(t)

	who := account(t) + strings.Repeat("-long", 400)
	defer s.Delete(ctx, testService, who)
	defer forget(t, s, who)

	if err := s.Set(ctx, testService, who, make([]byte, 2*credMaxBlob)); err != nil {
		t.Fatal(err)
	}

	if got, err := s.Get(ctx, testService, who); err != nil || len(got) != 2*credMaxBlob {
		t.Errorf("Get: %d bytes, %v", len(got), err)
	}

	if v, err := s.Master(ctx, who); err != nil || len(v) != masterSize {
		t.Errorf("Master: %x, %v", v, err)
	}
}
