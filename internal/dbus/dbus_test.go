package dbus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var golden = []struct {
	file, member, sig string
	body              []any
}{
	{"one.bin", "One", "ybnqiuxtdsog", []any{
		uint8(200), true, int16(-12345), uint16(54321), int32(-1234567890), uint32(3456789012),
		int64(-1234567890123456789), uint64(12345678901234567890), 3.5, "héllo", ObjectPath("/a/b_1"), Signature("a{sv}(ii)"),
	}},
	{"two.bin", "Two", "vasa{sv}(iay)a{ss}aai", []any{
		Variant{"s", "inner"}, []any{"one", "two", ""},
		map[string]Variant{"k1": {"u", uint32(7)}, "k2": {"as", []any{"x"}}},
		Struct{int32(5), []byte{1, 2, 3}}, map[string]string{"a": "b", "c": "d"},
		[]any{[]any{int32(1), int32(2)}, []any{}},
	}},
	{"three.bin", "Three", "(ayta(ys)a{sv}d)", []any{Struct{
		[]byte{}, uint64(1), []any{Struct{uint8(1), "x"}, Struct{uint8(2), "yy"}},
		map[string]Variant{"k": {"a{sv}", map[string]Variant{"n": {"n", int16(-2)}}}}, 0.001,
	}}},
}

func TestGolden(t *testing.T) {
	for _, g := range golden {
		raw, err := os.ReadFile(filepath.Join("testdata", g.file))
		if err != nil {
			t.Fatal(err)
		}

		if n, err := messageSize(raw); err != nil || n != len(raw) {
			t.Fatalf("%s: size %d of %d, %v", g.file, n, len(raw), err)
		}

		m, err := unmarshal(raw, nil)
		if err != nil {
			t.Fatalf("%s: %v", g.file, err)
		}

		if m.Type != TypeSignal || m.Path != "/test/Golden" || m.Interface != "test.Golden" || m.Member != g.member ||
			m.Signature != g.sig || !strings.HasPrefix(m.Sender, ":") {
			t.Errorf("%s: header %+v", g.file, m)
		}

		if !reflect.DeepEqual(m.Body, g.body) {
			t.Errorf("%s: body\n got %#v\nwant %#v", g.file, m.Body, g.body)
		}

		var e encoder
		if err := e.values(g.sig, g.body); err != nil {
			t.Fatalf("%s: %v", g.file, err)
		}

		if want := raw[len(raw)-int(binary.LittleEndian.Uint32(raw[4:])):]; !bytes.Equal(e.buf, want) {
			t.Errorf("%s: encoded body\n got %x\nwant %x", g.file, e.buf, want)
		}

		out, err := m.marshal()
		if err != nil {
			t.Fatalf("%s: %v", g.file, err)
		}

		again, err := unmarshal(out, nil)
		if err != nil {
			t.Fatalf("%s: our message: %v", g.file, err)
		}

		m.Sender = ""
		if !reflect.DeepEqual(m, again) {
			t.Errorf("%s: round trip\n got %+v\nwant %+v", g.file, again, m)
		}
	}
}

func swap(t *testing.T, raw []byte, sig string) []byte {
	t.Helper()

	out := append([]byte{}, raw...)
	out[0] = 'B'

	le, be := binary.LittleEndian, binary.BigEndian
	be.PutUint32(out[4:], le.Uint32(raw[4:]))
	be.PutUint32(out[8:], le.Uint32(raw[8:]))

	pos := 12

	var walk func(sig string)

	pad := func(n int) {
		for pos%n != 0 {
			pos++
		}
	}
	fixed := func(n int) uint64 {
		pad(n)

		var v uint64

		switch n {
		case 2:
			v = uint64(le.Uint16(raw[pos:]))
			be.PutUint16(out[pos:], uint16(v))
		case 4:
			v = uint64(le.Uint32(raw[pos:]))
			be.PutUint32(out[pos:], uint32(v))
		case 8:
			v = le.Uint64(raw[pos:])
			be.PutUint64(out[pos:], v)
		}

		pos += n

		return v
	}
	signature := func() string {
		n := int(raw[pos])
		s := string(raw[pos+1 : pos+1+n])
		pos += n + 2

		return s
	}

	walk = func(sig string) {
		for sig != "" {
			typ, rest, err := nextType(sig)
			if err != nil {
				t.Fatal(err)
			}

			sig = rest

			switch typ[0] {
			case 'y':
				pos++
			case 'n', 'q':
				fixed(2)
			case 'b', 'i', 'u', 'h':
				fixed(4)
			case 'x', 't', 'd':
				fixed(8)
			case 's', 'o':
				pos += int(fixed(4)) + 1
			case 'g':
				signature()
			case 'v':
				walk(signature())
			case '(':
				pad(8)
				walk(typ[1 : len(typ)-1])
			case 'a':
				n := int(fixed(4))
				pad(alignment(typ[1]))

				for end := pos + n; pos < end; {
					if typ[1] == '{' {
						pad(8)
						walk(typ[2 : len(typ)-1])
					} else {
						walk(typ[1:])
					}
				}
			}
		}
	}

	walk("a(yv)")
	pad(8)
	walk(sig)

	return out
}

func TestBigEndian(t *testing.T) {
	for _, g := range golden {
		raw, err := os.ReadFile(filepath.Join("testdata", g.file))
		if err != nil {
			t.Fatal(err)
		}

		m, err := unmarshal(swap(t, raw, g.sig), nil)
		if err != nil {
			t.Fatalf("%s: %v", g.file, err)
		}

		if m.Member != g.member || !reflect.DeepEqual(m.Body, g.body) {
			t.Errorf("%s: big endian body %#v", g.file, m.Body)
		}
	}
}

func TestTruncated(t *testing.T) {
	for _, g := range golden {
		raw, err := os.ReadFile(filepath.Join("testdata", g.file))
		if err != nil {
			t.Fatal(err)
		}

		for n := range len(raw) {
			if _, err := unmarshal(raw[:n], nil); !errors.Is(err, ErrProtocol) {
				t.Fatalf("%s: %d of %d bytes: %v", g.file, n, len(raw), err)
			}
		}

		for i := range raw {
			bad := append([]byte{}, raw...)
			bad[i] ^= 0xff

			m, err := unmarshal(bad, nil)
			if err != nil && !errors.Is(err, ErrProtocol) {
				t.Fatalf("%s: byte %d: %v", g.file, i, err)
			}

			if err == nil {
				if _, err := m.marshal(); err != nil {
					t.Fatalf("%s: byte %d decoded to a message we cannot encode: %v", g.file, i, err)
				}
			}
		}
	}
}

func message(t *testing.T, sig string, body ...any) []byte {
	t.Helper()

	m := &Message{Type: TypeSignal, Serial: 1, Path: "/a", Interface: "a.b", Member: "C", Signature: sig, Body: body}

	raw, err := m.marshal()
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

func TestRejected(t *testing.T) {
	bodyAt := func(raw []byte) int { return len(raw) - int(binary.LittleEndian.Uint32(raw[4:])) }

	cases := map[string]func() []byte{
		"boolean 2": func() []byte {
			raw := message(t, "b", true)
			raw[bodyAt(raw)] = 2

			return raw
		},
		"padding": func() []byte {
			raw := message(t, "yu", uint8(1), uint32(2))
			raw[bodyAt(raw)+1] = 1

			return raw
		},
		"string terminator": func() []byte {
			raw := message(t, "s", "abc")
			raw[len(raw)-1] = 'x'

			return raw
		},
		"string with NUL": func() []byte {
			raw := message(t, "s", "abc")
			raw[len(raw)-3] = 0

			return raw
		},
		"invalid UTF-8": func() []byte {
			raw := message(t, "s", "abc")
			raw[len(raw)-3] = 0xff

			return raw
		},
		"object path": func() []byte {
			raw := message(t, "o", ObjectPath("/a/b"))
			raw[len(raw)-2] = '/'

			return raw
		},
		"array length": func() []byte {
			raw := message(t, "au", []any{uint32(1), uint32(2)})
			binary.LittleEndian.PutUint32(raw[bodyAt(raw):], 6)

			return raw
		},
		"array past the end": func() []byte {
			raw := message(t, "ay", []byte{1, 2, 3})
			binary.LittleEndian.PutUint32(raw[bodyAt(raw):], 1<<20)

			return raw
		},
		"variant signature": func() []byte {
			raw := message(t, "v", Variant{"u", uint32(1)})
			raw[bodyAt(raw)+1] = 'z'

			return raw
		},
		"file descriptor without one": func() []byte { return message(t, "h", UnixFD(0)) },
		"trailing body": func() []byte {
			raw := message(t, "u", uint32(1))
			raw = append(raw, 0, 0, 0, 0)
			binary.LittleEndian.PutUint32(raw[4:], 8)

			return raw
		},
		"version": func() []byte {
			raw := message(t, "")
			raw[3] = 2

			return raw
		},
		"serial 0": func() []byte {
			raw := message(t, "")
			binary.LittleEndian.PutUint32(raw[8:], 0)

			return raw
		},
		"byte order": func() []byte {
			raw := message(t, "")
			raw[0] = 'x'

			return raw
		},
	}

	for name, build := range cases {
		if _, err := unmarshal(build(), nil); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, m := range []*Message{
		{Type: TypeSignal, Serial: 1, Path: "/a", Member: "C"},
		{Type: TypeCall, Serial: 1, Member: "C"},
		{Type: TypeReturn, Serial: 1},
		{Type: TypeError, Serial: 1, ReplySerial: 2},
	} {
		raw, err := m.marshal()
		if err != nil {
			t.Fatal(err)
		}

		if _, err := unmarshal(raw, nil); !errors.Is(err, ErrProtocol) {
			t.Errorf("type %d without its fields: %v", m.Type, err)
		}
	}
}

func TestEncodeRejects(t *testing.T) {
	deep := strings.Repeat("a", 33) + "y"

	for name, c := range map[string]struct {
		sig  string
		body []any
	}{
		"wrong type":         {"u", []any{int32(1)}},
		"missing value":      {"uu", []any{uint32(1)}},
		"extra value":        {"u", []any{uint32(1), uint32(2)}},
		"object path":        {"o", []any{ObjectPath("a/b")}},
		"string with NUL":    {"s", []any{"a\x00b"}},
		"invalid UTF-8":      {"s", []any{"\xff"}},
		"variant signature":  {"v", []any{Variant{"uu", uint32(1)}}},
		"variant value":      {"v", []any{Variant{"u", "x"}}},
		"struct size":        {"(uu)", []any{Struct{uint32(1)}}},
		"dict for an array":  {"as", []any{map[string]string{"a": "b"}}},
		"array for a dict":   {"a{ss}", []any{[]any{"a"}}},
		"dict key":           {"a{vs}", []any{map[any]any{}}},
		"unknown type":       {"z", []any{1}},
		"unclosed struct":    {"(u", []any{Struct{uint32(1)}}},
		"empty struct":       {"()", []any{Struct{}}},
		"too deep":           {deep, []any{[]any{}}},
		"signature too long": {"g", []any{Signature(strings.Repeat("y", 256))}},
	} {
		m := &Message{Type: TypeSignal, Serial: 1, Path: "/a", Interface: "a.b", Member: "C", Signature: c.sig, Body: c.body}
		if _, err := m.marshal(); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
}

func TestPaths(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/a": true, "/a/b_1/C": true, "": false, "a": false, "/a/": false, "//": false, "/a//b": false, "/a-b": false, "/a.b": false,
	} {
		if validPath(p) != want {
			t.Errorf("path %q: valid %v", p, !want)
		}
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, g := range golden {
		raw, err := os.ReadFile(filepath.Join("testdata", g.file))
		if err != nil {
			f.Fatal(err)
		}

		f.Add(raw)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) >= headerSize {
			_, _ = messageSize(raw)
		}

		m, err := unmarshal(raw, nil)
		if err != nil {
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("error %v", err)
			}

			return
		}

		out, err := m.marshal()
		if err != nil {
			t.Fatalf("decoded but not encodable: %v", err)
		}

		again, err := unmarshal(out, nil)
		if err != nil {
			t.Fatalf("our encoding: %v", err)
		}

		twice, err := again.marshal()
		if err != nil || !bytes.Equal(out, twice) {
			t.Fatalf("round trip: %v\n got %x\nwant %x", err, twice, out)
		}
	})
}
