//go:build unix

package dbus

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func bus(t *testing.T) *Conn {
	t.Helper()

	if os.Getenv("SECRET_TEST") == "" {
		t.Skip("set SECRET_TEST")
	}

	c, err := SessionBus(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { c.Close() })

	return c
}

func deadline(t *testing.T) context.Context {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	return ctx
}

func TestBus(t *testing.T) {
	c := bus(t)
	ctx := deadline(t)

	if !strings.HasPrefix(c.Name(), ":") {
		t.Fatalf("name %q", c.Name())
	}

	reply, err := c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "ListNames"})
	if err != nil {
		t.Fatal(err)
	}

	names, _ := first[[]any](reply)
	if !slices.Contains(names, any(c.Name())) || !slices.Contains(names, any(busName)) {
		t.Errorf("names %v", names)
	}

	reply, err = c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "GetId"})
	if err != nil {
		t.Fatal(err)
	}

	if id, _ := first[string](reply); len(id) != 32 {
		t.Errorf("id %q", id)
	}

	reply, err = c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "NameHasOwner", Signature: "s", Args: []any{c.Name()}})
	if err != nil {
		t.Fatal(err)
	}

	if has, ok := first[bool](reply); !ok || !has {
		t.Errorf("NameHasOwner %v", reply.Body)
	}

	var e *Error

	_, err = c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "NoSuchMethod"})
	if !errors.As(err, &e) || e.Name != unknownError || e.Error() == e.Name {
		t.Errorf("unknown method: %v", err)
	}

	_, err = c.Call(ctx, &Call{Destination: "no.such.name.anywhere", Path: "/", Interface: "a.b", Member: "C"})
	if !errors.As(err, &e) || e.Name != "org.freedesktop.DBus.Error.ServiceUnknown" {
		t.Errorf("unknown name: %v", err)
	}
}

func TestSignals(t *testing.T) {
	a, b := bus(t), bus(t)
	ctx := deadline(t)

	sub, err := a.Subscribe(ctx, Match{Sender: b.Name(), Path: "/test/Signals", Interface: "test.Signals"})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	other, err := a.Subscribe(ctx, Match{Sender: b.Name(), Interface: "test.Signals", Member: "Three"})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	for _, g := range golden {
		if err := b.Emit(&Call{Path: "/test/Signals", Interface: "test.Signals", Member: g.member, Signature: g.sig, Args: g.body}); err != nil {
			t.Fatal(err)
		}
	}

	for _, g := range golden {
		m, err := sub.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}

		if m.Member != g.member || m.Sender != b.Name() || m.Signature != g.sig || !reflect.DeepEqual(m.Body, g.body) {
			t.Errorf("%s: got %+v", g.member, m)
		}
	}

	if m, err := other.Next(ctx); err != nil || m.Member != "Three" {
		t.Errorf("second subscription: %+v, %v", m, err)
	}

	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()

	if _, err := sub.Next(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no more signals: %v", err)
	}
}

func TestFiles(t *testing.T) {
	a, b := bus(t), bus(t)
	ctx := deadline(t)

	sub, err := a.Subscribe(ctx, Match{Sender: b.Name(), Interface: "test.Files"})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	err = b.Emit(&Call{Path: "/test/Files", Interface: "test.Files", Member: "Pipe", Signature: "sh", Args: []any{"read end", UnixFD(0)}, Files: []*os.File{r}})
	r.Close()

	if err != nil {
		t.Fatal(err)
	}

	m, err := sub.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(m.FDs) != 1 || !reflect.DeepEqual(m.Body, []any{"read end", UnixFD(0)}) {
		t.Fatalf("got %+v", m)
	}

	got := os.NewFile(uintptr(m.FDs[0]), "received")
	defer got.Close()

	if flags, err := fdFlags(m.FDs[0]); err != nil || flags&syscall.FD_CLOEXEC == 0 {
		t.Errorf("received descriptor flags %#x, %v", flags, err)
	}

	if _, err := w.WriteString("through the bus"); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 32)

	n, err := got.Read(buf)
	if err != nil || string(buf[:n]) != "through the bus" {
		t.Errorf("read %q, %v", buf[:n], err)
	}
}

func TestPeerCall(t *testing.T) {
	a, b := bus(t), bus(t)
	ctx := deadline(t)

	var e *Error

	_, err := a.Call(ctx, &Call{Destination: b.Name(), Path: "/", Interface: "a.b", Member: "C", Signature: "s", Args: []any{"x"}})
	if !errors.As(err, &e) || e.Name != unknownError {
		t.Errorf("call to our own connection: %v", err)
	}

	b.Close()

	if _, err := b.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "GetId"}); !errors.Is(err, ErrClosed) {
		t.Errorf("call on a closed connection: %v", err)
	}
}

func TestBusctlSends(t *testing.T) {
	a := bus(t)
	ctx := deadline(t)

	if _, err := exec.LookPath("busctl"); err != nil {
		t.Skip("no busctl")
	}

	sub, err := a.Subscribe(ctx, Match{Path: "/test/Busctl", Interface: "test.Busctl"})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	args := strings.Fields(`--user emit /test/Busctl test.Busctl Two vasa{sv}(iay)a{ss}aai s inner 3 one two`)
	args = append(args, "")
	args = append(args, strings.Fields(`2 k1 u 7 k2 as 1 x 5 3 1 2 3 2 a b c d 2 2 1 2 0`)...)

	if out, err := exec.Command("busctl", args...).CombinedOutput(); err != nil {
		t.Fatalf("busctl: %v: %s", err, out)
	}

	m, err := sub.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(m.Body, golden[1].body) {
		t.Errorf("got %#v", m.Body)
	}
}

func TestBusctlReceives(t *testing.T) {
	b := bus(t)

	if _, err := exec.LookPath("busctl"); err != nil {
		t.Skip("no busctl")
	}

	monitor := exec.Command("busctl", "--user", "monitor", "--json=short", "--match", "type='signal',interface='test.Monitor'")

	out, err := monitor.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := monitor.Start(); err != nil {
		t.Fatal(err)
	}

	defer func() {
		monitor.Process.Kill()
		monitor.Wait()
	}()

	lines := make(chan map[string]any)

	go func() {
		defer close(lines)

		dec := json.NewDecoder(out)
		dec.UseNumber()

		for {
			var v map[string]any
			if dec.Decode(&v) != nil {
				return
			}

			lines <- v
		}
	}()

	g := golden[0]
	stop := time.After(10 * time.Second)

	for {
		if err := b.Emit(&Call{Path: "/test/Monitor", Interface: "test.Monitor", Member: g.member, Signature: g.sig, Args: g.body}); err != nil {
			t.Fatal(err)
		}

		select {
		case v, ok := <-lines:
			if !ok {
				t.Fatal("busctl monitor ended")
			}

			if v["member"] != g.member {
				continue
			}

			payload, _ := v["payload"].(map[string]any)

			want := []any{
				json.Number("200"), true, json.Number("-12345"), json.Number("54321"), json.Number("-1234567890"), json.Number("3456789012"),
				json.Number("-1234567890123456789"), json.Number("12345678901234567890"), json.Number("3.5"), "héllo", "/a/b_1", "a{sv}(ii)",
			}

			data, _ := payload["data"].([]any)
			if len(data) == len(want) {
				if n, ok := data[8].(json.Number); ok {
					if f, err := n.Float64(); err == nil && f == 3.5 {
						data[8] = want[8]
					}
				}
			}

			if payload["type"] != g.sig || !reflect.DeepEqual(data, want) {
				t.Errorf("busctl saw %v", payload)
			}

			return
		case <-time.After(200 * time.Millisecond):
		case <-stop:
			t.Fatal("busctl monitor saw nothing")
		}
	}
}

type fakeBus struct {
	address string
	conns   chan *Conn
}

func newFakeBus(t *testing.T, greet string, hello bool) *fakeBus {
	t.Helper()

	dir, err := os.MkdirTemp("", "dbus")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { os.RemoveAll(dir) })

	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: dir + "/bus", Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { l.Close() })

	b := &fakeBus{address: "unix:path=" + dir + "/bus", conns: make(chan *Conn, 4)}

	go func() {
		for {
			nc, err := l.AcceptUnix()
			if err != nil {
				return
			}

			go b.serve(nc, greet, hello)
		}
	}()

	return b
}

func (b *fakeBus) serve(nc *net.UnixConn, greet string, hello bool) {
	srv := &Conn{conn: nc, fds: true}

	if greet == "" {
		b.conns <- srv

		return
	}

	one := make([]byte, 1)
	if _, err := nc.Read(one); err != nil {
		return
	}

	for {
		line, err := srv.line()
		if err != nil {
			return
		}

		switch {
		case strings.HasPrefix(line, "AUTH"):
			nc.Write([]byte(greet + "\r\n"))
		case line == "NEGOTIATE_UNIX_FD":
			nc.Write([]byte("AGREE_UNIX_FD\r\n"))
		}

		if line == "BEGIN" {
			break
		}
	}

	if hello {
		m, err := srv.next()
		if err != nil || m.Member != "Hello" {
			return
		}

		srv.serial.Store(100)
		srv.send(&Message{Type: TypeReturn, ReplySerial: m.Serial, Signature: "s", Body: []any{":1.7"}}, nil)
	}

	b.conns <- srv
}

func fakePair(t *testing.T) (*Conn, *Conn) {
	t.Helper()

	b := newFakeBus(t, "OK 0123456789abcdef", true)

	c, err := Dial(deadline(t), b.address)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { c.Close() })

	if c.Name() != ":1.7" {
		t.Fatalf("name %q", c.Name())
	}

	return c, <-b.conns
}

func TestCallCancelled(t *testing.T) {
	c, srv := fakePair(t)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := c.Call(ctx, &Call{Destination: "a.b", Path: "/a", Interface: "a.b", Member: "Slow"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow call: %v", err)
	}

	slow, err := srv.next()
	if err != nil || slow.Member != "Slow" {
		t.Fatalf("server read %+v, %v", slow, err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if err := srv.send(&Message{Type: TypeReturn, ReplySerial: slow.Serial, Signature: "h", Body: []any{UnixFD(0)}}, []*os.File{w}); err != nil {
		t.Fatal(err)
	}

	w.Close()

	go func() {
		m, err := srv.next()
		if err == nil {
			srv.send(&Message{Type: TypeReturn, ReplySerial: m.Serial, Signature: "s", Body: []any{"fast"}}, nil)
		}
	}()

	reply, err := c.Call(deadline(t), &Call{Destination: "a.b", Path: "/a", Interface: "a.b", Member: "Fast"})
	if err != nil {
		t.Fatal(err)
	}

	if s, _ := first[string](reply); s != "fast" || len(reply.FDs) != 0 {
		t.Errorf("reply %+v", reply)
	}

	r.SetReadDeadline(time.Now().Add(5 * time.Second))

	if n, err := r.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("the descriptor of the late reply is still open: %d, %v", n, err)
	}

	c.mu.Lock()
	pending := len(c.calls)
	c.mu.Unlock()

	if pending != 0 {
		t.Errorf("%d calls still registered", pending)
	}
}

func TestConnectionLost(t *testing.T) {
	c, srv := fakePair(t)

	result := make(chan error, 1)

	go func() {
		_, err := c.Call(deadline(t), &Call{Destination: "a.b", Path: "/a", Interface: "a.b", Member: "Never"})
		result <- err
	}()

	if _, err := srv.next(); err != nil {
		t.Fatal(err)
	}

	srv.conn.Close()

	select {
	case err := <-result:
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("pending call: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pending call did not return")
	}

	if _, err := c.Call(deadline(t), &Call{Destination: "a.b", Path: "/a", Interface: "a.b", Member: "After"}); err == nil {
		t.Error("call on a lost connection succeeded")
	}

	if _, err := c.Subscribe(deadline(t), Match{Interface: "a.b"}); err == nil {
		t.Error("subscribe on a lost connection succeeded")
	}
}

func TestGarbage(t *testing.T) {
	c, srv := fakePair(t)

	result := make(chan error, 1)

	go func() {
		_, err := c.Call(deadline(t), &Call{Destination: "a.b", Path: "/a", Interface: "a.b", Member: "Never"})
		result <- err
	}()

	if _, err := srv.next(); err != nil {
		t.Fatal(err)
	}

	srv.conn.Write([]byte("this is not a D-Bus message at all, not even close"))

	select {
	case err := <-result:
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("pending call: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pending call did not return")
	}
}

func TestAuthRefused(t *testing.T) {
	b := newFakeBus(t, "REJECTED EXTERNAL", false)

	if _, err := Dial(deadline(t), b.address); err == nil || !strings.Contains(err.Error(), "REJECTED") {
		t.Errorf("dial: %v", err)
	}
}

func TestDialContext(t *testing.T) {
	silent := newFakeBus(t, "", false)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()

	if _, err := Dial(ctx, silent.address); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("silent server: %v", err)
	}

	if time.Since(start) > 3*time.Second {
		t.Errorf("dial took %v", time.Since(start))
	}

	mute := newFakeBus(t, "OK 0123456789abcdef", false)

	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if _, err := Dial(ctx, mute.address); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("server without Hello: %v", err)
	}

	if _, err := Dial(deadline(t), "unix:path=/nonexistent/secret-test/bus;tcp:host=localhost"); err == nil {
		t.Error("dial of nothing succeeded")
	}
}
