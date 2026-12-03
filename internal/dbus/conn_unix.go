//go:build unix

package dbus

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	busName      = "org.freedesktop.DBus"
	busPath      = "/org/freedesktop/DBus"
	maxAuthLine  = 16 << 10
	unknownError = "org.freedesktop.DBus.Error.UnknownMethod"
)

// Conn is a connection to a message bus.
type Conn struct {
	conn *net.UnixConn
	name string
	fds  bool

	wmu    sync.Mutex
	serial atomic.Uint32

	mu    sync.Mutex
	calls map[uint32]chan *Message
	subs  map[*Subscription]struct{}
	err   error
	done  chan struct{}

	buf    []byte
	queued []int
}

// Call describes a method call.
type Call struct {
	Destination string
	Path        ObjectPath
	Interface   string
	Member      string
	Signature   string
	Args        []any
	// Files are sent with the call, a UnixFD argument is an index into them.
	Files []*os.File
}

// Match selects signals, empty fields match anything.
type Match struct {
	Sender    string
	Path      ObjectPath
	Interface string
	Member    string
}

// Subscription receives the signals of a Match.
type Subscription struct {
	c     *Conn
	match Match
	rule  string

	mu     sync.Mutex
	queue  []*Message
	ready  chan struct{}
	closed bool
}

// SessionBus connects to the session bus of the user.
func SessionBus(ctx context.Context) (*Conn, error) {
	addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if addr == "" {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if dir == "" {
			return nil, errors.New("dbus: no session bus address")
		}

		addr = "unix:path=" + dir + "/bus"
	}

	return Dial(ctx, addr)
}

// Dial connects to the first reachable server of a D-Bus address.
func Dial(ctx context.Context, address string) (*Conn, error) {
	var failed error

	for _, entry := range strings.Split(address, ";") {
		path, err := socketPath(entry)
		if err != nil {
			failed = errors.Join(failed, err)

			continue
		}

		c, err := dial(ctx, path)
		if err == nil {
			return c, nil
		}

		failed = errors.Join(failed, err)
	}

	if failed == nil {
		failed = errors.New("dbus: empty address")
	}

	return nil, failed
}

func socketPath(entry string) (string, error) {
	transport, rest, ok := strings.Cut(entry, ":")
	if !ok || transport != "unix" {
		return "", fmt.Errorf("dbus: unsupported address %q", entry)
	}

	for _, pair := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(pair, "=")

		v, err := url.PathUnescape(v)
		if err != nil {
			return "", fmt.Errorf("dbus: address %q: %w", entry, err)
		}

		switch k {
		case "path":
			return v, nil
		case "abstract":
			return "@" + v, nil
		}
	}

	return "", fmt.Errorf("dbus: address %q has no path", entry)
}

func dial(ctx context.Context, path string) (*Conn, error) {
	var d net.Dialer

	nc, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}

	conn := nc.(*net.UnixConn)
	c := &Conn{conn: conn, calls: map[uint32]chan *Message{}, subs: map[*Subscription]struct{}{}, done: make(chan struct{})}

	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	err = c.auth()

	if !stop() {
		err = cmp.Or(ctx.Err(), err)
	}

	if err != nil {
		conn.Close()

		return nil, err
	}

	go c.read()

	reply, err := c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "Hello"})
	if err != nil {
		c.Close()

		return nil, err
	}

	name, ok := first[string](reply)
	if !ok {
		c.Close()

		return nil, fmt.Errorf("%w: Hello reply", ErrProtocol)
	}

	c.name = name

	return c, nil
}

func first[T any](m *Message) (T, bool) {
	var zero T
	if len(m.Body) == 0 {
		return zero, false
	}

	v, ok := m.Body[0].(T)

	return v, ok
}

func (c *Conn) line() (string, error) {
	var b []byte

	for one := make([]byte, 1); len(b) < maxAuthLine; {
		if _, err := c.conn.Read(one); err != nil {
			return "", err
		}

		b = append(b, one[0])
		if n := len(b); n >= 2 && b[n-2] == '\r' && b[n-1] == '\n' {
			return string(b[:n-2]), nil
		}
	}

	return "", fmt.Errorf("%w: authentication line too long", ErrProtocol)
}

func (c *Conn) auth() error {
	uid := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
	if _, err := c.conn.Write([]byte("\x00AUTH EXTERNAL " + uid + "\r\n")); err != nil {
		return err
	}

	reply, err := c.line()
	if err != nil {
		return err
	}

	if !strings.HasPrefix(reply, "OK ") {
		return fmt.Errorf("dbus: authentication refused: %s", reply)
	}

	if _, err := c.conn.Write([]byte("NEGOTIATE_UNIX_FD\r\n")); err != nil {
		return err
	}

	if reply, err = c.line(); err != nil {
		return err
	}

	c.fds = reply == "AGREE_UNIX_FD"

	_, err = c.conn.Write([]byte("BEGIN\r\n"))

	return err
}

// Name returns the unique name of the connection.
func (c *Conn) Name() string { return c.name }

// Close closes the connection.
func (c *Conn) Close() error {
	c.fail(ErrClosed)

	return nil
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.err != nil {
		return
	}

	c.err = err
	close(c.done)
	c.conn.Close()
}

func (c *Conn) fill(n int) error {
	oob := make([]byte, syscall.CmsgSpace(4*64))

	for len(c.buf) < n {
		chunk := make([]byte, max(n-len(c.buf), 4096))

		got, oobn, _, _, err := c.conn.ReadMsgUnix(chunk, oob)
		if err != nil {
			return err
		}

		if got == 0 && oobn == 0 {
			return ErrClosed
		}

		c.buf = append(c.buf, chunk[:got]...)

		if oobn == 0 {
			continue
		}

		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return fmt.Errorf("%w: control message", ErrProtocol)
		}

		for i := range msgs {
			if fds, err := syscall.ParseUnixRights(&msgs[i]); err == nil {
				c.queued = append(c.queued, fds...)
			}
		}
	}

	return nil
}

func (c *Conn) next() (*Message, error) {
	if err := c.fill(headerSize); err != nil {
		return nil, err
	}

	n, err := messageSize(c.buf)
	if err != nil {
		return nil, err
	}

	if err := c.fill(n); err != nil {
		return nil, err
	}

	raw := c.buf[:n:n]
	c.buf = c.buf[n:]

	count, err := announced(raw)
	if err != nil {
		return nil, err
	}

	if count > len(c.queued) {
		return nil, fmt.Errorf("%w: file descriptors missing", ErrProtocol)
	}

	fds := c.queued[:count:count]
	c.queued = c.queued[count:]

	m, err := unmarshal(raw, fds)
	if err != nil {
		closeAll(fds)
	}

	return m, err
}

func announced(raw []byte) (int, error) {
	order, err := byteOrder(raw[0])
	if err != nil {
		return 0, err
	}

	d := decoder{buf: raw, pos: 12, order: order}

	fields, err := d.value("a(yv)")
	if err != nil {
		return 0, err
	}

	for _, f := range fields.([]any) {
		if f.(Struct)[0].(byte) == fieldUnixFDs {
			if n, ok := f.(Struct)[1].(Variant).Value.(uint32); ok && n <= 253 {
				return int(n), nil
			}

			return 0, fmt.Errorf("%w: file descriptor count", ErrProtocol)
		}
	}

	return 0, nil
}

func closeAll(fds []int) {
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

func (c *Conn) read() {
	for {
		m, err := c.next()
		if err != nil {
			closeAll(c.queued)
			c.fail(err)

			return
		}

		switch m.Type {
		case TypeReturn, TypeError:
			c.mu.Lock()

			ch := c.calls[m.ReplySerial]
			delete(c.calls, m.ReplySerial)

			if ch != nil {
				ch <- m
			}

			c.mu.Unlock()

			if ch == nil {
				closeAll(m.FDs)
			}
		case TypeSignal:
			c.deliver(m)
		case TypeCall:
			closeAll(m.FDs)

			if m.Flags&FlagNoReply == 0 {
				go c.send(&Message{
					Type: TypeError, Flags: FlagNoReply, ErrorName: unknownError, ReplySerial: m.Serial, Destination: m.Sender,
					Signature: "s", Body: []any{"no such method"},
				}, nil)
			}
		default:
			closeAll(m.FDs)
		}
	}
}

func (c *Conn) deliver(m *Message) {
	c.mu.Lock()

	var to []*Subscription

	for s := range c.subs {
		if s.match.matches(m) {
			to = append(to, s)
		}
	}

	c.mu.Unlock()

	if len(to) != 1 {
		closeAll(m.FDs)
		m.FDs = nil
	}

	for _, s := range to {
		s.push(m)
	}
}

func (q Match) matches(m *Message) bool {
	return (q.Path == "" || q.Path == m.Path) && (q.Interface == "" || q.Interface == m.Interface) &&
		(q.Member == "" || q.Member == m.Member) && (!strings.HasPrefix(q.Sender, ":") || q.Sender == m.Sender)
}

func (q Match) rule() string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

	rule := "type='signal'"

	for _, f := range [][2]string{{"sender", q.Sender}, {"path", string(q.Path)}, {"interface", q.Interface}, {"member", q.Member}} {
		if f[1] != "" {
			rule += "," + f[0] + "=" + quote(f[1])
		}
	}

	return rule
}

func (c *Conn) send(m *Message, files []*os.File) error {
	m.Serial = c.serial.Add(1)

	return c.write(m, files)
}

func (c *Conn) write(m *Message, files []*os.File) error {
	var oob []byte

	if len(files) > 0 {
		if !c.fds {
			return errors.New("dbus: the bus does not pass file descriptors")
		}

		m.FDs = make([]int, len(files))
		for i, f := range files {
			m.FDs[i] = int(f.Fd())
		}

		oob = syscall.UnixRights(m.FDs...)
	}

	data, err := m.marshal()
	if err != nil {
		return err
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()

	n, _, err := c.conn.WriteMsgUnix(data, oob, nil)
	for err == nil && n < len(data) {
		var k int

		k, err = c.conn.Write(data[n:])
		n += k
	}

	runtime.KeepAlive(files)

	if err != nil {
		c.fail(err)
	}

	return err
}

// Emit sends a signal, to everyone or to Destination.
func (c *Conn) Emit(signal *Call) error {
	return c.send(&Message{
		Type: TypeSignal, Flags: FlagNoReply, Path: signal.Path, Interface: signal.Interface, Member: signal.Member,
		Destination: signal.Destination, Signature: signal.Signature, Body: signal.Args,
	}, signal.Files)
}

// Call calls a method and waits for its reply, an error reply is returned as *Error.
func (c *Conn) Call(ctx context.Context, call *Call) (*Message, error) {
	m := &Message{
		Type: TypeCall, Path: call.Path, Interface: call.Interface, Member: call.Member, Destination: call.Destination,
		Signature: call.Signature, Body: call.Args, Serial: c.serial.Add(1),
	}

	ch := make(chan *Message, 1)

	c.mu.Lock()

	if c.err != nil {
		c.mu.Unlock()

		return nil, c.err
	}

	c.calls[m.Serial] = ch
	c.mu.Unlock()

	forget := func() {
		c.mu.Lock()
		delete(c.calls, m.Serial)
		c.mu.Unlock()

		select {
		case late := <-ch:
			closeAll(late.FDs)
		default:
		}
	}

	if err := c.write(m, call.Files); err != nil {
		forget()

		return nil, err
	}

	select {
	case reply := <-ch:
		if reply.Type == TypeError {
			closeAll(reply.FDs)

			return nil, &Error{Name: reply.ErrorName, Body: reply.Body}
		}

		return reply, nil
	case <-ctx.Done():
		forget()

		return nil, ctx.Err()
	case <-c.done:
		forget()

		return nil, c.failure()
	}
}

func (c *Conn) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.err
}

// Subscribe starts receiving the signals of a match.
func (c *Conn) Subscribe(ctx context.Context, match Match) (*Subscription, error) {
	s := &Subscription{c: c, match: match, rule: match.rule(), ready: make(chan struct{}, 1)}

	c.mu.Lock()
	c.subs[s] = struct{}{}
	c.mu.Unlock()

	_, err := c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "AddMatch", Signature: "s", Args: []any{s.rule}})
	if err != nil {
		if ctx.Err() != nil {
			s.Close()
		}

		c.mu.Lock()
		delete(c.subs, s)
		c.mu.Unlock()

		return nil, err
	}

	return s, nil
}

func (s *Subscription) push(m *Message) {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		closeAll(m.FDs)

		return
	}

	s.queue = append(s.queue, m)
	s.mu.Unlock()

	select {
	case s.ready <- struct{}{}:
	default:
	}
}

// Next returns the next signal.
func (s *Subscription) Next(ctx context.Context) (*Message, error) {
	for {
		s.mu.Lock()

		if len(s.queue) > 0 {
			m := s.queue[0]
			s.queue = s.queue[1:]
			s.mu.Unlock()

			return m, nil
		}

		s.mu.Unlock()

		select {
		case <-s.ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.c.done:
			return nil, s.c.failure()
		}
	}
}

// Close stops the subscription.
func (s *Subscription) Close() {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()

		return
	}

	s.closed = true
	queue := s.queue
	s.queue = nil
	s.mu.Unlock()

	for _, m := range queue {
		closeAll(m.FDs)
	}

	s.c.mu.Lock()
	delete(s.c.subs, s)
	s.c.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	_, _ = s.c.Call(ctx, &Call{Destination: busName, Path: busPath, Interface: busName, Member: "RemoveMatch", Signature: "s", Args: []any{s.rule}})
}
