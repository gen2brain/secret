//go:build unix && !darwin

package secret

import (
	"cmp"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gen2brain/secret/internal/dbus"
)

const (
	masterSize    = 32
	portalName    = "org.freedesktop.portal.Desktop"
	portalPath    = "/org/freedesktop/portal/desktop"
	portalIface   = "org.freedesktop.portal.Secret"
	requestIface  = "org.freedesktop.portal.Request"
	propsIface    = "org.freedesktop.DBus.Properties"
	attrMaster    = "master-secret"
	portalTimeout = 10 * time.Second
	settleMargin  = 50 * time.Millisecond
)

var forcePortal bool

func sandboxed() bool {
	if _, err := os.Stat("/.flatpak-info"); err == nil {
		return true
	}

	groups, _ := os.ReadFile("/proc/self/cgroup")

	return snapGroup(string(groups))
}

func snapGroup(groups string) bool {
	for line := range strings.SplitSeq(groups, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || !strings.Contains(parts[2], "/snap.") {
			continue
		}

		switch parts[1] {
		case "", "freezer", "name=systemd":
			return true
		}
	}

	return false
}

func (s *service) master(ctx context.Context, app string) ([]byte, error) {
	if app == "" || !utf8.ValidString(app) {
		return nil, errors.New("secret: the application name must be UTF-8 and not empty")
	}

	if forcePortal || s.sandboxed {
		seed, err := s.portal(ctx)
		if err != nil {
			return nil, err
		}

		return hkdf.Key(sha256.New, seed, nil, app, masterSize)
	}

	var out []byte

	err := s.retry(ctx, func() (err error) {
		out, err = s.masterOnce(ctx, app)

		return err
	})

	return out, err
}

func (s *service) masterOnce(ctx context.Context, app string) ([]byte, error) {
	if s.session == "" {
		return nil, ErrUnsupported
	}

	attrs := map[string]string{attrMaster: app}

	var mine dbus.ObjectPath

	items, err := s.find(ctx, attrs, true)
	if errors.Is(err, ErrNotFound) {
		fresh := make([]byte, masterSize)
		if _, err := rand.Read(fresh); err != nil {
			return nil, err
		}

		if mine, err = s.create(ctx, attrs, fmt.Sprintf("Master secret of '%s'", app), fresh, false); err != nil {
			return nil, err
		}

		if err := s.settle(ctx, mine); err != nil {
			return nil, err
		}

		items, err = s.find(ctx, attrs, true)
	}

	if err != nil {
		return nil, err
	}

	first, err := s.oldest(ctx, items)
	if err != nil {
		return nil, err
	}

	value, err := s.read(ctx, first)
	if err != nil {
		return nil, err
	}

	if len(value) != masterSize {
		return nil, fmt.Errorf("secret: the stored master secret of %q has %d bytes", app, len(value))
	}

	if mine != "" && mine != first {
		_ = s.erase(ctx, mine)
	}

	return value, nil
}

func (s *service) created(ctx context.Context, item dbus.ObjectPath) (uint64, error) {
	reply, err := s.call(ctx, item, propsIface, "Get", "ss", itemIface, "Created")
	if named(err, errNoObject, errNoMethod, errNoSuch) {
		return 0, ErrNotFound
	}

	if err != nil {
		return 0, err
	}

	v, _ := arg[dbus.Variant](reply, 0)

	at, ok := v.Value.(uint64)
	if !ok {
		return 0, fmt.Errorf("secret: unexpected Created property %v", reply.Body)
	}

	return at, nil
}

func (s *service) settle(ctx context.Context, item dbus.ObjectPath) error {
	at, err := s.created(ctx, item)
	if errors.Is(err, ErrNotFound) || item == "" || item == noPrompt {
		return nil
	}

	if err != nil {
		return err
	}

	wait := time.Until(time.Unix(int64(at)+1, 0).Add(settleMargin))
	if wait <= 0 || wait > 2*time.Second {
		return nil
	}

	select {
	case <-time.After(wait):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *service) oldest(ctx context.Context, items []dbus.ObjectPath) (dbus.ObjectPath, error) {
	if len(items) == 1 {
		return items[0], nil
	}

	type dated struct {
		path    dbus.ObjectPath
		created uint64
	}

	list := make([]dated, 0, len(items))

	for _, item := range items {
		at, err := s.created(ctx, item)
		if errors.Is(err, ErrNotFound) {
			continue
		}

		if err != nil {
			return "", err
		}

		list = append(list, dated{item, at})
	}

	if len(list) == 0 {
		return "", ErrNotFound
	}

	slices.SortFunc(list, func(a, b dated) int {
		return cmp.Or(cmp.Compare(a.created, b.created), cmp.Compare(len(a.path), len(b.path)), cmp.Compare(a.path, b.path))
	})

	return list[0].path, nil
}

func (s *service) portal(ctx context.Context) ([]byte, error) {
	token := make([]byte, 8)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}

	sub, err := s.conn.Subscribe(ctx, dbus.Match{Sender: portalName, Interface: requestIface, Member: "Response"})
	if err != nil {
		return nil, err
	}
	defer sub.Close()

	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()

	options := map[string]dbus.Variant{"handle_token": {Sig: "s", Value: fmt.Sprintf("secret%x", token)}}

	reply, err := s.conn.Call(ctx, &dbus.Call{
		Destination: portalName, Path: portalPath, Interface: portalIface, Member: "RetrieveSecret",
		Signature: "ha{sv}", Args: []any{dbus.UnixFD(0), options}, Files: []*os.File{w},
	})
	w.Close()

	if err != nil {
		var e *dbus.Error
		if errors.As(err, &e) && strings.HasPrefix(e.Name, "org.freedesktop.DBus.Error.") {
			return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
		}

		return nil, err
	}

	request, ok := arg[dbus.ObjectPath](reply, 0)
	if !ok {
		return nil, fmt.Errorf("secret: unexpected RetrieveSecret reply %v", reply.Body)
	}

	for {
		m, err := sub.Next(ctx)
		if err != nil {
			return nil, err
		}

		if m.Path != request {
			continue
		}

		code, ok := arg[uint32](m, 0)

		switch {
		case ok && code == 0:
		case ok && code == 1:
			return nil, ErrLocked
		default:
			return nil, errors.New("secret: the portal could not retrieve the secret")
		}

		break
	}

	deadline := time.Now().Add(portalTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	if err := r.SetReadDeadline(deadline); err != nil {
		return nil, err
	}

	seed, err := io.ReadAll(io.LimitReader(r, 1<<16))
	if err != nil {
		return nil, err
	}

	if len(seed) < 16 {
		return nil, fmt.Errorf("secret: the portal sent %d bytes", len(seed))
	}

	return seed, nil
}
