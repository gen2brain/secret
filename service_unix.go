//go:build unix && !darwin

package secret

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gen2brain/secret/internal/dbus"
)

const (
	serviceName    = "org.freedesktop.secrets"
	servicePath    = "/org/freedesktop/secrets"
	serviceIface   = "org.freedesktop.Secret.Service"
	collectionIf   = "org.freedesktop.Secret.Collection"
	itemIface      = "org.freedesktop.Secret.Item"
	promptIface    = "org.freedesktop.Secret.Prompt"
	sessionIface   = "org.freedesktop.Secret.Session"
	peerIface      = "org.freedesktop.DBus.Peer"
	errNoMethod    = "org.freedesktop.DBus.Error.UnknownMethod"
	errNoSuch      = "org.freedesktop.DBus.Error.UnknownObject"
	errIsLocked    = "org.freedesktop.Secret.Error.IsLocked"
	errNoObject    = "org.freedesktop.Secret.Error.NoSuchObject"
	errNoSession   = "org.freedesktop.Secret.Error.NoSession"
	errNoService   = "org.freedesktop.DBus.Error.ServiceUnknown"
	errNoOwner     = "org.freedesktop.DBus.Error.NameHasNoOwner"
	errDenied      = "org.freedesktop.DBus.Error.AccessDenied"
	errNoSupport   = "org.freedesktop.DBus.Error.NotSupported"
	typeText       = "text/plain"
	typeBinary     = "application/octet-stream"
	secretSig      = "(oayays)"
	noPrompt       = dbus.ObjectPath("/")
	attrService    = "service"
	attrAccount    = "username"
	propLabel      = "org.freedesktop.Secret.Item.Label"
	propAttributes = "org.freedesktop.Secret.Item.Attributes"
	maxExchanges   = 8
	maxSessions    = 4
	farewell       = 3 * time.Second
)

type service struct {
	conn      *dbus.Conn
	greeted   bool
	sandboxed bool
	session   dbus.ObjectPath
	key       []byte
}

var forcePlain bool

func open(ctx context.Context) (backend, error) {
	conn, err := dbus.SessionBus(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}

	s := &service{conn: conn, sandboxed: sandboxed()}

	if err := s.openSession(ctx); err != nil {
		s.sandboxed = s.sandboxed || named(err, errDenied)
		if !s.sandboxed || !errors.Is(err, ErrUnsupported) {
			conn.Close()

			return nil, err
		}
	}

	return s, nil
}

func named(err error, names ...string) bool {
	var e *dbus.Error
	if !errors.As(err, &e) {
		return false
	}

	for _, n := range names {
		if e.Name == n {
			return true
		}
	}

	return false
}

func (s *service) call(ctx context.Context, path dbus.ObjectPath, iface, member, sig string, args ...any) (*dbus.Message, error) {
	return s.conn.Call(ctx, &dbus.Call{Destination: serviceName, Path: path, Interface: iface, Member: member, Signature: sig, Args: args})
}

func (s *service) openSession(ctx context.Context) error {
	if !s.greeted {
		_, err := s.call(ctx, servicePath, peerIface, "Ping", "")
		if named(err, errNoService, errNoOwner, errDenied) {
			return fmt.Errorf("%w: %w", ErrUnsupported, err)
		}

		if err != nil {
			return err
		}

		s.greeted = true
	}

	for range maxExchanges {
		if forcePlain {
			break
		}

		ex, public, err := newExchange()
		if err != nil {
			return err
		}

		reply, err := s.call(ctx, servicePath, serviceIface, "OpenSession", "sv", algorithmDH, dbus.Variant{Sig: "ay", Value: public})
		if named(err, errNoService, errNoOwner, errDenied) {
			return fmt.Errorf("%w: %w", ErrUnsupported, err)
		}

		if named(err, errNoSupport) {
			break
		}

		if err != nil {
			return err
		}

		peer, path, ok := sessionReply[[]byte](reply)
		if !ok {
			return fmt.Errorf("secret: unexpected OpenSession reply %v", reply.Body)
		}

		key, short, err := ex.key(peer)
		if err != nil {
			return err
		}

		if short {
			s.closeSession(path)

			continue
		}

		s.session, s.key = path, key

		return nil
	}

	reply, err := s.call(ctx, servicePath, serviceIface, "OpenSession", "sv", "plain", dbus.Variant{Sig: "s", Value: ""})
	if named(err, errNoService, errNoOwner, errDenied) {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}

	if err != nil {
		return err
	}

	path, ok := arg[dbus.ObjectPath](reply, 1)
	if !ok {
		return fmt.Errorf("secret: unexpected OpenSession reply %v", reply.Body)
	}

	s.session, s.key = path, nil

	return nil
}

func sessionReply[T any](m *dbus.Message) (T, dbus.ObjectPath, bool) {
	var zero T

	if len(m.Body) != 2 {
		return zero, "", false
	}

	out, ok := m.Body[0].(dbus.Variant)
	if !ok {
		return zero, "", false
	}

	v, ok := out.Value.(T)
	path, isPath := m.Body[1].(dbus.ObjectPath)

	return v, path, ok && isPath
}

var errSessionLost = errors.New("secret: the session is gone")

func (s *service) lost(err error) bool {
	if named(err, errNoSession) || errors.Is(err, errSessionLost) {
		return true
	}

	var e *dbus.Error

	return errors.As(err, &e) && strings.Contains(e.Error(), string(s.session))
}

func (s *service) retry(ctx context.Context, op func() error) error {
	err := op()

	for range maxSessions {
		if !s.lost(err) {
			break
		}

		if err = s.openSession(ctx); err != nil {
			break
		}

		err = op()
	}

	return err
}

func (s *service) closeSession(path dbus.ObjectPath) {
	ctx, cancel := context.WithTimeout(context.Background(), farewell)
	defer cancel()

	_, _ = s.call(ctx, path, sessionIface, "Close", "")
}

func (s *service) close() error {
	if s.session != "" {
		s.closeSession(s.session)
	}

	return s.conn.Close()
}

func attributes(service, account string) (map[string]string, error) {
	if service == "" || !utf8.ValidString(service) || !utf8.ValidString(account) {
		return nil, errors.New("secret: service and account must be UTF-8, service not empty")
	}

	return map[string]string{attrService: service, attrAccount: account}, nil
}

func (s *service) pack(secret []byte) (dbus.Struct, error) {
	contentType := typeBinary
	if utf8.Valid(secret) {
		contentType = typeText
	}

	if s.key == nil {
		return dbus.Struct{s.session, []byte{}, secret, contentType}, nil
	}

	iv, sealed, err := seal(s.key, secret)
	if err != nil {
		return nil, err
	}

	return dbus.Struct{s.session, iv, sealed, contentType}, nil
}

func (s *service) unpack(st dbus.Struct) ([]byte, error) {
	if len(st) != 4 {
		return nil, errors.New("secret: unexpected GetSecret reply")
	}

	params, okParams := st[1].([]byte)
	value, okValue := st[2].([]byte)

	if !okParams || !okValue {
		return nil, errors.New("secret: unexpected GetSecret reply")
	}

	if s.key == nil {
		return value, nil
	}

	return unseal(s.key, params, value)
}

func arg[T any](m *dbus.Message, i int) (T, bool) {
	var zero T
	if i >= len(m.Body) {
		return zero, false
	}

	v, ok := m.Body[i].(T)

	return v, ok
}

func paths(list []any) ([]dbus.ObjectPath, bool) {
	if list == nil {
		return nil, false
	}

	out := make([]dbus.ObjectPath, len(list))
	for i, p := range list {
		var ok bool
		if out[i], ok = p.(dbus.ObjectPath); !ok {
			return nil, false
		}
	}

	return out, true
}

func (s *service) prompt(ctx context.Context, path dbus.ObjectPath) error {
	if path == noPrompt {
		return nil
	}

	_, err := s.ask(ctx, path)

	return err
}

func (s *service) ask(ctx context.Context, path dbus.ObjectPath) (dbus.Variant, error) {
	sub, err := s.conn.Subscribe(ctx, dbus.Match{Sender: serviceName, Path: path, Interface: promptIface, Member: "Completed"})
	if err != nil {
		return dbus.Variant{}, err
	}
	defer sub.Close()

	if _, err := s.call(ctx, path, promptIface, "Prompt", "s", ""); err != nil {
		return dbus.Variant{}, err
	}

	m, err := sub.Next(ctx)
	if err != nil {
		return dbus.Variant{}, err
	}

	result, _ := arg[dbus.Variant](m, 1)

	if dismissed, ok := arg[bool](m, 0); !ok || dismissed {
		return result, ErrLocked
	}

	return result, nil
}

func (s *service) sessionGone(ctx context.Context) bool {
	_, err := s.call(ctx, s.session, propsIface, "GetAll", "s", sessionIface)

	return named(err, errNoObject, errNoMethod, errNoSuch)
}

func (s *service) unlock(ctx context.Context, objects ...dbus.ObjectPath) error {
	list := make([]any, len(objects))
	for i, o := range objects {
		list[i] = o
	}

	reply, err := s.call(ctx, servicePath, serviceIface, "Unlock", "ao", list)
	if err != nil {
		return err
	}

	path, ok := arg[dbus.ObjectPath](reply, 1)
	if !ok {
		return fmt.Errorf("secret: unexpected Unlock reply %v", reply.Body)
	}

	return s.prompt(ctx, path)
}

func (s *service) search(ctx context.Context, attrs map[string]string) (unlocked, locked []dbus.ObjectPath, err error) {
	reply, err := s.call(ctx, servicePath, serviceIface, "SearchItems", "a{ss}", attrs)
	if err != nil {
		return nil, nil, err
	}

	first, _ := arg[[]any](reply, 0)
	second, _ := arg[[]any](reply, 1)

	unlocked, ok1 := paths(first)
	locked, ok2 := paths(second)

	if !ok1 || !ok2 {
		return nil, nil, fmt.Errorf("secret: unexpected SearchItems reply %v", reply.Body)
	}

	return unlocked, locked, nil
}

func (s *service) collection(ctx context.Context) (dbus.ObjectPath, error) {
	reply, err := s.call(ctx, servicePath, serviceIface, "ReadAlias", "s", "default")
	if err != nil {
		return "", err
	}

	if path, ok := arg[dbus.ObjectPath](reply, 0); ok && path != noPrompt {
		return path, nil
	}

	return "", fmt.Errorf("%w: no default collection", ErrUnsupported)
}

func (s *service) set(ctx context.Context, service, account string, secret []byte) error {
	return s.retry(ctx, func() error { return s.setOnce(ctx, service, account, secret) })
}

func (s *service) setOnce(ctx context.Context, service, account string, secret []byte) error {
	attrs, err := attributes(service, account)
	if err != nil {
		return err
	}

	_, err = s.create(ctx, attrs, fmt.Sprintf("Password for '%s' on '%s'", account, service), secret, true)

	return err
}

func (s *service) create(ctx context.Context, attrs map[string]string, label string, secret []byte, replace bool) (dbus.ObjectPath, error) {
	if s.session == "" {
		return "", ErrUnsupported
	}

	coll, err := s.collection(ctx)
	if err != nil {
		return "", err
	}

	packed, err := s.pack(secret)
	if err != nil {
		return "", err
	}

	props := map[string]dbus.Variant{
		propLabel:      {Sig: "s", Value: label},
		propAttributes: {Sig: "a{ss}", Value: attrs},
	}

	create := func() (*dbus.Message, error) {
		return s.call(ctx, coll, collectionIf, "CreateItem", "a{sv}"+secretSig+"b", props, packed, replace)
	}

	reply, err := create()
	if named(err, errIsLocked) {
		if err = s.unlock(ctx, coll); err != nil {
			return "", err
		}

		reply, err = create()
	}

	if err != nil {
		return "", err
	}

	item, _ := arg[dbus.ObjectPath](reply, 0)

	prompt, ok := arg[dbus.ObjectPath](reply, 1)
	if !ok {
		return "", fmt.Errorf("secret: unexpected CreateItem reply %v", reply.Body)
	}

	if prompt == noPrompt {
		return item, nil
	}

	result, err := s.ask(ctx, prompt)
	made, _ := result.Value.(dbus.ObjectPath)

	if errors.Is(err, ErrLocked) && s.sessionGone(ctx) {
		if !replace && made != "" && made != noPrompt {
			_ = s.erase(ctx, made)
		}

		return "", errSessionLost
	}

	if err != nil {
		return "", err
	}

	if made == "" || made == noPrompt {
		return "", fmt.Errorf("secret: unexpected CreateItem prompt result %v", result.Value)
	}

	return made, nil
}

func (s *service) find(ctx context.Context, attrs map[string]string, all bool) ([]dbus.ObjectPath, error) {
	unlocked, locked, err := s.search(ctx, attrs)
	if err != nil {
		return nil, err
	}

	if len(unlocked) == 0 && len(locked) == 0 {
		return nil, ErrNotFound
	}

	if len(locked) > 0 && (all || len(unlocked) == 0) {
		if err := s.unlock(ctx, locked...); err != nil {
			return nil, err
		}
	}

	return append(unlocked, locked...), nil
}

func (s *service) get(ctx context.Context, service, account string) (secret []byte, err error) {
	err = s.retry(ctx, func() error {
		secret, err = s.getOnce(ctx, service, account)

		return err
	})

	return secret, err
}

func (s *service) getOnce(ctx context.Context, service, account string) ([]byte, error) {
	attrs, err := attributes(service, account)
	if err != nil {
		return nil, err
	}

	if s.session == "" {
		return nil, ErrUnsupported
	}

	items, err := s.find(ctx, attrs, false)
	if err != nil {
		return nil, err
	}

	return s.read(ctx, items[0])
}

func (s *service) read(ctx context.Context, item dbus.ObjectPath) ([]byte, error) {
	read := func() (*dbus.Message, error) {
		return s.call(ctx, item, itemIface, "GetSecret", "o", s.session)
	}

	reply, err := read()
	if named(err, errIsLocked) {
		if err = s.unlock(ctx, item); err != nil {
			return nil, err
		}

		reply, err = read()
	}

	if named(err, errNoObject) {
		return nil, ErrNotFound
	}

	if err != nil {
		return nil, err
	}

	packed, _ := arg[dbus.Struct](reply, 0)

	return s.unpack(packed)
}

func (s *service) erase(ctx context.Context, item dbus.ObjectPath) error {
	reply, err := s.call(ctx, item, itemIface, "Delete", "")
	if named(err, errNoObject) {
		return nil
	}

	if err != nil {
		return err
	}

	if prompt, ok := arg[dbus.ObjectPath](reply, 0); ok {
		return s.prompt(ctx, prompt)
	}

	return nil
}

func (s *service) remove(ctx context.Context, service, account string) error {
	attrs, err := attributes(service, account)
	if err != nil {
		return err
	}

	if s.session == "" {
		return ErrUnsupported
	}

	items, err := s.find(ctx, attrs, true)
	if err != nil {
		return err
	}

	for _, item := range items {
		if err := s.erase(ctx, item); err != nil {
			return err
		}
	}

	return nil
}
