// Package secret keeps secrets in the keyring of the system.
package secret

import (
	"context"
	"errors"
	"sync"
)

var (
	// ErrNotFound is returned when no secret is stored for the service and account.
	ErrNotFound = errors.New("secret: not found")
	// ErrUnsupported is returned when the system has no keyring this package can use.
	ErrUnsupported = errors.New("secret: no keyring")
	// ErrLocked is returned when the keyring stays locked, the user dismissed the prompt.
	ErrLocked = errors.New("secret: keyring is locked")
	// ErrClosed is returned when the Store is closed.
	ErrClosed = errors.New("secret: closed")
)

type backend interface {
	set(ctx context.Context, service, account string, secret []byte) error
	get(ctx context.Context, service, account string) ([]byte, error)
	remove(ctx context.Context, service, account string) error
	master(ctx context.Context, app string) ([]byte, error)
	close() error
}

// Store is an open keyring, safe for use by several goroutines.
type Store struct {
	mu     sync.Mutex
	b      backend
	closed bool
}

func (s *Store) do(f func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}

	return f()
}

// Open opens the keyring of the user.
func Open(ctx context.Context) (*Store, error) {
	b, err := open(ctx)
	if err != nil {
		return nil, err
	}

	return &Store{b: b}, nil
}

// Set stores a secret, replacing the one already stored for the service and account.
func (s *Store) Set(ctx context.Context, service, account string, secret []byte) error {
	return s.do(func() error { return s.b.set(ctx, service, account, secret) })
}

// Get returns the secret of the service and account.
func (s *Store) Get(ctx context.Context, service, account string) (secret []byte, err error) {
	err = s.do(func() error {
		secret, err = s.b.get(ctx, service, account)

		return err
	})

	return secret, err
}

// Delete removes the secret of the service and account.
func (s *Store) Delete(ctx context.Context, service, account string) error {
	return s.do(func() error { return s.b.remove(ctx, service, account) })
}

// Master returns the 32-byte master secret of an application, created the first time it is asked for.
func (s *Store) Master(ctx context.Context, app string) (secret []byte, err error) {
	err = s.do(func() error {
		secret, err = s.b.master(ctx, app)

		return err
	})

	return secret, err
}

// Close closes the keyring.
func (s *Store) Close() error {
	return s.do(func() error {
		s.closed = true

		return s.b.close()
	})
}
