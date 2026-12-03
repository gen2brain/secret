//go:build darwin

package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
	"unsafe"
)

const (
	statusNotFound      = -25300
	statusDuplicate     = -25299
	statusCanceled      = -128
	statusAuthFailed    = -25293
	statusNoInteraction = -25308
	statusNoKeychain    = -25294
	statusNoDefault     = -25307
	statusNotAvailable  = -25291

	masterSize = 32
	masterKind = "master secret"
	attempts   = 8
)

type keychain struct{}

func open(ctx context.Context) (backend, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if !symbols() {
		return nil, ErrUnsupported
	}

	return keychain{}, nil
}

func (keychain) close() error { return nil }

type statusError struct {
	code int32
	text string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("secret: keychain: %s (%d)", e.text, e.code)
}

func failure(status int32) error {
	switch status {
	case 0:
		return nil
	case statusNotFound:
		return ErrNotFound
	}

	ref := call(fnSecCopyErrorMessageString, uintptr(status), 0)
	err := &statusError{status, goString(ref)}
	cfRelease(ref)

	switch status {
	case statusCanceled, statusAuthFailed, statusNoInteraction:
		return fmt.Errorf("%w: %w", ErrLocked, err)
	case statusNoKeychain, statusNoDefault, statusNotAvailable:
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}

	return err
}

func duplicate(err error) bool {
	var s *statusError

	return errors.As(err, &s) && s.code == statusDuplicate
}

var gate = make(chan struct{}, 1)

func await[T any](ctx context.Context, f func() T) (T, error) {
	var zero T

	select {
	case gate <- struct{}{}:
	case <-ctx.Done():
		return zero, ctx.Err()
	}

	done := make(chan T, 1)

	go func() {
		defer func() { <-gate }()

		done <- f()
	}()

	select {
	case v := <-done:
		return v, nil
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

func wait(ctx context.Context, f func() error) error {
	err, canceled := await(ctx, f)
	if canceled != nil {
		return canceled
	}

	return err
}

func item(service, account string) *dictionary {
	d := &dictionary{}

	return d.put(sym.class, sym.genericPassword).put(sym.service, service).put(sym.account, account)
}

func names(service, account string) error {
	if service == "" || !utf8.ValidString(service) || !utf8.ValidString(account) || strings.ContainsRune(service+account, 0) {
		return errors.New("secret: service and account must be UTF-8 without NUL, service not empty")
	}

	return nil
}

func add(ctx context.Context, d *dictionary) error {
	return wait(ctx, func() error {
		q := d.create()
		defer cfRelease(q)

		return failure(int32(call(fnSecItemAdd, q, 0)))
	})
}

func update(ctx context.Context, d *dictionary, secret []byte) error {
	return wait(ctx, func() error {
		q := d.create()
		defer cfRelease(q)

		change := (&dictionary{}).put(sym.valueData, secret).create()
		defer cfRelease(change)

		return failure(int32(call(fnSecItemUpdate, q, change)))
	})
}

func find(ctx context.Context, d *dictionary) ([]byte, error) {
	d.put(sym.returnData, sym.yes).put(sym.matchLimit, sym.matchLimitOne)

	type result struct {
		data []byte
		err  error
	}

	r, err := await(ctx, func() result {
		q := d.create()
		defer cfRelease(q)

		out := new(uintptr)

		if err := failure(int32(call(fnSecItemCopyMatching, q, uintptr(unsafe.Pointer(out))))); err != nil {
			return result{err: err}
		}

		if *out == 0 {
			return result{data: []byte{}}
		}

		defer cfRelease(*out)

		return result{data: goBytes(*out)}
	})
	if err != nil {
		return nil, err
	}

	return r.data, r.err
}

func erase(ctx context.Context, d *dictionary) error {
	return wait(ctx, func() error {
		q := d.create()
		defer cfRelease(q)

		return failure(int32(call(fnSecItemDelete, q)))
	})
}

func (keychain) set(ctx context.Context, service, account string, secret []byte) error {
	if err := names(service, account); err != nil {
		return err
	}

	secret = bytes.Clone(secret)

	var err error

	for range attempts {
		if err = ctx.Err(); err != nil {
			return err
		}

		err = add(ctx, item(service, account).put(sym.valueData, secret))
		if err == nil || !duplicate(err) {
			return err
		}

		err = update(ctx, item(service, account), secret)
		if !errors.Is(err, ErrNotFound) {
			return err
		}
	}

	return err
}

func (keychain) get(ctx context.Context, service, account string) ([]byte, error) {
	if err := names(service, account); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return find(ctx, item(service, account))
}

func (keychain) remove(ctx context.Context, service, account string) error {
	if err := names(service, account); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return erase(ctx, item(service, account))
}

func masterItem(app string) *dictionary {
	return item("", app)
}

func (keychain) master(ctx context.Context, app string) ([]byte, error) {
	if app == "" || !utf8.ValidString(app) || strings.ContainsRune(app, 0) {
		return nil, errors.New("secret: the application name must be UTF-8 without NUL and not empty")
	}

	var err error

	for range attempts {
		if err = ctx.Err(); err != nil {
			return nil, err
		}

		var value []byte

		value, err = find(ctx, masterItem(app))
		if err == nil {
			if len(value) != masterSize {
				return nil, fmt.Errorf("secret: the stored master secret of %q has %d bytes", app, len(value))
			}

			return value, nil
		}

		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}

		fresh := make([]byte, masterSize)
		if _, err = rand.Read(fresh); err != nil {
			return nil, err
		}

		err = add(ctx, masterItem(app).put(sym.description, masterKind).put(sym.label, app).put(sym.valueData, fresh))
		if err == nil {
			return fresh, nil
		}

		if !duplicate(err) {
			return nil, err
		}
	}

	return nil, err
}
