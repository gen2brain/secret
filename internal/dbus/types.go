// Package dbus is a small D-Bus client: the wire format, authentication, method calls, signals and file descriptors.
package dbus

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// ObjectPath is the path of an object.
type ObjectPath string

// Signature is a type signature.
type Signature string

// UnixFD is the index of a file descriptor in the descriptors of its message.
type UnixFD uint32

// Variant is a value with its type, a single complete type.
type Variant struct {
	Sig   string
	Value any
}

// Struct is a structure, its members in order.
type Struct []any

var (
	// ErrProtocol is returned for a message that is not valid D-Bus.
	ErrProtocol = errors.New("dbus: protocol error")
	// ErrClosed is returned when the connection is closed.
	ErrClosed = errors.New("dbus: connection closed")
	// ErrType is returned for a value that does not fit its signature.
	ErrType = errors.New("dbus: value does not match the signature")
)

// Error is an error reply.
type Error struct {
	Name string
	Body []any
}

func (e *Error) Error() string {
	if len(e.Body) > 0 {
		if s, ok := e.Body[0].(string); ok {
			return e.Name + ": " + s
		}
	}

	return e.Name
}

const (
	maxArray     = 1 << 26
	maxMessage   = 1 << 27
	maxSignature = 255
	maxDepth     = 32
)

func alignment(c byte) int {
	switch c {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'b', 'i', 'u', 'a', 's', 'o', 'h':
		return 4
	}

	return 8
}

func basic(c byte) bool {
	return strings.IndexByte("ybnqiuxtdsogh", c) >= 0
}

func nextType(sig string) (string, string, error) {
	n, err := typeLen(sig, 0, 0)
	if err != nil {
		return "", "", err
	}

	return sig[:n], sig[n:], nil
}

func typeLen(sig string, arrays, structs int) (int, error) {
	if sig == "" {
		return 0, fmt.Errorf("%w: truncated signature", ErrProtocol)
	}

	switch c := sig[0]; {
	case basic(c), c == 'v':
		return 1, nil
	case c == 'a':
		if arrays == maxDepth {
			return 0, fmt.Errorf("%w: arrays nested too deep", ErrProtocol)
		}

		if len(sig) > 1 && sig[1] == '{' {
			if len(sig) < 5 || !basic(sig[2]) {
				return 0, fmt.Errorf("%w: dict entry key", ErrProtocol)
			}

			n, err := typeLen(sig[3:], arrays+1, structs+1)
			if err != nil {
				return 0, err
			}

			if 3+n >= len(sig) || sig[3+n] != '}' {
				return 0, fmt.Errorf("%w: dict entry", ErrProtocol)
			}

			return 4 + n, nil
		}

		n, err := typeLen(sig[1:], arrays+1, structs)

		return 1 + n, err
	case c == '(':
		if structs == maxDepth {
			return 0, fmt.Errorf("%w: structs nested too deep", ErrProtocol)
		}

		n := 1
		for n < len(sig) && sig[n] != ')' {
			m, err := typeLen(sig[n:], arrays, structs+1)
			if err != nil {
				return 0, err
			}

			n += m
		}

		if n == 1 || n >= len(sig) {
			return 0, fmt.Errorf("%w: struct", ErrProtocol)
		}

		return n + 1, nil
	}

	return 0, fmt.Errorf("%w: type %q", ErrProtocol, sig[0])
}

func validSignature(sig string) error {
	if len(sig) > maxSignature {
		return fmt.Errorf("%w: signature too long", ErrProtocol)
	}

	for sig != "" {
		var err error
		if _, sig, err = nextType(sig); err != nil {
			return err
		}
	}

	return nil
}

func validSingle(sig string) error {
	t, rest, err := nextType(sig)
	if err == nil && (rest != "" || len(t) > maxSignature) {
		err = fmt.Errorf("%w: not a single complete type", ErrProtocol)
	}

	return err
}

func validString(s string) bool {
	return utf8.ValidString(s) && strings.IndexByte(s, 0) < 0
}

func validPath(p string) bool {
	if p == "/" {
		return true
	}

	if p == "" || p[0] != '/' || p[len(p)-1] == '/' {
		return false
	}

	for i := 1; i < len(p); i++ {
		c := p[i]

		switch {
		case c == '/':
			if p[i-1] == '/' {
				return false
			}
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
		default:
			return false
		}
	}

	return true
}
