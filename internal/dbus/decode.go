package dbus

import (
	"encoding/binary"
	"fmt"
	"math"
)

type decoder struct {
	buf   []byte
	pos   int
	order binary.ByteOrder
	fds   int
	depth int
}

func short() error { return fmt.Errorf("%w: truncated", ErrProtocol) }

func (d *decoder) pad(n int) error {
	for d.pos%n != 0 {
		if d.pos >= len(d.buf) {
			return short()
		}

		if d.buf[d.pos] != 0 {
			return fmt.Errorf("%w: padding is not zero", ErrProtocol)
		}

		d.pos++
	}

	return nil
}

func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(d.buf)-d.pos {
		return nil, short()
	}

	b := d.buf[d.pos : d.pos+n]
	d.pos += n

	return b, nil
}

func (d *decoder) fixed(n int) ([]byte, error) {
	if err := d.pad(n); err != nil {
		return nil, err
	}

	return d.take(n)
}

func (d *decoder) u32() (uint32, error) {
	b, err := d.fixed(4)
	if err != nil {
		return 0, err
	}

	return d.order.Uint32(b), nil
}

func (d *decoder) str() (string, error) {
	n, err := d.u32()
	if err != nil {
		return "", err
	}

	if n > maxArray {
		return "", fmt.Errorf("%w: string too long", ErrProtocol)
	}

	b, err := d.take(int(n) + 1)
	if err != nil {
		return "", err
	}

	s := string(b[:n])
	if b[n] != 0 || !validString(s) {
		return "", fmt.Errorf("%w: string", ErrProtocol)
	}

	return s, nil
}

func (d *decoder) sig() (string, error) {
	l, err := d.take(1)
	if err != nil {
		return "", err
	}

	b, err := d.take(int(l[0]) + 1)
	if err != nil {
		return "", err
	}

	s := string(b[:l[0]])
	if b[l[0]] != 0 {
		return "", fmt.Errorf("%w: signature", ErrProtocol)
	}

	return s, validSignature(s)
}

func (d *decoder) values(sig string) ([]any, error) {
	var out []any

	for sig != "" {
		t, rest, err := nextType(sig)
		if err != nil {
			return nil, err
		}

		v, err := d.value(t)
		if err != nil {
			return nil, err
		}

		out = append(out, v)
		sig = rest
	}

	return out, nil
}

func (d *decoder) value(sig string) (any, error) {
	switch sig[0] {
	case 'y':
		b, err := d.take(1)
		if err != nil {
			return nil, err
		}

		return b[0], nil
	case 'b':
		v, err := d.u32()
		if err != nil {
			return nil, err
		}

		if v > 1 {
			return nil, fmt.Errorf("%w: boolean %d", ErrProtocol, v)
		}

		return v == 1, nil
	case 'n':
		b, err := d.fixed(2)
		if err != nil {
			return nil, err
		}

		return int16(d.order.Uint16(b)), nil
	case 'q':
		b, err := d.fixed(2)
		if err != nil {
			return nil, err
		}

		return d.order.Uint16(b), nil
	case 'i':
		v, err := d.u32()

		return int32(v), err
	case 'u':
		return d.u32()
	case 'h':
		v, err := d.u32()
		if err == nil && int64(v) >= int64(d.fds) {
			err = fmt.Errorf("%w: file descriptor %d of %d", ErrProtocol, v, d.fds)
		}

		return UnixFD(v), err
	case 'x':
		b, err := d.fixed(8)
		if err != nil {
			return nil, err
		}

		return int64(d.order.Uint64(b)), nil
	case 't':
		b, err := d.fixed(8)
		if err != nil {
			return nil, err
		}

		return d.order.Uint64(b), nil
	case 'd':
		b, err := d.fixed(8)
		if err != nil {
			return nil, err
		}

		return math.Float64frombits(d.order.Uint64(b)), nil
	case 's':
		return d.str()
	case 'o':
		s, err := d.str()
		if err == nil && !validPath(s) {
			err = fmt.Errorf("%w: object path %q", ErrProtocol, s)
		}

		return ObjectPath(s), err
	case 'g':
		s, err := d.sig()

		return Signature(s), err
	case 'v':
		return d.nested(func() (any, error) {
			s, err := d.sig()
			if err != nil {
				return nil, err
			}

			if err := validSingle(s); err != nil {
				return nil, err
			}

			v, err := d.value(s)

			return Variant{Sig: s, Value: v}, err
		})
	case '(':
		return d.nested(func() (any, error) {
			if err := d.pad(8); err != nil {
				return nil, err
			}

			vs, err := d.values(sig[1 : len(sig)-1])

			return Struct(vs), err
		})
	case 'a':
		return d.nested(func() (any, error) { return d.array(sig[1:]) })
	}

	return nil, fmt.Errorf("%w: type %q", ErrProtocol, sig[0])
}

func (d *decoder) nested(f func() (any, error)) (any, error) {
	if d.depth == 2*maxDepth {
		return nil, fmt.Errorf("%w: nested too deep", ErrProtocol)
	}

	d.depth++
	v, err := f()
	d.depth--

	return v, err
}

func (d *decoder) array(elem string) (any, error) {
	n, err := d.u32()
	if err != nil {
		return nil, err
	}

	if n > maxArray {
		return nil, fmt.Errorf("%w: array too long", ErrProtocol)
	}

	if err := d.pad(alignment(elem[0])); err != nil {
		return nil, err
	}

	if int(n) > len(d.buf)-d.pos {
		return nil, short()
	}

	end := d.pos + int(n)

	if elem == "y" {
		b, _ := d.take(int(n))

		return append([]byte{}, b...), nil
	}

	var (
		items   []any
		pairs   map[string]string
		options map[string]Variant
		dict    map[any]any
	)

	switch {
	case elem == "{ss}":
		pairs = map[string]string{}
	case elem == "{sv}":
		options = map[string]Variant{}
	case elem[0] == '{':
		dict = map[any]any{}
	default:
		items = []any{}
	}

	for d.pos < end {
		if elem[0] != '{' {
			v, err := d.value(elem)
			if err != nil {
				return nil, err
			}

			items = append(items, v)

			continue
		}

		if err := d.pad(8); err != nil {
			return nil, err
		}

		k, err := d.value(elem[1:2])
		if err != nil {
			return nil, err
		}

		if f, ok := k.(float64); ok && math.IsNaN(f) {
			return nil, fmt.Errorf("%w: NaN dict key", ErrProtocol)
		}

		v, err := d.value(elem[2 : len(elem)-1])
		if err != nil {
			return nil, err
		}

		switch {
		case pairs != nil:
			pairs[k.(string)] = v.(string)
		case options != nil:
			options[k.(string)] = v.(Variant)
		default:
			dict[k] = v
		}
	}

	if d.pos != end {
		return nil, fmt.Errorf("%w: array length", ErrProtocol)
	}

	switch {
	case pairs != nil:
		return pairs, nil
	case options != nil:
		return options, nil
	case dict != nil:
		return dict, nil
	}

	return items, nil
}
