package dbus

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
)

type encoder struct {
	buf []byte
}

func (e *encoder) pad(n int) {
	for len(e.buf)%n != 0 {
		e.buf = append(e.buf, 0)
	}
}

func (e *encoder) u32(v uint32) {
	e.pad(4)
	e.buf = binary.LittleEndian.AppendUint32(e.buf, v)
}

func (e *encoder) str(s string) error {
	if !validString(s) {
		return fmt.Errorf("%w: string", ErrType)
	}

	e.u32(uint32(len(s)))
	e.buf = append(append(e.buf, s...), 0)

	return nil
}

func (e *encoder) sig(s string) error {
	if err := validSignature(s); err != nil {
		return err
	}

	e.buf = append(append(append(e.buf, byte(len(s))), s...), 0)

	return nil
}

func mismatch(sig string, v any) error {
	return fmt.Errorf("%w: %T for %q", ErrType, v, sig)
}

func (e *encoder) values(sig string, vs []any) error {
	for _, v := range vs {
		t, rest, err := nextType(sig)
		if err != nil {
			return err
		}

		if err := e.value(t, v); err != nil {
			return err
		}

		sig = rest
	}

	if sig != "" {
		return fmt.Errorf("%w: missing values for %q", ErrType, sig)
	}

	return nil
}

func (e *encoder) value(sig string, v any) error {
	switch sig[0] {
	case 'y':
		x, ok := v.(uint8)
		if !ok {
			return mismatch(sig, v)
		}

		e.buf = append(e.buf, x)
	case 'b':
		x, ok := v.(bool)
		if !ok {
			return mismatch(sig, v)
		}

		var n uint32
		if x {
			n = 1
		}

		e.u32(n)
	case 'n':
		x, ok := v.(int16)
		if !ok {
			return mismatch(sig, v)
		}

		e.pad(2)
		e.buf = binary.LittleEndian.AppendUint16(e.buf, uint16(x))
	case 'q':
		x, ok := v.(uint16)
		if !ok {
			return mismatch(sig, v)
		}

		e.pad(2)
		e.buf = binary.LittleEndian.AppendUint16(e.buf, x)
	case 'i':
		x, ok := v.(int32)
		if !ok {
			return mismatch(sig, v)
		}

		e.u32(uint32(x))
	case 'u':
		x, ok := v.(uint32)
		if !ok {
			return mismatch(sig, v)
		}

		e.u32(x)
	case 'h':
		x, ok := v.(UnixFD)
		if !ok {
			return mismatch(sig, v)
		}

		e.u32(uint32(x))
	case 'x':
		x, ok := v.(int64)
		if !ok {
			return mismatch(sig, v)
		}

		e.pad(8)
		e.buf = binary.LittleEndian.AppendUint64(e.buf, uint64(x))
	case 't':
		x, ok := v.(uint64)
		if !ok {
			return mismatch(sig, v)
		}

		e.pad(8)
		e.buf = binary.LittleEndian.AppendUint64(e.buf, x)
	case 'd':
		x, ok := v.(float64)
		if !ok {
			return mismatch(sig, v)
		}

		e.pad(8)
		e.buf = binary.LittleEndian.AppendUint64(e.buf, math.Float64bits(x))
	case 's':
		x, ok := v.(string)
		if !ok {
			return mismatch(sig, v)
		}

		return e.str(x)
	case 'o':
		x, ok := v.(ObjectPath)
		if !ok || !validPath(string(x)) {
			return mismatch(sig, v)
		}

		return e.str(string(x))
	case 'g':
		x, ok := v.(Signature)
		if !ok {
			return mismatch(sig, v)
		}

		return e.sig(string(x))
	case 'v':
		x, ok := v.(Variant)
		if !ok {
			return mismatch(sig, v)
		}

		if err := validSingle(x.Sig); err != nil {
			return err
		}

		if err := e.sig(x.Sig); err != nil {
			return err
		}

		return e.value(x.Sig, x.Value)
	case '(':
		x, ok := v.(Struct)
		if !ok {
			return mismatch(sig, v)
		}

		e.pad(8)

		return e.values(sig[1:len(sig)-1], x)
	case 'a':
		return e.array(sig, v)
	default:
		return fmt.Errorf("%w: type %q", ErrProtocol, sig[0])
	}

	return nil
}

func (e *encoder) array(sig string, v any) error {
	elem := sig[1:]

	e.u32(0)
	at := len(e.buf) - 4
	e.pad(alignment(elem[0]))
	start := len(e.buf)

	var err error

	switch x := v.(type) {
	case []byte:
		if elem != "y" {
			return mismatch(sig, v)
		}

		e.buf = append(e.buf, x...)
	case []any:
		if elem[0] == '{' {
			return mismatch(sig, v)
		}

		for _, item := range x {
			if err = e.value(elem, item); err != nil {
				return err
			}
		}
	case map[string]Variant:
		if elem != "{sv}" {
			return mismatch(sig, v)
		}

		for _, k := range sorted(x) {
			if err = e.entry(elem, k, x[k]); err != nil {
				return err
			}
		}
	case map[string]string:
		if elem != "{ss}" {
			return mismatch(sig, v)
		}

		for _, k := range sorted(x) {
			if err = e.entry(elem, k, x[k]); err != nil {
				return err
			}
		}
	case map[any]any:
		if elem[0] != '{' {
			return mismatch(sig, v)
		}

		keys := make([]any, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}

		slices.SortFunc(keys, func(a, b any) int { return cmp.Compare(fmt.Sprint(a), fmt.Sprint(b)) })

		for _, k := range keys {
			if err = e.entry(elem, k, x[k]); err != nil {
				return err
			}
		}
	default:
		return mismatch(sig, v)
	}

	n := len(e.buf) - start
	if n > maxArray {
		return fmt.Errorf("%w: array too long", ErrType)
	}

	binary.LittleEndian.PutUint32(e.buf[at:], uint32(n))

	return nil
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	return keys
}

func (e *encoder) entry(sig string, k, v any) error {
	e.pad(8)

	if err := e.value(sig[1:2], k); err != nil {
		return err
	}

	return e.value(sig[2:len(sig)-1], v)
}
