package dbus

import (
	"encoding/binary"
	"fmt"
)

// The message types.
const (
	TypeCall   = 1
	TypeReturn = 2
	TypeError  = 3
	TypeSignal = 4
)

// The message flags.
const (
	FlagNoReply     = 1
	FlagNoAutoStart = 2
)

const (
	fieldPath        = 1
	fieldInterface   = 2
	fieldMember      = 3
	fieldErrorName   = 4
	fieldReplySerial = 5
	fieldDestination = 6
	fieldSender      = 7
	fieldSignature   = 8
	fieldUnixFDs     = 9
)

// Message is a D-Bus message.
type Message struct {
	Type        byte
	Flags       byte
	Serial      uint32
	ReplySerial uint32
	Path        ObjectPath
	Interface   string
	Member      string
	ErrorName   string
	Destination string
	Sender      string
	Signature   string
	Body        []any
	// FDs are the file descriptors of the message, the receiver owns them.
	FDs []int
}

const headerSize = 16

func (m *Message) marshal() ([]byte, error) {
	var body encoder
	if err := body.values(m.Signature, m.Body); err != nil {
		return nil, err
	}

	fields := []any{}
	add := func(code byte, sig string, v any) {
		fields = append(fields, Struct{code, Variant{Sig: sig, Value: v}})
	}

	if m.Path != "" {
		add(fieldPath, "o", m.Path)
	}

	if m.Interface != "" {
		add(fieldInterface, "s", m.Interface)
	}

	if m.Member != "" {
		add(fieldMember, "s", m.Member)
	}

	if m.ErrorName != "" {
		add(fieldErrorName, "s", m.ErrorName)
	}

	if m.ReplySerial != 0 {
		add(fieldReplySerial, "u", m.ReplySerial)
	}

	if m.Destination != "" {
		add(fieldDestination, "s", m.Destination)
	}

	if m.Signature != "" {
		add(fieldSignature, "g", Signature(m.Signature))
	}

	if len(m.FDs) > 0 {
		add(fieldUnixFDs, "u", uint32(len(m.FDs)))
	}

	e := encoder{buf: []byte{'l', m.Type, m.Flags, 1}}
	e.u32(uint32(len(body.buf)))
	e.u32(m.Serial)

	if err := e.value("a(yv)", fields); err != nil {
		return nil, err
	}

	e.pad(8)

	if len(e.buf)+len(body.buf) > maxMessage {
		return nil, fmt.Errorf("%w: message too long", ErrType)
	}

	return append(e.buf, body.buf...), nil
}

func messageSize(head []byte) (int, error) {
	order, err := byteOrder(head[0])
	if err != nil {
		return 0, err
	}

	body, fields := order.Uint32(head[4:]), order.Uint32(head[12:])
	if fields > maxArray || body > maxMessage {
		return 0, fmt.Errorf("%w: message too long", ErrProtocol)
	}

	n := headerSize + (int(fields)+7)&^7 + int(body)
	if n > maxMessage {
		return 0, fmt.Errorf("%w: message too long", ErrProtocol)
	}

	return n, nil
}

func byteOrder(c byte) (binary.ByteOrder, error) {
	switch c {
	case 'l':
		return binary.LittleEndian, nil
	case 'B':
		return binary.BigEndian, nil
	}

	return nil, fmt.Errorf("%w: byte order %q", ErrProtocol, c)
}

func unmarshal(b []byte, fds []int) (*Message, error) {
	if len(b) < headerSize {
		return nil, short()
	}

	order, err := byteOrder(b[0])
	if err != nil {
		return nil, err
	}

	if b[3] != 1 {
		return nil, fmt.Errorf("%w: version %d", ErrProtocol, b[3])
	}

	m := &Message{Type: b[1], Flags: b[2], Serial: order.Uint32(b[8:])}
	if m.Serial == 0 {
		return nil, fmt.Errorf("%w: serial 0", ErrProtocol)
	}

	d := decoder{buf: b, pos: 12, order: order}

	fields, err := d.value("a(yv)")
	if err != nil {
		return nil, err
	}

	if err := d.pad(8); err != nil {
		return nil, err
	}

	if len(b)-d.pos != int(order.Uint32(b[4:])) {
		return nil, fmt.Errorf("%w: body length", ErrProtocol)
	}

	count := uint32(0)

	for _, f := range fields.([]any) {
		code, v := f.(Struct)[0].(byte), f.(Struct)[1].(Variant)

		want := map[byte]string{
			fieldPath: "o", fieldInterface: "s", fieldMember: "s", fieldErrorName: "s", fieldReplySerial: "u",
			fieldDestination: "s", fieldSender: "s", fieldSignature: "g", fieldUnixFDs: "u",
		}[code]

		if want == "" {
			continue
		}

		if v.Sig != want {
			return nil, fmt.Errorf("%w: header field %d is %q", ErrProtocol, code, v.Sig)
		}

		switch code {
		case fieldPath:
			m.Path = v.Value.(ObjectPath)
		case fieldInterface:
			m.Interface = v.Value.(string)
		case fieldMember:
			m.Member = v.Value.(string)
		case fieldErrorName:
			m.ErrorName = v.Value.(string)
		case fieldReplySerial:
			m.ReplySerial = v.Value.(uint32)
		case fieldDestination:
			m.Destination = v.Value.(string)
		case fieldSender:
			m.Sender = v.Value.(string)
		case fieldSignature:
			m.Signature = string(v.Value.(Signature))
		case fieldUnixFDs:
			count = v.Value.(uint32)
		}
	}

	if int64(count) != int64(len(fds)) {
		return nil, fmt.Errorf("%w: %d file descriptors, %d announced", ErrProtocol, len(fds), count)
	}

	missing := false

	switch m.Type {
	case TypeCall:
		missing = m.Path == "" || m.Member == ""
	case TypeSignal:
		missing = m.Path == "" || m.Interface == "" || m.Member == ""
	case TypeReturn:
		missing = m.ReplySerial == 0
	case TypeError:
		missing = m.ReplySerial == 0 || m.ErrorName == ""
	}

	if missing {
		return nil, fmt.Errorf("%w: required header field missing", ErrProtocol)
	}

	body := decoder{buf: b[d.pos:], order: order, fds: len(fds)}

	if m.Body, err = body.values(m.Signature); err != nil {
		return nil, err
	}

	if body.pos != len(body.buf) {
		return nil, fmt.Errorf("%w: body longer than its signature", ErrProtocol)
	}

	m.FDs = fds

	return m, nil
}
