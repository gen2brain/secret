package secret

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

const (
	credGeneric      = 1
	credPersistLocal = 2
	credMaxBlob      = 5 * 512
	credMaxTarget    = 32767

	errnoNotFound  = syscall.Errno(1168)
	errnoNoSession = syscall.Errno(1312)

	masterSize   = 32
	prefixMaster = ":master:"
	prefixChunk  = ":chunk:"
	mutexName    = `Local\secret-go`

	chunkMagic  = "secret-go chunks\x00"
	chunkGen    = 8
	chunkHeader = len(chunkMagic) + 4 + 8 + sha256.Size + chunkGen
	maxChunks   = 1 << 16
	maxUser     = 512

	waitObject0   = 0
	waitAbandoned = 0x80
	waitTimeout   = 0x102
	mutexPoll     = 50
)

var (
	advapi32      = syscall.NewLazyDLL("advapi32.dll")
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	procWrite     = advapi32.NewProc("CredWriteW")
	procRead      = advapi32.NewProc("CredReadW")
	procDelete    = advapi32.NewProc("CredDeleteW")
	procFree      = advapi32.NewProc("CredFree")
	procEnumerate = advapi32.NewProc("CredEnumerateW")
	procMutex     = kernel32.NewProc("CreateMutexW")
	procWait      = kernel32.NewProc("WaitForSingleObject")
	procRelease   = kernel32.NewProc("ReleaseMutex")
)

type credential struct {
	flags          uint32
	typ            uint32
	targetName     *uint16
	comment        *uint16
	lastWritten    [2]uint32
	blobSize       uint32
	blob           *byte
	persist        uint32
	attributeCount uint32
	attributes     uintptr
	targetAlias    *uint16
	userName       *uint16
}

type vault struct{}

func open(ctx context.Context) (backend, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var (
		count uint32
		list  uintptr
	)

	filter, _ := syscall.UTF16PtrFromString(prefixMaster + "*")

	ok, _, err := procEnumerate.Call(uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&list)))
	if ok != 0 {
		procFree.Call(list)

		return vault{}, nil
	}

	if err == errnoNotFound {
		return vault{}, nil
	}

	return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
}

func (vault) close() error { return nil }

func canonical(r rune) rune {
	best, lower := r, unicode.ToLower(r) == r

	for x := unicode.SimpleFold(r); x != r; x = unicode.SimpleFold(x) {
		if l := unicode.ToLower(x) == x; l && !lower || l == lower && x < best {
			best, lower = x, l
		}
	}

	return best
}

func fold(s string) string {
	var b strings.Builder

	for _, r := range s {
		switch {
		case r == '^':
			b.WriteString("^^")
		case r == canonical(r) && canonical(unicode.ToUpper(r)) == r:
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteByte('^')
			b.WriteRune(r + 'a' - 'A')
		default:
			fmt.Fprintf(&b, "^{%x}", r)
		}
	}

	return b.String()
}

func target(service, account string) (string, error) {
	if service == "" || !utf8.ValidString(service) || !utf8.ValidString(account) || strings.ContainsRune(service+account, 0) {
		return "", errors.New("secret: service and account must be UTF-8 without NUL, service not empty")
	}

	name := fold(strings.NewReplacer(`\`, `\\`, `:`, `\:`).Replace(service)) + ":" + fold(account)
	if len(name) > credMaxTarget/4 {
		return "", errors.New("secret: service and account are too long")
	}

	return name, nil
}

func write(name, user string, blob []byte) error {
	t, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}

	u, _ := syscall.UTF16FromString(user)
	if len(u) > maxUser+1 {
		u = []uint16{0}
	}

	cred := credential{typ: credGeneric, targetName: t, persist: credPersistLocal, userName: &u[0], blobSize: uint32(len(blob))}
	if len(blob) > 0 {
		cred.blob = &blob[0]
	}

	ok, _, err := procWrite.Call(uintptr(unsafe.Pointer(&cred)), 0)
	runtime.KeepAlive(blob)

	if ok == 0 {
		return mapped(err)
	}

	return nil
}

func read(name string) ([]byte, error) {
	t, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}

	var p *credential

	ok, _, err := procRead.Call(uintptr(unsafe.Pointer(t)), credGeneric, 0, uintptr(unsafe.Pointer(&p)))
	if ok == 0 {
		return nil, mapped(err)
	}

	defer procFree.Call(uintptr(unsafe.Pointer(p)))

	if p.blobSize == 0 || p.blob == nil {
		return []byte{}, nil
	}

	return bytes.Clone(unsafe.Slice(p.blob, p.blobSize)), nil
}

func erase(name string) error {
	t, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}

	ok, _, err := procDelete.Call(uintptr(unsafe.Pointer(t)), credGeneric, 0)
	if ok == 0 {
		return mapped(err)
	}

	return nil
}

func mapped(err error) error {
	switch err {
	case errnoNotFound:
		return ErrNotFound
	case errnoNoSession:
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}

	return err
}

func chunk(name, gen string, i int) string {
	return fmt.Sprintf("%s%s:%s:%d", prefixChunk, name, gen, i)
}

func chunks(blob []byte) (int, bool) {
	if len(blob) != chunkHeader || string(blob[:len(chunkMagic)]) != chunkMagic {
		return 0, false
	}

	n := binary.LittleEndian.Uint32(blob[len(chunkMagic):])

	return int(n), n > 0 && n <= maxChunks
}

func generation(head []byte) string {
	return hex.EncodeToString(head[chunkHeader-chunkGen:])
}

func list(prefix string) ([]string, error) {
	filter, err := syscall.UTF16PtrFromString(prefix + "*")
	if err != nil {
		return nil, err
	}

	var (
		count uint32
		creds **credential
	)

	ok, _, err := procEnumerate.Call(uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&creds)))
	if ok == 0 {
		if err == errnoNotFound {
			return nil, nil
		}

		return nil, mapped(err)
	}

	defer procFree.Call(uintptr(unsafe.Pointer(creds)))

	var names []string

	for _, c := range unsafe.Slice(creds, count) {
		if name := text(c.targetName); strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}

	return names, nil
}

func text(p *uint16) string {
	if p == nil {
		return ""
	}

	n := 0
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}

	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

func part(suffix string) (string, bool) {
	gen, index, ok := strings.Cut(suffix, ":")
	if !ok || len(gen) != 2*chunkGen || index == "" || strings.Trim(gen, "0123456789abcdef") != "" || strings.Trim(index, "0123456789") != "" {
		return "", false
	}

	return gen, true
}

func sweep(name, keep string) error {
	prefix := prefixChunk + name + ":"

	names, err := list(prefix)
	if err != nil {
		return err
	}

	for _, n := range names {
		gen, ok := part(n[len(prefix):])
		if !ok || gen == keep {
			continue
		}

		if err := erase(n); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}

	return nil
}

func store(name, user string, secret []byte) error {
	if _, split := chunks(secret); len(secret) <= credMaxBlob && !split {
		if err := write(name, user, secret); err != nil {
			return err
		}

		return sweep(name, "")
	}

	n := max((len(secret)+credMaxBlob-1)/credMaxBlob, 1)
	if n > maxChunks {
		return errors.New("secret: the secret is too large")
	}

	head := make([]byte, 0, chunkHeader)
	head = append(head, chunkMagic...)
	head = binary.LittleEndian.AppendUint32(head, uint32(n))
	head = binary.LittleEndian.AppendUint64(head, uint64(len(secret)))
	sum := sha256.Sum256(secret)
	head = append(head, sum[:]...)
	head = head[:chunkHeader]

	if _, err := rand.Read(head[chunkHeader-chunkGen:]); err != nil {
		return err
	}

	gen := generation(head)

	for i := range n {
		if err := write(chunk(name, gen, i), user, secret[i*credMaxBlob:min((i+1)*credMaxBlob, len(secret))]); err != nil {
			return err
		}
	}

	if err := write(name, user, head); err != nil {
		return err
	}

	return sweep(name, gen)
}

func assemble(name string, head []byte, n int) ([]byte, error) {
	size := binary.LittleEndian.Uint64(head[len(chunkMagic)+4:])
	if size > uint64(n)*credMaxBlob {
		return nil, errors.New("secret: the stored secret is damaged")
	}

	gen := generation(head)
	out := make([]byte, 0, size)

	for i := range n {
		part, err := read(chunk(name, gen, i))
		if err != nil {
			return nil, fmt.Errorf("secret: the stored secret is damaged: part %d: %v", i, err)
		}

		out = append(out, part...)
	}

	if sum := sha256.Sum256(out); uint64(len(out)) != size || !bytes.Equal(sum[:], head[len(chunkMagic)+12:len(chunkMagic)+12+sha256.Size]) {
		return nil, errors.New("secret: the stored secret is damaged")
	}

	return out, nil
}

func load(name string) ([]byte, error) {
	head, err := read(name)
	if err != nil {
		return nil, err
	}

	n, split := chunks(head)
	if !split {
		return head, nil
	}

	return assemble(name, head, n)
}

func (vault) set(ctx context.Context, service, account string, secret []byte) error {
	name, err := target(service, account)
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return exclusive(ctx, func() error { return store(name, account, secret) })
}

func (vault) get(ctx context.Context, service, account string) ([]byte, error) {
	name, err := target(service, account)
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var out []byte

	err = exclusive(ctx, func() error {
		out, err = load(name)

		return err
	})

	return out, err
}

func (vault) remove(ctx context.Context, service, account string) error {
	name, err := target(service, account)
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return exclusive(ctx, func() error {
		err := erase(name)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}

		if swept := sweep(name, ""); swept != nil {
			return swept
		}

		return err
	})
}

func exclusive(ctx context.Context, f func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	name, _ := syscall.UTF16PtrFromString(mutexName)

	h, _, err := procMutex.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return err
	}

	defer syscall.CloseHandle(syscall.Handle(h))

	for {
		r, _, err := procWait.Call(h, mutexPoll)

		switch r {
		case waitObject0, waitAbandoned:
			defer procRelease.Call(h)

			return f()
		case waitTimeout:
			if err := ctx.Err(); err != nil {
				return err
			}
		default:
			return err
		}
	}
}

func (vault) master(ctx context.Context, app string) ([]byte, error) {
	if app == "" || !utf8.ValidString(app) || strings.ContainsRune(app, 0) {
		return nil, errors.New("secret: the application name must be UTF-8 without NUL and not empty")
	}

	name := prefixMaster + fold(app)

	var out []byte

	err := exclusive(ctx, func() error {
		value, err := read(name)
		if err == nil {
			if len(value) != masterSize {
				return fmt.Errorf("secret: the stored master secret of %q has %d bytes", app, len(value))
			}

			out = value

			return nil
		}

		if !errors.Is(err, ErrNotFound) {
			return err
		}

		fresh := make([]byte, masterSize)
		if _, err := rand.Read(fresh); err != nil {
			return err
		}

		if err := write(name, app, fresh); err != nil {
			return err
		}

		out = fresh

		return nil
	})

	return out, err
}
