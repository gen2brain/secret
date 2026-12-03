//go:build darwin

package secret

import (
	"runtime"
	"sync"
	"unsafe"
)

const cfStringEncodingUTF8 = 0x08000100

//go:linkname syscall6 syscall.syscall6
func syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2, err uintptr)

//go:nosplit
func call(fn uintptr, args ...uintptr) uintptr {
	var a [6]uintptr
	for i, v := range args {
		a[i] = v
	}

	r, _, _ := syscall6(fn, a[0], a[1], a[2], a[3], a[4], a[5])

	return r
}

func pointer(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

func cfString(s string) uintptr {
	if s == "" {
		return call(fnCFStringCreateWithBytes, 0, 0, 0, cfStringEncodingUTF8, 0)
	}

	b := []byte(s)
	r := call(fnCFStringCreateWithBytes, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), cfStringEncodingUTF8, 0)
	runtime.KeepAlive(b)

	return r
}

func goString(ref uintptr) string {
	if ref == 0 {
		return ""
	}

	n := call(fnCFStringGetMaximumSizeForEncoding, call(fnCFStringGetLength, ref), cfStringEncodingUTF8) + 1
	b := make([]byte, n)

	if call(fnCFStringGetCString, ref, uintptr(unsafe.Pointer(&b[0])), n, cfStringEncodingUTF8)&0xFF == 0 {
		return ""
	}

	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}

	return string(b)
}

func cfData(b []byte) uintptr {
	if len(b) == 0 {
		return call(fnCFDataCreateWithBytesNoCopy, 0, uintptr(unsafe.Pointer(&empty[0])), 0, sym.allocatorNull)
	}

	r := call(fnCFDataCreate, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	runtime.KeepAlive(b)

	return r
}

func goBytes(ref uintptr) []byte {
	n := call(fnCFDataGetLength, ref)
	if n == 0 {
		return []byte{}
	}

	out := make([]byte, n)
	copy(out, unsafe.Slice((*byte)(pointer(call(fnCFDataGetBytePtr, ref))), n))

	return out
}

func cfRelease(ref uintptr) {
	if ref != 0 {
		call(fnCFRelease, ref)
	}
}

func symbol(name string) uintptr {
	b := append([]byte(name), 0)
	r := call(fndlsym, ^uintptr(1), uintptr(unsafe.Pointer(&b[0])))
	runtime.KeepAlive(b)

	return r
}

func constant(name string) uintptr {
	p := symbol(name)
	if p == 0 {
		return 0
	}

	return *(*uintptr)(pointer(p))
}

var (
	empty   [1]byte
	symOnce sync.Once
	symOK   bool
	sym     struct {
		keyCallbacks, valueCallbacks, allocatorNull                  uintptr
		class, genericPassword, service, account, label, description uintptr
		valueData, returnData, matchLimit, matchLimitOne, yes        uintptr
	}
)

func symbols() bool {
	symOnce.Do(func() {
		sym.keyCallbacks = symbol("kCFTypeDictionaryKeyCallBacks")
		sym.valueCallbacks = symbol("kCFTypeDictionaryValueCallBacks")
		sym.allocatorNull = constant("kCFAllocatorNull")
		sym.class = constant("kSecClass")
		sym.genericPassword = constant("kSecClassGenericPassword")
		sym.service = constant("kSecAttrService")
		sym.account = constant("kSecAttrAccount")
		sym.label = constant("kSecAttrLabel")
		sym.description = constant("kSecAttrDescription")
		sym.valueData = constant("kSecValueData")
		sym.returnData = constant("kSecReturnData")
		sym.matchLimit = constant("kSecMatchLimit")
		sym.matchLimitOne = constant("kSecMatchLimitOne")
		sym.yes = constant("kCFBooleanTrue")

		symOK = true

		for _, v := range []uintptr{sym.keyCallbacks, sym.valueCallbacks, sym.allocatorNull, sym.class, sym.genericPassword, sym.service, sym.account, sym.label, sym.description, sym.valueData, sym.returnData, sym.matchLimit, sym.matchLimitOne, sym.yes} {
			symOK = symOK && v != 0
		}
	})

	return symOK
}

type dictionary struct {
	keys   []uintptr
	values []any
}

func (d *dictionary) put(key uintptr, value any) *dictionary {
	d.keys = append(d.keys, key)
	d.values = append(d.values, value)

	return d
}

func (d *dictionary) create() uintptr {
	refs := make([]uintptr, len(d.values))

	var owned []uintptr

	for i, v := range d.values {
		switch v := v.(type) {
		case uintptr:
			refs[i] = v
		case string:
			refs[i] = cfString(v)
			owned = append(owned, refs[i])
		case []byte:
			refs[i] = cfData(v)
			owned = append(owned, refs[i])
		}
	}

	r := call(fnCFDictionaryCreate, 0, uintptr(unsafe.Pointer(&d.keys[0])), uintptr(unsafe.Pointer(&refs[0])), uintptr(len(refs)), sym.keyCallbacks, sym.valueCallbacks)
	runtime.KeepAlive(d)
	runtime.KeepAlive(refs)

	for _, v := range owned {
		cfRelease(v)
	}

	return r
}
