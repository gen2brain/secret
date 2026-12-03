package secret

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"math/big"
	"testing"
)

func TestExchange(t *testing.T) {
	a, pa, err := newExchange()
	if err != nil {
		t.Fatal(err)
	}

	b, pb, err := newExchange()
	if err != nil {
		t.Fatal(err)
	}

	ka, sa, err := a.key(pb)
	if err != nil {
		t.Fatal(err)
	}

	kb, sb, err := b.key(pa)
	if err != nil {
		t.Fatal(err)
	}

	if len(ka) != 16 || !bytes.Equal(ka, kb) || sa != sb || len(pa) != 128 || len(pb) != 128 {
		t.Errorf("keys %x and %x, short %v and %v, public %d and %d bytes", ka, kb, sa, sb, len(pa), len(pb))
	}

	if prime.BitLen() != 1024 || !prime.ProbablyPrime(20) {
		t.Error("the group prime is wrong")
	}

	for _, bad := range []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(prime, big.NewInt(1)), prime, new(big.Int).Add(prime, big.NewInt(5))} {
		if _, _, err := a.key(bad.Bytes()); err == nil {
			t.Errorf("public key %x accepted", bad)
		}
	}
}

func TestSeal(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 16)

	for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 1000} {
		plain := bytes.Repeat([]byte{byte(n)}, n)

		iv, sealed, err := seal(key, plain)
		if err != nil {
			t.Fatal(err)
		}

		if len(iv) != 16 || len(sealed) != (n/16+1)*16 {
			t.Errorf("%d bytes: iv %d, sealed %d", n, len(iv), len(sealed))
		}

		got, err := unseal(key, iv, sealed)
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%d bytes: %x, %v", n, got, err)
		}

		if _, err := unseal(key, iv[:15], sealed); err == nil {
			t.Errorf("%d bytes: short iv accepted", n)
		}

		if _, err := unseal(key, iv, sealed[:len(sealed)-1]); err == nil {
			t.Errorf("%d bytes: ragged ciphertext accepted", n)
		}
	}

	if _, err := unseal(key, make([]byte, 16), nil); err == nil {
		t.Error("empty ciphertext accepted")
	}

	block, _ := aes.NewCipher(key)

	for _, tail := range [][]byte{{0}, {17}, {3, 2, 3}, {1, 2}} {
		plain := append(bytes.Repeat([]byte{9}, 16-len(tail)), tail...)
		iv := make([]byte, 16)
		sealed := make([]byte, 16)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(sealed, plain)

		if _, err := unseal(key, iv, sealed); err == nil {
			t.Errorf("padding %v accepted", tail)
		}
	}
}
