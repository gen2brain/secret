package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
)

const algorithmDH = "dh-ietf1024-sha256-aes128-cbc-pkcs7"

var errCipher = errors.New("secret: the keyring sent a secret that does not decrypt")

var prime, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)

type exchange struct {
	private *big.Int
}

func newExchange() (*exchange, []byte, error) {
	limit := new(big.Int).Sub(prime, big.NewInt(3))

	x, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, nil, err
	}

	x.Add(x, big.NewInt(2))

	public := make([]byte, (prime.BitLen()+7)/8)
	new(big.Int).Exp(big.NewInt(2), x, prime).FillBytes(public)

	return &exchange{private: x}, public, nil
}

func (e *exchange) key(peer []byte) (key []byte, short bool, err error) {
	y := new(big.Int).SetBytes(peer)
	if y.Cmp(big.NewInt(1)) <= 0 || y.Cmp(new(big.Int).Sub(prime, big.NewInt(1))) >= 0 {
		return nil, false, errors.New("secret: the keyring sent an invalid public key")
	}

	shared := make([]byte, (prime.BitLen()+7)/8)
	new(big.Int).Exp(y, e.private, prime).FillBytes(shared)

	key, err = hkdf.Key(sha256.New, shared, nil, "", 16)

	return key, shared[0] == 0, err
}

func seal(key, plain []byte) (iv, sealed []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}

	iv = make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, err
	}

	pad := aes.BlockSize - len(plain)%aes.BlockSize
	sealed = make([]byte, len(plain)+pad)
	copy(sealed, plain)

	for i := len(plain); i < len(sealed); i++ {
		sealed[i] = byte(pad)
	}

	cipher.NewCBCEncrypter(block, iv).CryptBlocks(sealed, sealed)

	return iv, sealed, nil
}

func unseal(key, iv, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	if len(iv) != aes.BlockSize || len(sealed) == 0 || len(sealed)%aes.BlockSize != 0 {
		return nil, errCipher
	}

	plain := make([]byte, len(sealed))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, sealed)

	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > aes.BlockSize {
		return nil, errCipher
	}

	for _, b := range plain[len(plain)-pad:] {
		if int(b) != pad {
			return nil, errCipher
		}
	}

	return plain[:len(plain)-pad], nil
}
