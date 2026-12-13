package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
)

type EncryptedPayload struct {
	Ciphertext []byte
	Nonce      []byte
	AuthTag    []byte
}

func Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return EncryptedPayload{}, err
	}

	aesd, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, err
	}

	nonce := make([]byte, aesd.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return EncryptedPayload{}, err
	}

	ciphertext := aesd.Seal(nil, nonce, plaintext, nil)
	authTag := ciphertext[len(ciphertext)-aesd.Overhead():]
	ciphertext = ciphertext[:len(ciphertext)-aesd.Overhead()]

	return EncryptedPayload{
		Ciphertext: ciphertext,
		Nonce:      nonce,
		AuthTag:    authTag,
	}, nil
}

func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	if len(payload.Nonce) != 12 || len(payload.AuthTag) != 16 {
		return nil, errors.New("invalid encrypted payload")
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	sealed := make([]byte, 0, len(payload.Ciphertext)+len(payload.AuthTag))
	sealed = append(sealed, payload.Ciphertext...)
	sealed = append(sealed, payload.AuthTag...)
	return aesgcm.Open(nil, payload.Nonce, sealed, nil)
}
