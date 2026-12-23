package main

import (
	"testing"
)

func TestEncryption(t *testing.T) {
	masterKey, err := generateKey()
	if err != nil {
		t.Log(err)
	}
	t.Logf("Master key: %s", string(masterKey))
	dek, err := generateKey()
	if err != nil {
		t.Log(err)
	}
	t.Logf("DEK:%s", string(dek))

	plaintext := []byte("apple")
	ciphertext, err := Encrypt(plaintext, dek, []byte("billing/fruit"))
	if err != nil {
		t.Log(err)
	}
	t.Log(string(ciphertext))

	wrappeddek, _ := sealKey(dek, masterKey, []byte("billing"))
	t.Logf("Wrapped dek: %s", string(wrappeddek))

	unwrappeddek, _ := unsealKey(wrappeddek, masterKey, []byte("billing"))
	t.Logf("Unwrapped dek:%s", string(unwrappeddek))

	decrypted, err := Decrypt(ciphertext, unwrappeddek, []byte("billing/veggie"))
	if err != nil {
		t.Log(err)
	}
	t.Log(string(decrypted))
}
