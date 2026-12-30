package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/nats-io/nats.go/jetstream"
)

const dekKeyName = "__DEK"

var errNoDek = errors.New("Vault has no DEK yet")

type VaultPayload struct {
	MasterKeyVersion uint32 `json:"master_key_version"`
	WrappedDEK       []byte `json:"wrapped_dek"`
}

func secretAAD(vault, key string) []byte {
	return []byte("goldilocks:vaultsecret:" + vault + "@" + key)
}

func dekAAD(vault string) []byte {
	return []byte("goldilocks:vault:" + vault + "@DEK")
}

func Encrypt(plaintext, key, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func Decrypt(ciphertext, key, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("Ciphertext too short for descryption")

	}

	nonce, payload := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, payload, aad)
	if err != nil {
		return nil, fmt.Errorf("Decryption failed. Invalid or tampered ciphertext, failed with error: %w", err)
	}

	return plaintext, nil

}

func generateKey() ([]byte, error) {
	key := make([]byte, 32) //256 bits

	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func sealKey(dek, wrappingKey, aad []byte) ([]byte, error) {
	wrappedDEK, err := Encrypt(dek, wrappingKey, aad)
	if err != nil {
		return nil, fmt.Errorf("Key wrapping failed with error: %w", err)
	}
	return wrappedDEK, nil
}

func unsealKey(wrappeddek, wrappingKey, aad []byte) ([]byte, error) {
	unwrappedDEK, err := Decrypt(wrappeddek, wrappingKey, aad)
	if err != nil {
		return nil, fmt.Errorf("Key unsealing failed with error: %w", err)
	}
	return unwrappedDEK, nil
}

func getVaultDEK(ctx context.Context, kv jetstream.KeyValue, bucket string, keys *masterKeys) ([]byte, error) {
	entry, err := kv.Get(ctx, dekKeyName)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return nil, errNoDek
	}
	if err != nil {
		return nil, fmt.Errorf("Cannot fetch the vault metadata, failed with error: %w", err)
	}
	var vaultPayload VaultPayload

	if err := json.Unmarshal(entry.Value(), &vaultPayload); err != nil {
		return nil, fmt.Errorf("Cannot decode vault DEK metadata: %w", err)
	}
	masterKey, err := keys.fetch(vaultPayload.MasterKeyVersion)
	if err != nil {
		return nil, fmt.Errorf("Cannot fetch the Master Key, failed with error %w", err)
	}
	unwrappedDEK, err := unsealKey(vaultPayload.WrappedDEK, masterKey, dekAAD(bucket))
	if err != nil {
		return nil, fmt.Errorf("Cannot unwrap vault DEK, failed with error: %w", err)
	}
	return unwrappedDEK, nil
}

func getOrCreateVaultDEK(ctx context.Context, kv jetstream.KeyValue, bucket string, keys *masterKeys) ([]byte, error) {
	dek, err := getVaultDEK(ctx, kv, bucket, keys)
	if !errors.Is(err, errNoDek) {
		return dek, err
	}
	dek, err = generateKey()
	if err != nil {
		return nil, fmt.Errorf("Encountered an error generating DEK for vault, failed with %w", err)
	}

	wrappedKey, err := sealKey(dek, keys.byVersion[keys.current], dekAAD(bucket))
	if err != nil {
		clear(dek)
		return nil, fmt.Errorf("Encounted an issue while wrapping the key, failed with error: %w", err)
	}

	payloadBytes, err := json.Marshal(&VaultPayload{MasterKeyVersion: keys.current, WrappedDEK: wrappedKey})
	if err != nil {
		clear(dek)
		return nil, fmt.Errorf("Cannot serialize vault metadata, failed with error: %w", err)
	}
	if _, err := kv.Create(ctx, dekKeyName, payloadBytes); err != nil {
		clear(dek)
		if errors.Is(err, jetstream.ErrKeyExists) {
			return getVaultDEK(ctx, kv, bucket, keys)
		}
		return nil, fmt.Errorf("Cannot store vault metadata, failed with error %w", err)
	}
	return dek, nil
}

func validateSecretName(key string) error {
	if key == "" {
		return errors.New("Secret name cannot be empty")
	}
	if key == dekKeyName {
		return fmt.Errorf("Operation Aborted: Forbidden secret touched, cannot alter a reserved name")
	}
	return nil
}
