package main

import (
	"context"
	"errors"
	"fmt"
	"goldilocks/iam"

	"github.com/nats-io/nats.go/jetstream"
)

const (
	identityVaultName = "IDENTITY_PALACE"
	identityStateKey  = "state"
)

type identityStore struct {
	js     jetstream.JetStream
	bucket string
	keys   *masterKeys
	kv     jetstream.KeyValue
}

func identityAAD(bucket string) []byte {
	return []byte("goldilocks:iam:" + bucket + "@state")
}

func identityBucketName(mesh string) string {
	return vaultBucketName(mesh, identityVaultName)
}
func newIdentityStore(js jetstream.JetStream, mesh string, keys *masterKeys) *identityStore {
	return &identityStore{js: js, bucket: identityBucketName(mesh), keys: keys}
}

func (s *identityStore) open(ctx context.Context) (jetstream.KeyValue, error) {
	if s.kv != nil {
		return s.kv, nil
	}
	kv, err := s.js.KeyValue(ctx, s.bucket)
	if errors.Is(err, jetstream.ErrBucketNotFound) {
		return nil, iam.ErrNotInitialized
	}
	if err != nil {
		return nil, fmt.Errorf("Cannot open the identity store: %w", err)
	}
	s.kv = kv
	return kv, nil
}

func (s *identityStore) Load(ctx context.Context) ([]byte, uint64, error) {
	kv, err := s.open(ctx)
	if err != nil {
		return nil, 0, err
	}
	entry, err := kv.Get(ctx, identityStateKey)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return nil, 0, iam.ErrNotInitialized
	}
	if err != nil {
		return nil, 0, fmt.Errorf("Cannot read the identity store: %w", err)
	}
	dek, err := getVaultDEK(ctx, kv, s.bucket, s.keys)
	if err != nil {
		return nil, 0, err
	}
	defer clear(dek)
	plaintext, err := Decrypt(entry.Value(), dek, identityAAD(s.bucket))
	if err != nil {
		return nil, 0, fmt.Errorf("Identity store failed integrity check: %w", err)
	}
	return plaintext, entry.Revision(), nil
}

func (s *identityStore) Save(ctx context.Context, data []byte, expectedRevision uint64) (uint64, error) {
	kv, err := s.open(ctx)
	if err != nil {
		return 0, err
	}
	dek, err := getOrCreateVaultDEK(ctx, kv, s.bucket, s.keys)
	if err != nil {
		return 0, err
	}
	cipherText, err := Encrypt(data, dek, identityAAD(s.bucket))
	clear(dek)
	if err != nil {
		return 0, err
	}

	var rev uint64
	if expectedRevision == 0 {
		rev, err = kv.Create(ctx, identityStateKey, cipherText)
	} else {
		rev, err = kv.Update(ctx, identityStateKey, cipherText, expectedRevision)
	}
	if errors.Is(err, jetstream.ErrKeyExists) {
		return 0, iam.ErrConflict
	}
	if err != nil {
		return 0, fmt.Errorf("Cannot write the identity store: %w", err)
	}
	return rev, nil
}

func bootstrapIdentity(js jetstream.JetStream, ctx context.Context, mesh string, nodeCount int, keys *masterKeys, rootToken string) error {
	replicas := identityReplicas(nodeCount)
	cfg := jetstream.KeyValueConfig{
		Bucket:   identityBucketName(mesh),
		Replicas: replicas,
		Storage:  jetstream.FileStorage,
	}
	if _, err := handleCreateVault(js, ctx, cfg); err != nil {
		return err
	}
	return iam.BootstrapWithToken(ctx, newIdentityStore(js, mesh, keys), iam.RootUser, rootToken)
}
