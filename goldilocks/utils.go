package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"
)

var errRestricted = errors.New("Cannot access restricted resource")

var vaultNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func validateVault(targetVault string) error {
	if targetVault == "" {
		return errors.New("Vault name cannot be empty")
	}
	if !vaultNamePattern.MatchString(targetVault) {
		return fmt.Errorf("Invalid vault name '%s': only letters, digits, '_' and '-' are allowed", targetVault)
	}
	if targetVault == identityVaultName || strings.HasPrefix(targetVault, "__") {
		return errRestricted
	}
	return nil
}

func handleCreateVault(js jetstream.JetStream, ctx context.Context, cfg jetstream.KeyValueConfig) (string, error) {
	_, err := js.KeyValue(ctx, cfg.Bucket)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			if _, err := js.CreateKeyValue(ctx, cfg); err != nil {
				return "", fmt.Errorf("Error encountered while creating the vault:%w", err)
			}
			return fmt.Sprintf("Vault initialization of '%s' successful. Ready to engage", cfg.Bucket), nil
		}
		return "", fmt.Errorf("Cannot check the existence of the specified vault: %w", err)
	}
	return fmt.Sprintf("Vault '%s' already exists. Ready to engage", cfg.Bucket), nil
}

func handleAddSecret(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string, Key string, Value []byte, keys *masterKeys) (string, error) {
	if err := validateSecretName(Key); err != nil {
		return "", err
	}
	resolvedVaultName := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolvedVaultName)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before adding secrets.: %w", resolvedVaultName, err)
		}
		return "", fmt.Errorf("Publishing error: %w", err)
	}
	dek, err := getOrCreateVaultDEK(ctx, kv, resolvedVaultName, keys)
	if err != nil {
		return "", fmt.Errorf("Cannot fetch the vault's DEK, failed with error %w", err)
	}

	cipherText, err := Encrypt(Value, dek, secretAAD(resolvedVaultName, Key))
	clear(dek)
	if err != nil {
		return "", fmt.Errorf("Cannot encrypt the key :%s, failed with error %w", Key, err)
	}

	rev, err := kv.Create(ctx, Key, cipherText)
	if err != nil {
		return "", fmt.Errorf("Cannot publish secret '%s' to the specified vault '%s':%w\n", Key, resolvedVaultName, err)
	}
	return fmt.Sprintf("Successfully published secret '%s' to vault '%s' (Revision: %d)\n", Key, resolvedVaultName, rev), nil
}

func handleGetSecret(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string, Key string, keys *masterKeys) (string, error) {
	if err := validateSecretName(Key); err != nil {
		return "", err
	}
	resolvedVaultName := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolvedVaultName)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before fecthing secrets.: %w\n", targetVault, err)
		}
		return "", fmt.Errorf("Secret '%s' pull from vault '%s' failed: %w\n", Key, targetVault, err)

	}

	val, err := kv.Get(ctx, Key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return "", fmt.Errorf("key '%s' absent in vault '%s'", Key, resolvedVaultName)
		}
		return "", fmt.Errorf("Cannot fetch secret: '%s' to the specified vault: '%s'", Key, resolvedVaultName)
	}

	dek, err := getVaultDEK(ctx, kv, resolvedVaultName, keys)
	if err != nil {
		return "", fmt.Errorf("Cannot fetch the vault's DEK, failed with error %w", err)
	}

	plaintext, err := Decrypt(val.Value(), dek, secretAAD(resolvedVaultName, Key))
	clear(dek)
	if err != nil {
		return "", fmt.Errorf("Cannot perorm secret decryption, failed with error: %w", err)
	}
	return string(plaintext), nil

}

func handleUpdateSecret(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string, Key string, Value []byte, keys *masterKeys) (string, error) {
	if err := validateSecretName(Key); err != nil {
		return "", err
	}
	resolvedVaultName := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolvedVaultName)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before fecthing secrets.: %w\n", targetVault, err)
		}
		return "", fmt.Errorf("Secret '%s' pull from vault '%s' failed: %w\n", Key, targetVault, err)

	}

	val, err := kv.Get(ctx, Key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return "", fmt.Errorf("key '%s' absent in vault '%s'", Key, resolvedVaultName)
		}
		return "", fmt.Errorf("Cannot fetch secret: '%s' from the specified vault: '%s': %w", Key, resolvedVaultName, err)
	}
	dek, err := getVaultDEK(ctx, kv, resolvedVaultName, keys)
	if err != nil {
		return "", fmt.Errorf("Cannot fetch the vault's DEK, failed with error %w", err)
	}

	cipherText, err := Encrypt(Value, dek, secretAAD(resolvedVaultName, Key))
	clear(dek)
	if err != nil {
		return "", fmt.Errorf("Cannot encrypt the key :%s, failed with error %w", Key, err)
	}

	newrev, err := kv.Update(ctx, Key, cipherText, val.Revision())
	if err != nil {
		return "", fmt.Errorf("Revision mismatch aborting secret updation for key '%s' on vault '%s': %w\n", Key, resolvedVaultName, err)
	}
	return fmt.Sprintf("Secret updation for Key '%s' on vault '%s' successful. Revision incremented to '%d'", Key, resolvedVaultName, newrev), nil
}

func handlePurgeSecret(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string, Key string, forceFlag bool) (string, error) {
	if err := validateSecretName(Key); err != nil {
		return "", err
	}
	resolvedVaultName := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolvedVaultName)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before purging secrets.: %w\n", targetVault, err)
		}
		return "", fmt.Errorf("Couldn't detect the secret '%s''s presence in the vault '%s'  %w\n", Key, resolvedVaultName, err)

	}

	if forceFlag {
		err = kv.Purge(ctx, Key)
		if err != nil {
			return "", fmt.Errorf("failed to permanently purge key '%s': %w", Key, err)
		}
		return fmt.Sprintf("Key '%s' purged from the vault '%s'. Irreversible operation performed.", Key, targetVault), nil
	}

	entry, err := kv.Get(ctx, Key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return "", fmt.Errorf("key '%s' absent in vault '%s'. Failed with:%w", Key, resolvedVaultName, err)
		}
		return "", fmt.Errorf("Cannot fetch secret: '%s' from the specified vault: '%s'. Failed with %w", Key, resolvedVaultName, err)
	}

	err = kv.Delete(ctx, Key, jetstream.LastRevision(entry.Revision()))
	if err != nil {
		return "", fmt.Errorf("Revision mismatch. It is possible that the secret is updated since last read: %w", err)
	}

	return fmt.Sprintf("Key '%s' deleted successfully from vault '%s'", Key, resolvedVaultName), nil
}

func handleDestroyVault(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string) (string, error) {
	resolvedVaultName := vaultBucketName(targetMesh, targetVault)
	_, err := js.KeyValue(ctx, resolvedVaultName)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Specified vault: %s not found, failed with error: %w", targetVault, err)
		}
		return "", fmt.Errorf("Error encountered while destroying the vault:%w", err)

	}
	err = js.DeleteKeyValue(ctx, resolvedVaultName)
	if err != nil {
		return "", fmt.Errorf("Error deleting the vault '%s'. Failed with %w", resolvedVaultName, err)
	}

	return fmt.Sprintf("Vault '%s' deleted sucessfully.", resolvedVaultName), nil
}

func handleSecretInjection(nc *nats.Conn, ctx context.Context, goldcfg *GoldilocksConfig) ([]string, error) {
	entries, err := parseInjectList(goldcfg.INJECT)
	if err != nil {
		return nil, fmt.Errorf("Secret injection contract violation: %w", err)
	}
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(16)

	injected := make([]string, len(entries))
	for i, e := range entries {
		i, e := i, e // each goroutine gets its own copy (needed before Go 1.22)
		g.Go(func() error {
			value, err := workerGet(nc, ctx, goldcfg.Cluster, e.vault, e.key)
			if err != nil {
				return fmt.Errorf("Failed fetching key '%s' from vault '%s' for $%s: %w", e.key, e.vault, e.env, err)
			}
			injected[i] = e.env + "=" + value
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return injected, nil
}

func listAllVaults(js jetstream.JetStream, ctx context.Context, targetMesh string) ([]string, error) {
	vaults := make([]string, 0)
	iter := js.KeyValueStoreNames(ctx)
	prefix := targetMesh + "_"

	for name := range iter.Name() {
		if strings.HasPrefix(name, prefix) {
			vault := strings.TrimPrefix(name, prefix)
			if vault == identityVaultName {
				continue
			}
			vaults = append(vaults, vault)
		}
	}
	if err := iter.Error(); err != nil {
		return nil, fmt.Errorf("Failed to list all the vaults on the mesh '%s': %w", targetMesh, err)
	}
	return vaults, nil
}
