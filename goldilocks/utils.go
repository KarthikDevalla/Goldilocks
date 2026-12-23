package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"
	"regexp"
	"strings"
)

var restrictedEntity = errors.New("Cannot access restricted resource")

var vaultNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func validateVault(targetVault string) error {
	if targetVault == "" {
		return errors.New("Vault name cannot be empty")
	}
	if !vaultNamePattern.MatchString(targetVault) {
		return fmt.Errorf("Invalid vault name '%s': only letters, digits, '_' and '-' are allowed", targetVault)
	}
	if targetVault == identityVaultName || strings.HasPrefix(targetVault, "__") {
		return restrictedEntity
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
	resolved_vault_name := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolved_vault_name)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before adding secrets.: %w", resolved_vault_name, err)
		}
		return "", fmt.Errorf("Publishing error: %w", err)
	}
	dek, err := getOrCreateVaultDEK(ctx, kv, resolved_vault_name, keys)
	if err != nil {
		return "", fmt.Errorf("Cannot fetch the vault's DEK, failed with error %w", err)
	}

	cipherText, err := Encrypt(Value, dek, secretAAD(resolved_vault_name, Key))
	clear(dek)
	if err != nil {
		return "", fmt.Errorf("Cannot encrypt the key :%s, failed with error %w", Key, err)
	}

	rev, err := kv.Create(ctx, Key, cipherText)
	if err != nil {
		return "", fmt.Errorf("Cannot publish secret '%s' to the specified vault '%s':%w\n", Key, resolved_vault_name, err)
	}
	return fmt.Sprintf("Successfully published secret '%s' to vault '%s' (Revision: %d)\n", Key, resolved_vault_name, rev), nil
}

func handleGetSecret(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string, Key string, keys *masterKeys) (string, error) {
	if err := validateSecretName(Key); err != nil {
		return "", err
	}
	resolved_vault_name := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolved_vault_name)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before fecthing secrets.: %w\n", targetVault, err)
		}
		return "", fmt.Errorf("Secret '%s' pull from vault '%s' failed: %w\n", Key, targetVault, err)

	}

	val, err := kv.Get(ctx, Key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return "", fmt.Errorf("key '%s' absent in vault '%s'", Key, resolved_vault_name)
		}
		return "", fmt.Errorf("Cannot fetch secret: '%s' to the specified vault: '%s'", Key, resolved_vault_name)
	}

	dek, err := getVaultDEK(ctx, kv, resolved_vault_name, keys)
	if err != nil {
		return "", fmt.Errorf("Cannot fetch the vault's DEK, failed with error %w", err)
	}

	plaintext, err := Decrypt(val.Value(), dek, secretAAD(resolved_vault_name, Key))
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
	resolved_vault_name := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolved_vault_name)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before fecthing secrets.: %w\n", targetVault, err)
		}
		return "", fmt.Errorf("Secret '%s' pull from vault '%s' failed: %w\n", Key, targetVault, err)

	}

	val, err := kv.Get(ctx, Key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return "", fmt.Errorf("key '%s' absent in vault '%s'", Key, resolved_vault_name)
		}
		return "", fmt.Errorf("Cannot fetch secret: '%s' from the specified vault: '%s': %w", Key, resolved_vault_name, err)
	}
	dek, err := getVaultDEK(ctx, kv, resolved_vault_name, keys)
	if err != nil {
		return "", fmt.Errorf("Cannot fetch the vault's DEK, failed with error %w", err)
	}

	cipherText, err := Encrypt(Value, dek, secretAAD(resolved_vault_name, Key))
	clear(dek)
	if err != nil {
		return "", fmt.Errorf("Cannot encrypt the key :%s, failed with error %w", Key, err)
	}

	newrev, err := kv.Update(ctx, Key, cipherText, val.Revision())
	if err != nil {
		return "", fmt.Errorf("Revision mismatch aborting secret updation for key '%s' on vault '%s': %w\n", Key, resolved_vault_name, err)
	}
	return fmt.Sprintf("Secret updation for Key '%s' on vault '%s' successful. Revision incremented to '%d'", Key, resolved_vault_name, newrev), nil
}

func handlePurgeSecret(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string, Key string, forceFlag bool) (string, error) {
	if err := validateSecretName(Key); err != nil {
		return "", err
	}
	resolved_vault_name := vaultBucketName(targetMesh, targetVault)
	kv, err := js.KeyValue(ctx, resolved_vault_name)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Vault: '%s' not found. Please initialize the vault before purging secrets.: %w\n", targetVault, err)
		}
		return "", fmt.Errorf("Couldn't detect the secret '%s''s presence in the vault '%s'  %w\n", Key, resolved_vault_name, err)

	}

	if forceFlag {
		err = kv.Purge(ctx, Key)
		if err != nil {
			return "", fmt.Errorf("failed to permanently purge key '%s': %w", Key, err)
		}
		return fmt.Sprintf("Key purged. Irreversible operation performed."), nil
	}

	entry, err := kv.Get(ctx, Key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return "", fmt.Errorf("key '%s' absent in vault '%s'. Failed with:%w", Key, resolved_vault_name, err)
		}
		return "", fmt.Errorf("Cannot fetch secret: '%s' from the specified vault: '%s'. Failed with %w", Key, resolved_vault_name, err)
	}

	err = kv.Delete(ctx, Key, jetstream.LastRevision(entry.Revision()))
	if err != nil {
		return "", fmt.Errorf("Revision mismatch. It is possible that the secret is updated since last read: %w", err)
	}

	return fmt.Sprintf("Key '%s' deleted successfully from vault '%s'", Key, resolved_vault_name), nil
}

func handleDestroyVault(js jetstream.JetStream, ctx context.Context, targetMesh string, targetVault string) (string, error) {
	resolved_vault_name := vaultBucketName(targetMesh, targetVault)
	_, err := js.KeyValue(ctx, resolved_vault_name)
	if err != nil {
		if errors.Is(err, jetstream.ErrBucketNotFound) {
			return "", fmt.Errorf("Specified vault: %s not found, failed with error: %w", targetVault, err)
		}
		return "", fmt.Errorf("Error encountered while destroying the vault:%w", err)

	}
	err = js.DeleteKeyValue(ctx, resolved_vault_name)
	if err != nil {
		return "", fmt.Errorf("Error deleting the vault '%s'. Failed with %w", resolved_vault_name, err)
	}

	return fmt.Sprintf("Vault '%s' deleted sucessfully.", resolved_vault_name), nil
}

func handleSecretInjection(nc *nats.Conn, ctx context.Context, goldcfg *GoldilocksConfig) ([]string, error) {
	InjectionList := goldcfg.INJECT

	isValid, err := validateInjectionList(InjectionList)
	if !isValid {
		return nil, fmt.Errorf("Secret injection contract violation, failed with %w", err)
	}
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(16)

	injected := make([]string, len(InjectionList))

	for i, injection := range InjectionList {
		g.Go(func() error {
			parts := strings.SplitN(injection, ".", 2)
			vault := parts[0]
			key := parts[1]

			if err := validateSecretName(key); err != nil {
				return fmt.Errorf("INJECT entry '%s': %w", injection, err)
			}

			value, err := workerGet(nc, ctx, goldcfg.Cluster, vault, key)
			if err != nil {
				return fmt.Errorf("Failed fecthing the key: '%s' from vault: '%s', \nfailed with error: %w", key, vault, err)
			}
			injected[i] = key + "=" + value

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
