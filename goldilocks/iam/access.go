package iam

// Unauthorized Access:Requires elevated privileges to touch this entity

// Policies say what can be done: [who, vault, action]. The “who” can be a role or a user.
// Groupings say who has which role: [user, role, vault]. They connect a user to a role.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	tokenPrefix = "gldlks_"
	TokenEnvVar = "GOLDILOCKS_TOKEN"
)

var (
	tokenPattern    = regexp.MustCompile(`^gldlks_[0-9a-f]{64}$`)
	meshNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

func generateAuthToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "gldlks_" + hex.EncodeToString(raw), nil
}

func HandleSeeding() (string, error) {
	return "Seeding successful.", nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func NewToken() (string, error) {
	return generateAuthToken()
}

func ValidateTokenFormat(token string) error {
	if !tokenPattern.MatchString(token) {
		return errors.New("Malformed token: expected gldlks_ followed by 64 hex characters")
	}
	return nil
}

func TokenPath(mesh string) (string, error) {
	if !meshNamePattern.MatchString(mesh) {
		return "", fmt.Errorf("Invalid mesh name '%s'", mesh)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("Cannot locate the user config directory: %w", err)
	}
	return filepath.Join(dir, "goldilocks", "tokens", mesh), nil
}

func SaveToken(mesh, token string) (string, error) {
	token = strings.TrimSpace(token)
	if err := ValidateTokenFormat(token); err != nil {
		return "", err
	}
	path, err := TokenPath(mesh)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write([]byte(token + "\n")); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, nil
}

func LoadToken(mesh string) (string, error) {
	if t := strings.TrimSpace(os.Getenv(TokenEnvVar)); t != "" {
		return t, ValidateTokenFormat(t)
	}
	path, err := TokenPath(mesh)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("No access token for mesh '%s'. Run 'goldilocks set-seed %s' or set %s", mesh, mesh, TokenEnvVar)
	}
	if err != nil {
		return "", fmt.Errorf("Cannot read the access token: %w", err)
	}
	token := strings.TrimSpace(string(data))
	return token, ValidateTokenFormat(token)
}
