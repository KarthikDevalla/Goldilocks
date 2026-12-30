// Package iam decides who may do what on a mesh: users and their access
// tokens, roles, and per-vault permissions, checked by the workers.
package iam

// Access tokens: how users prove who they are to the workers.
//
// A token is "gldlks_" followed by 64 hex characters (32 random bytes). The
// identity store keeps only its SHA-256; the user keeps the token itself,
// in GOLDILOCKS_TOKEN or in a file written by 'goldilocks set-seed'.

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

	"goldilocks/durable"
)

const (
	tokenPrefix = "gldlks_"
	TokenEnvVar = "GOLDILOCKS_TOKEN"
)

var (
	tokenPattern    = regexp.MustCompile(`^` + tokenPrefix + `[0-9a-f]{64}$`)
	meshNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`) // must match the one in package main
)

// NewToken returns a fresh random access token.
func NewToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return tokenPrefix + hex.EncodeToString(raw), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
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
	if err := durable.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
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

// DeleteToken removes the saved token for a mesh, if there is one.
func DeleteToken(mesh string) error {
	path, err := TokenPath(mesh)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
