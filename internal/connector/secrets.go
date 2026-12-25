package connector

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
)

const (
	envTursoURL       = "SURFACE_TURSO_URL"
	envTursoToken     = "SURFACE_TURSO_TOKEN"
	envEncryptionKey  = "SURFACE_ENCRYPTION_KEY"
	envConnectorToken = "SURFACE_CONNECTOR_TOKEN"
	envRedisAddr      = "SURFACE_REDIS_ADDR"
	envRedisPassword  = "SURFACE_REDIS_PASSWORD"
)

type Secrets struct {
	TursoURL       string
	TursoToken     string
	EncryptionKey  []byte
	RedisAddr      string
	RedisPassword  string
	ConnectorToken string
}

// Load reads connector secrets from the environment. Each name may also be
// supplied as NAME_FILE, which is a path whose contents are trimmed.
// A nil lookup uses os.LookupEnv. Secret values are never included in errors.
func Load(lookup func(string) (string, bool)) (*Secrets, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	s := &Secrets{}
	var err error
	s.TursoURL, err = requireSecret(lookup, envTursoURL)
	if err != nil {
		return nil, err
	}
	s.TursoToken, err = requireSecret(lookup, envTursoToken)
	if err != nil {
		return nil, err
	}

	keyB64, err := requireSecret(lookup, envEncryptionKey)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s must be base64-encoded 32 bytes", envEncryptionKey)
	}
	s.EncryptionKey = key

	s.ConnectorToken, err = optionalSecret(lookup, envConnectorToken)
	if err != nil {
		return nil, err
	}

	s.RedisAddr, err = optionalSecret(lookup, envRedisAddr)
	if err != nil {
		return nil, err
	}
	s.RedisPassword, err = optionalSecret(lookup, envRedisPassword)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func requireSecret(lookup func(string) (string, bool), name string) (string, error) {
	v, err := secretValue(lookup, name)
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", fmt.Errorf("missing or empty secret: %s", name)
	}
	return v, nil
}

func optionalSecret(lookup func(string) (string, bool), name string) (string, error) {
	return secretValue(lookup, name)
}

// secretValue returns the trimmed value of name, or the trimmed contents of
// the file named by name_FILE. Setting both non-empty sources is refused.
func secretValue(lookup func(string) (string, bool), name string) (string, error) {
	fileName := name + "_FILE"
	direct, _ := lookup(name)
	direct = strings.TrimSpace(direct)
	path, _ := lookup(fileName)
	path = strings.TrimSpace(path)

	if direct != "" && path != "" {
		return "", fmt.Errorf("%s and %s cannot both be set", name, fileName)
	}
	if direct != "" {
		return direct, nil
	}
	if path == "" {
		return "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("missing or unreadable secret file: %s", fileName)
	}
	return strings.TrimSpace(string(raw)), nil
}
