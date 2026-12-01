package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

// Envelope wraps a snapshot with an optional ed25519 signature over the exact
// snapshot bytes, so a stored manifest can be proven untampered.
type Envelope struct {
	Snapshot  json.RawMessage `json:"snapshot"`
	PublicKey string          `json:"public_key,omitempty"`
	Signature string          `json:"signature,omitempty"`
}

// generateKey writes a new ed25519 keypair (private to path, public to path.pub)
// and returns the base64 public key.
func generateKey(path string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	privB64 := base64.StdEncoding.EncodeToString(priv)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := os.WriteFile(path, []byte(privB64+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(path+".pub", []byte(pubB64+"\n"), 0o644); err != nil {
		return "", err
	}
	return pubB64, nil
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}
	return ed25519.PrivateKey(raw), nil
}

// marshalEnvelope serializes a snapshot, signing it when keyPath is non-empty.
func marshalEnvelope(s *Snapshot, keyPath string) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	env := Envelope{Snapshot: raw}
	if keyPath != "" {
		priv, err := loadPrivateKey(keyPath)
		if err != nil {
			return nil, err
		}
		sig := ed25519.Sign(priv, raw)
		env.Signature = base64.StdEncoding.EncodeToString(sig)
		env.PublicKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	}
	return json.MarshalIndent(env, "", "  ")
}

// loadSnapshot reads an enveloped or bare snapshot. When verify is set, the
// signature must be present and valid.
func loadSnapshot(path string, verify bool) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}

	// Bare snapshot (no envelope wrapper).
	if env.Snapshot == nil {
		if verify {
			return nil, errors.New("snapshot is not signed; cannot verify")
		}
		var s Snapshot
		if err := json.Unmarshal(data, &s); err != nil {
			return nil, err
		}
		return &s, nil
	}

	if verify {
		if env.Signature == "" || env.PublicKey == "" {
			return nil, errors.New("snapshot is not signed; cannot verify")
		}
		pub, err := base64.StdEncoding.DecodeString(env.PublicKey)
		if err != nil {
			return nil, err
		}
		sig, err := base64.StdEncoding.DecodeString(env.Signature)
		if err != nil {
			return nil, err
		}
		// MarshalIndent re-indents the embedded snapshot, so re-canonicalize
		// to the compact form the signature was computed over.
		var canonical bytes.Buffer
		if err := json.Compact(&canonical, env.Snapshot); err != nil {
			return nil, err
		}
		if !ed25519.Verify(ed25519.PublicKey(pub), canonical.Bytes(), sig) {
			return nil, errors.New("signature verification FAILED")
		}
	}

	var s Snapshot
	if err := json.Unmarshal(env.Snapshot, &s); err != nil {
		return nil, err
	}
	return &s, nil
}
