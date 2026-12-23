package transitsign

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/slackhq/nebula/cert"
)

const compositeLabel = "COMPSIG-MLDSA65-Ed25519-SHA512"

type pqKey struct {
	name       string
	version    int64
	public     *mldsa.PublicKey
	exportable bool
}

// HybridKey reads independently pinned Ed25519 and ML-DSA-65 transit keys.
// Neither private key is retrieved. OpenBao 2.7+ external mu signing is required.
func (c *Client) HybridKey(ctx context.Context, edName string, edVersion int64, pqName string, pqVersion int64) (*Key, error) {
	if edVersion < 1 || pqVersion < 1 || edName == "" || pqName == "" || edName == pqName {
		return nil, errors.New("hybrid CA requires two distinct named keys with positive pinned versions")
	}
	k, err := c.Key(ctx, edName, edVersion)
	if err != nil {
		return nil, err
	}
	var r struct {
		Data struct {
			Type       string                     `json:"type"`
			Exportable bool                       `json:"exportable"`
			Keys       map[string]json.RawMessage `json:"keys"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, c.keyPath("keys", pqName), nil, &r); err != nil {
		return nil, err
	}
	if r.Data.Type != "mldsa-65" {
		return nil, fmt.Errorf("transit key %q has type %q; hybrid Nebula CA needs mldsa-65", pqName, r.Data.Type)
	}
	raw, ok := r.Data.Keys[strconv.FormatInt(pqVersion, 10)]
	if !ok {
		return nil, fmt.Errorf("transit key %q has no version %d", pqName, pqVersion)
	}
	var kv struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(raw, &kv); err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(kv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("decoding ML-DSA public key: %w", err)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-65 public key: %w", err)
	}
	k.pq = &pqKey{name: pqName, version: pqVersion, public: pub, exportable: r.Data.Exportable}
	return k, nil
}

// Curve is the Nebula CA and host certificate curve for this signer.
func (k *Key) Curve() cert.Curve {
	if k.pq != nil {
		return cert.Curve_Ed25519_MLKEM768_MLDSA65
	}
	return cert.Curve_CURVE25519
}

// CAPublicKey returns the CA's actual wire-format public key. PublicKey remains
// the Ed25519 component for compatibility with existing callers.
func (k *Key) CAPublicKey() []byte {
	if k.pq == nil {
		return k.PublicKey
	}
	return append(k.pq.public.Bytes(), k.PublicKey...)
}

// PQExportable reports whether the companion ML-DSA key is exportable.
func (k *Key) PQExportable() bool { return k.pq != nil && k.pq.exportable }

// compositeInput follows RFC 10073 §3.2 with empty application context.
func compositeInput(tbs []byte) []byte {
	h := sha512.Sum512(tbs)
	msg := append([]byte("CompositeAlgorithmSignatures2025"+compositeLabel), 0)
	return append(msg, h[:]...)
}

// mldsaMu is the FIPS 204 external message representative for pure ML-DSA
// with a nonempty context, allowing Transit to sign without exporting a key.
func mldsaMu(pub, message []byte) []byte {
	tr := sha3.SumSHAKE256(pub, 64)
	x := sha3.NewSHAKE256()
	_, _ = x.Write(tr)
	_, _ = x.Write([]byte{0, byte(len(compositeLabel))})
	_, _ = x.Write([]byte(compositeLabel))
	_, _ = x.Write(message)
	mu := make([]byte, 64)
	_, _ = x.Read(mu)
	return mu
}

func (k *Key) hybridSigner(ctx context.Context) cert.SignerLambda {
	return func(tbs []byte) ([]byte, error) {
		msg := compositeInput(tbs)
		var r struct {
			Data struct {
				Signature string `json:"signature"`
			} `json:"data"`
		}
		err := k.client.do(ctx, http.MethodPost, k.client.keyPath("sign", k.pq.name), map[string]any{
			"input": base64.StdEncoding.EncodeToString(mldsaMu(k.pq.public.Bytes(), msg)), "key_version": k.pq.version, "prehashed": true, "hash_algorithm": "mldsa-mu",
		}, &r)
		if err != nil {
			return nil, fmt.Errorf("ML-DSA external mu signing: %w", err)
		}
		prefix := fmt.Sprintf("vault:v%d:", k.pq.version)
		if !strings.HasPrefix(r.Data.Signature, prefix) {
			return nil, fmt.Errorf("ML-DSA signature lacks expected %q prefix", prefix)
		}
		sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Data.Signature, prefix))
		if err != nil {
			return nil, err
		}
		if err := mldsa.Verify(k.pq.public, msg, sig, &mldsa.Options{Context: compositeLabel}); err != nil {
			return nil, errors.New("transit returned an invalid contextual ML-DSA-65 signature")
		}
		classic, err := k.edSigner(ctx)(msg)
		if err != nil {
			return nil, err
		}
		if len(classic) != ed25519.SignatureSize {
			return nil, errors.New("invalid Ed25519 signature length")
		}
		return append(sig, classic...), nil
	}
}
