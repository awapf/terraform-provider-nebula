package transitsign_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/awapf/terraform-provider-nebula/transitsign"
	"github.com/slackhq/nebula/cert"
)

func TestHybridSign(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var corrupt string
	var badVersion bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(data any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": data}) }
		keyInfo := func(typ string, pub []byte) {
			write(map[string]any{"type": typ, "latest_version": 2, "keys": map[string]any{"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub)}}})
		}
		switch r.URL.Path {
		case "/v1/transit/keys/ed":
			keyInfo("ed25519", edPub)
		case "/v1/transit/keys/pq":
			keyInfo("mldsa-65", pqPriv.PublicKey().Bytes())
		case "/v1/transit/sign/ed", "/v1/transit/sign/pq":
			var request struct {
				Input     string `json:"input"`
				Version   int    `json:"key_version"`
				Prehashed bool   `json:"prehashed"`
				Hash      string `json:"hash_algorithm"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Version != 1 {
				http.Error(w, "bad version", 400)
				return
			}
			input, err := base64.StdEncoding.DecodeString(request.Input)
			if err != nil {
				http.Error(w, "bad input", 400)
				return
			}
			var sig []byte
			if strings.HasSuffix(r.URL.Path, "pq") {
				if !request.Prehashed || request.Hash != "mldsa-mu" || len(input) != 64 {
					http.Error(w, "bad mu mode", 400)
					return
				}
				sig, err = pqPriv.Sign(rand.Reader, input, crypto.MLDSAMu)
			} else {
				sig = ed25519.Sign(edPriv, input)
			}
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if strings.HasSuffix(r.URL.Path, corrupt) && corrupt != "" {
				sig[0] ^= 1
			}
			prefix := "vault:v1:"
			if badVersion {
				prefix = "vault:v2:"
			}
			write(map[string]any{"signature": prefix + base64.StdEncoding.EncodeToString(sig)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := transitsign.NewClient(transitsign.Config{Address: server.URL, Token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	k, err := client.HybridKey(t.Context(), "ed", 1, "pq", 1)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := transitsign.IssueCA(k, k.Signer(t.Context()), transitsign.Spec{Version: 2, Name: "CA"})
	if err != nil {
		t.Fatal(err)
	}
	if !ca.CheckSignature(k.CAPublicKey()) {
		t.Fatal("composite CA verification failed")
	}
	pub, _, err := cert.GenerateKeypair(k.Curve())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := transitsign.IssueHost(ca, k, k.Signer(t.Context()), pub, transitsign.Spec{Version: 2, Name: "host", Networks: []netip.Prefix{netip.MustParsePrefix("10.42.0.1/24")}})
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.CheckSignature(k.CAPublicKey()) {
		t.Fatal("composite leaf verification failed")
	}
	for _, part := range []string{"pq", "ed"} {
		corrupt = part
		if _, err := k.Signer(t.Context())([]byte("test")); err == nil {
			t.Fatalf("accepted corrupt %s signature", part)
		}
	}
	corrupt = ""
	badVersion = true
	if _, err := k.Signer(t.Context())([]byte("test")); err == nil {
		t.Fatal("accepted unpinned signature version")
	}
	badVersion = false
	if _, err := client.HybridKey(t.Context(), "ed", 1, "pq", 2); err == nil {
		t.Fatal("accepted missing PQ key version")
	}
	if _, err := transitsign.IssueCA(k, k.Signer(t.Context()), transitsign.Spec{Version: 1, Name: "bad"}); err == nil {
		t.Fatal("accepted v1 hybrid CA")
	}
	if _, err := transitsign.ParseHostPublicKeyForCurve(string(cert.MarshalPublicKeyToPEM(k.Curve(), pub)), cert.Curve_CURVE25519); err == nil {
		t.Fatal("accepted mixed curve host key")
	}
}
