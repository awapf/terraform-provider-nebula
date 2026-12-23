package provider

import (
	"bytes"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/awapf/terraform-provider-nebula/transitsign"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/slackhq/nebula/cert"
)

// Uses the throwaway dev server and existing least-privilege signer policy.
func TestAccHybridCertificate(t *testing.T) {
	ed := accTransitKey(t)
	pq := "nebula-pq-" + randHex(4)
	if err := baoRoot(http.MethodPost, "transit/keys/"+pq, map[string]any{"type": "mldsa-65", "exportable": false}); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`
resource "nebula_ca" "ca" {
 name = "Hybrid CA"
 key_name = %[1]q
 key_version = 1
 pq_key_name = %[2]q
 pq_key_version = 1
 groups = ["nodes"]
 networks = ["10.99.0.0/16"]
 duration = "48h"
}
resource "nebula_keypair" "node_a" {
 curve = "Ed25519-MLKEM768-MLDSA65"
}
resource "nebula_certificate" "node_a" {
 name = "node-a"
 key_name = nebula_ca.ca.key_name
 key_version = nebula_ca.ca.key_version
 pq_key_name = nebula_ca.ca.pq_key_name
 pq_key_version = nebula_ca.ca.pq_key_version
 ca_cert_pem = nebula_ca.ca.cert_pem
 public_key_pem = nebula_keypair.node_a.public_key_pem
 networks = ["10.99.0.2/24"]
 groups = ["nodes"]
 duration = "24h"
}
`, ed, pq)
	resource.Test(t, resource.TestCase{ProtoV6ProviderFactories: testAccProtoV6ProviderFactories, Steps: []resource.TestStep{{Config: cfg, Check: resource.ComposeTestCheckFunc(
		checkHost("nebula_certificate.node_a", "nebula_keypair.node_a", cert.Version2),
		checkVerifies("nebula_ca.ca", "cert_pem", "nebula_certificate.node_a"),
		func(s *terraform.State) error {
			ca, err := certFromState(s, "nebula_ca.ca")
			if err != nil {
				return err
			}
			p, err := transitPublicKey(pq, 1)
			if err != nil {
				return err
			}
			e, err := transitPublicKey(ed, 1)
			if err != nil {
				return err
			}
			if ca.Curve() != cert.Curve_Ed25519_MLKEM768_MLDSA65 || !bytes.Equal(ca.PublicKey(), append(p, e...)) || !ca.CheckSignature(ca.PublicKey()) {
				return fmt.Errorf("CA is not signed by both pinned Transit keys")
			}
			return nil
		},
	)}}})
}

// Exercise actual OpenBao even on environments where Terraform's plugin RPC
// sockets are unavailable. The credentials here are the limited dev token.
func TestIntegrationHybridTransit(t *testing.T) {
	ed := accTransitKey(t)
	pq := "nebula-pq-" + randHex(4)
	if err := baoRoot(http.MethodPost, "transit/keys/"+pq, map[string]any{"type": "mldsa-65", "exportable": false}); err != nil {
		t.Fatal(err)
	}
	c, err := transitsign.NewClient(transitsign.Config{Address: accBao.addr, Token: os.Getenv("BAO_TOKEN")})
	if err != nil {
		t.Fatal(err)
	}
	k, err := c.HybridKey(t.Context(), ed, 1, pq, 1)
	if err != nil {
		t.Fatal(err)
	}
	if k.Exportable || k.PQExportable() {
		t.Fatal("keys unexpectedly exportable")
	}
	ca, err := transitsign.IssueCA(k, k.Signer(t.Context()), transitsign.Spec{Version: 2, Name: "dev hybrid CA"})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := cert.GenerateKeypair(k.Curve())
	if err != nil {
		t.Fatal(err)
	}
	host, err := transitsign.IssueHost(ca, k, k.Signer(t.Context()), pub, transitsign.Spec{Version: 2, Name: "dev node", Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/24")}})
	if err != nil {
		t.Fatal(err)
	}
	pool := cert.NewCAPool()
	if err := pool.AddCA(ca); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyCertificate(time.Now(), host); err != nil {
		t.Fatal(err)
	}
}
