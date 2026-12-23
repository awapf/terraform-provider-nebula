package provider

import (
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/slackhq/nebula/cert"
)

// TestAccUpgradeFromClassicalState applies a classical configuration with the
// last release, v0.2.0 from the registry, then plans it with this build. The
// new optional pq_key_name, pq_key_version and curve attributes must read as
// unset in the old state, so nothing is replaced or changed.
func TestAccUpgradeFromClassicalState(t *testing.T) {
	key := accTransitKey(t)
	// The release is published under this address; the in-tree provider must
	// use the same one so the state's provider address matches.
	t.Setenv("TF_ACC_PROVIDER_HOST", "registry.terraform.io")
	t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "awapf")
	cfg := fmt.Sprintf(`
resource "nebula_ca" "ca" {
  name        = "classical CA"
  key_name    = %q
  key_version = 1
  groups      = ["nodes"]
  networks    = ["10.99.0.0/16"]
  duration    = "48h"
}

resource "nebula_keypair" "host" {}

resource "nebula_certificate" "host" {
  name           = "node-a"
  key_name       = nebula_ca.ca.key_name
  key_version    = nebula_ca.ca.key_version
  ca_cert_pem    = nebula_ca.ca.cert_pem
  public_key_pem = nebula_keypair.host.public_key_pem
  networks       = ["10.99.0.2/24"]
  groups         = ["nodes"]
  duration       = "24h"
}

data "nebula_ca_bundle" "trust" {
  ca_certs_pem = [nebula_ca.ca.cert_pem]
}
`, key)
	resource.Test(t, resource.TestCase{
		Steps: []resource.TestStep{
			{
				ExternalProviders: map[string]resource.ExternalProvider{
					"nebula": {Source: "registry.terraform.io/awapf/nebula", VersionConstraint: "0.2.0"},
				},
				Config: cfg,
			},
			{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Config:                   cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: resource.ComposeTestCheckFunc(
					checkCA("nebula_ca.ca", key, 1, cert.Version2, 48*time.Hour),
					checkVerifies("data.nebula_ca_bundle.trust", "bundle_pem", "nebula_certificate.host"),
					resource.TestCheckNoResourceAttr("nebula_ca.ca", "pq_key_name"),
					resource.TestCheckNoResourceAttr("nebula_keypair.host", "curve"),
				),
			},
		},
	})
}
