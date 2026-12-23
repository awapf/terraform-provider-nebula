package provider

import (
	"bytes"
	"fmt"
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/slackhq/nebula/cert"
)

// accPQKey creates a fresh non-exportable mldsa-65 transit key.
func accPQKey(t *testing.T) string {
	t.Helper()
	testAccPreCheck(t)
	name := "nebula-pq-" + randHex(4)
	if err := baoRoot(http.MethodPost, "transit/keys/"+name, map[string]any{"type": "mldsa-65", "exportable": false}); err != nil {
		t.Fatal(err)
	}
	return name
}

func hybridRotationConfig(ed string, edVersion int, pq string, pqVersion int) string {
	return fmt.Sprintf(`
resource "nebula_ca" "ca" {
  name           = "Hybrid CA"
  key_name       = %[1]q
  key_version    = %[2]d
  pq_key_name    = %[3]q
  pq_key_version = %[4]d
  groups         = ["nodes"]
  networks       = ["10.99.0.0/16"]
  duration       = "48h"
}

resource "nebula_keypair" "host" {
  curve = "Ed25519-MLKEM768-MLDSA65"
}

resource "nebula_certificate" "host" {
  name           = "node-a"
  key_name       = nebula_ca.ca.key_name
  key_version    = nebula_ca.ca.key_version
  pq_key_name    = nebula_ca.ca.pq_key_name
  pq_key_version = nebula_ca.ca.pq_key_version
  ca_cert_pem    = nebula_ca.ca.cert_pem
  public_key_pem = nebula_keypair.host.public_key_pem
  networks       = ["10.99.0.2/24"]
  groups         = ["nodes"]
  duration       = "24h"
}
`, ed, edVersion, pq, pqVersion)
}

// checkHybridCA checks nebula_ca.ca's public key is the ML-DSA-65 key of pq
// version pqVersion followed by the Ed25519 key of ed version edVersion, and
// that the CA is signed by both.
func checkHybridCA(ed string, edVersion int, pq string, pqVersion int) func(*terraform.State) error {
	return func(s *terraform.State) error {
		ca, err := certFromState(s, "nebula_ca.ca")
		if err != nil {
			return err
		}
		p, err := transitPublicKey(pq, pqVersion)
		if err != nil {
			return err
		}
		e, err := transitPublicKey(ed, edVersion)
		if err != nil {
			return err
		}
		want := append(append([]byte{}, p...), e...)
		if ca.Curve() != cert.Curve_Ed25519_MLKEM768_MLDSA65 || !bytes.Equal(ca.PublicKey(), want) || !ca.CheckSignature(want) {
			return fmt.Errorf("CA is not keyed and signed by %s v%d and %s v%d", ed, edVersion, pq, pqVersion)
		}
		return nil
	}
}

// TestAccHybrid_independentRotation rotates each of the two transit keys on
// its own. Rotating does nothing until the matching version is raised; then
// the CA and its host certificate are replaced and only that component
// changes.
func TestAccHybrid_independentRotation(t *testing.T) {
	ed := accTransitKey(t)
	pq := accPQKey(t)
	replaced := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction("nebula_ca.ca", plancheck.ResourceActionReplace),
		plancheck.ExpectResourceAction("nebula_certificate.host", plancheck.ResourceActionReplace),
		plancheck.ExpectResourceAction("nebula_keypair.host", plancheck.ResourceActionNoop),
	}}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: hybridRotationConfig(ed, 1, pq, 1),
				Check: resource.ComposeTestCheckFunc(
					checkHybridCA(ed, 1, pq, 1),
					checkVerifies("nebula_ca.ca", "cert_pem", "nebula_certificate.host"),
				),
			},
			{
				// Rotating the ML-DSA key alone changes nothing: versions are pinned.
				PreConfig: func() { accRotateKey(t, pq) },
				Config:    hybridRotationConfig(ed, 1, pq, 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
				Check: checkHybridCA(ed, 1, pq, 1),
			},
			{
				Config:           hybridRotationConfig(ed, 1, pq, 2),
				ConfigPlanChecks: replaced,
				Check: resource.ComposeTestCheckFunc(
					checkHybridCA(ed, 1, pq, 2),
					checkVerifies("nebula_ca.ca", "cert_pem", "nebula_certificate.host"),
				),
			},
			{
				PreConfig: func() { accRotateKey(t, ed) },
				Config:    hybridRotationConfig(ed, 1, pq, 2),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectEmptyPlan(),
				}},
			},
			{
				Config:           hybridRotationConfig(ed, 2, pq, 2),
				ConfigPlanChecks: replaced,
				Check: resource.ComposeTestCheckFunc(
					checkHybridCA(ed, 2, pq, 2),
					checkVerifies("nebula_ca.ca", "cert_pem", "nebula_certificate.host"),
				),
			},
		},
	})
}

// TestAccHybrid_invalidConfigs covers the hybrid configurations that must be
// refused before anything is signed.
func TestAccHybrid_invalidConfigs(t *testing.T) {
	ed := accTransitKey(t)
	pq := accPQKey(t)
	ca := func(extra string) string {
		return fmt.Sprintf(`
resource "nebula_ca" "ca" {
  name        = "bad hybrid CA"
  key_name    = %q
  key_version = 1
%s
}`, ed, extra)
	}
	for name, tc := range map[string]struct {
		cfg string
		err string
	}{
		"version 1": {
			ca(fmt.Sprintf("pq_key_name = %q\npq_key_version = 1\nversion = 1", pq)),
			`Hybrid requires v2 certificates`,
		},
		"name without version": {
			ca(fmt.Sprintf("pq_key_name = %q", pq)),
			`Incomplete hybrid key configuration`,
		},
		"version without name": {
			ca("pq_key_version = 1"),
			`Incomplete hybrid key configuration`,
		},
		"same key twice": {
			ca(fmt.Sprintf("pq_key_name = %q\npq_key_version = 1", ed)),
			`two distinct named keys`,
		},
		"ed25519 key as pq key": {
			ca(fmt.Sprintf("pq_key_name = %q\npq_key_version = 1", accTransitKey(t))),
			`needs\s+mldsa-65`,
		},
		"missing pq version": {
			ca(fmt.Sprintf("pq_key_name = %q\npq_key_version = 9", pq)),
			`has no version 9`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config:      tc.cfg,
					ExpectError: regexp.MustCompile(tc.err),
				}},
			})
		})
	}
}

// TestAccHybrid_hostKeyCurveMismatch checks a hybrid CA refuses to sign an
// X25519 host key, and a classical CA a hybrid one.
func TestAccHybrid_hostKeyCurveMismatch(t *testing.T) {
	ed := accTransitKey(t)
	pq := accPQKey(t)
	cfg := func(caPQ bool, hostCurve string) string {
		pqAttrs := ""
		if caPQ {
			pqAttrs = fmt.Sprintf("pq_key_name = %q\n  pq_key_version = 1", pq)
		}
		return fmt.Sprintf(`
resource "nebula_ca" "ca" {
  name        = "CA"
  key_name    = %[1]q
  key_version = 1
  %[2]s
}

resource "nebula_keypair" "host" {
  %[3]s
}

resource "nebula_certificate" "host" {
  name           = "node-a"
  key_name       = nebula_ca.ca.key_name
  key_version    = nebula_ca.ca.key_version
  pq_key_name    = nebula_ca.ca.pq_key_name
  pq_key_version = nebula_ca.ca.pq_key_version
  ca_cert_pem    = nebula_ca.ca.cert_pem
  public_key_pem = nebula_keypair.host.public_key_pem
  networks       = ["10.99.0.2/24"]
}`, ed, pqAttrs, hostCurve)
	}
	for name, c := range map[string]string{
		"x25519 host on hybrid CA":    cfg(true, ""),
		"hybrid host on classical CA": cfg(false, `curve = "Ed25519-MLKEM768-MLDSA65"`),
	} {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{{
					Config:      c,
					ExpectError: regexp.MustCompile(`Invalid public key`),
				}},
			})
		})
	}
}
