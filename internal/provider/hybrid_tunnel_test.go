package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/service"
	"go.yaml.in/yaml/v3"
)

// TestAccHybridTunnel brings up real Nebula nodes (userspace network stack,
// UDP on 127.0.0.1) with certificates and keys from the provider:
//
//   - lh: hybrid lighthouse and relay
//   - a, b: hybrid nodes, which must reach each other directly
//   - c: hybrid node that may not reach a directly, so a reaches it via lh
//   - d: classical node trusting both CAs, which must not reach a
//
// The last case checks the migration limitation in the README: trusting both
// CAs does not let peers of different curves talk.
func TestAccHybridTunnel(t *testing.T) {
	ed := accTransitKey(t)
	pq := accPQKey(t)
	classical := accTransitKey(t)
	cfg := fmt.Sprintf(`
resource "nebula_ca" "hybrid" {
  name           = "hybrid CA"
  key_name       = %[1]q
  key_version    = 1
  pq_key_name    = %[2]q
  pq_key_version = 1
  networks       = ["10.99.0.0/16"]
  duration       = "2h"
}

resource "nebula_ca" "classical" {
  name        = "classical CA"
  key_name    = %[3]q
  key_version = 1
  networks    = ["10.99.0.0/16"]
  duration    = "2h"
}

data "nebula_ca_bundle" "trust" {
  ca_certs_pem = [nebula_ca.classical.cert_pem, nebula_ca.hybrid.cert_pem]
}

%[4]s`, ed, pq, classical, tunnelHosts())
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: cfg,
			Check:  func(s *terraform.State) error { return runTunnels(t, s) },
		}},
	})
}

// tunnelHosts is one key pair and certificate per node. The test reads them
// from the legacy state, which does not support for_each instances.
func tunnelHosts() string {
	var b strings.Builder
	for _, h := range []struct{ name, ip, ca string }{
		{"lh", "10.99.0.1/24", "hybrid"},
		{"a", "10.99.0.2/24", "hybrid"},
		{"b", "10.99.0.3/24", "hybrid"},
		{"c", "10.99.0.4/24", "hybrid"},
		{"d", "10.99.0.5/24", "classical"},
	} {
		curve := ""
		if h.ca == "hybrid" {
			curve = `curve = "Ed25519-MLKEM768-MLDSA65"`
		}
		fmt.Fprintf(&b, `
resource "nebula_keypair" %[1]q {
  %[3]s
}

resource "nebula_certificate" %[1]q {
  name           = %[1]q
  networks       = [%[2]q]
  key_name       = nebula_ca.%[4]s.key_name
  key_version    = nebula_ca.%[4]s.key_version
  pq_key_name    = nebula_ca.%[4]s.pq_key_name
  pq_key_version = nebula_ca.%[4]s.pq_key_version
  ca_cert_pem    = nebula_ca.%[4]s.cert_pem
  public_key_pem = nebula_keypair.%[1]s.public_key_pem
  duration       = "1h"
}
`, h.name, h.ip, curve, h.ca)
	}
	return b.String()
}

type node struct {
	control *nebula.Control
	svc     *service.Service
}

var (
	lhAddr = netip.MustParseAddr("10.99.0.1")
	aAddr  = netip.MustParseAddr("10.99.0.2")
	bAddr  = netip.MustParseAddr("10.99.0.3")
	cAddr  = netip.MustParseAddr("10.99.0.4")
	dAddr  = netip.MustParseAddr("10.99.0.5")
)

func runTunnels(t *testing.T, s *terraform.State) error {
	bundle, err := attr(s, "data.nebula_ca_bundle.trust", "bundle_pem")
	if err != nil {
		return err
	}
	ports := map[string]int{}
	for _, n := range []string{"lh", "a", "b", "c", "d"} {
		if ports[n], err = freeUDPPort(); err != nil {
			return err
		}
	}
	lh := fmt.Sprintf("127.0.0.1:%d", ports["lh"])
	useLighthouse := map[string]any{
		"static_host_map": map[string]any{lhAddr.String(): []string{lh}},
		"lighthouse":      map[string]any{"hosts": []string{lhAddr.String()}, "interval": 1},
		"relay":           map[string]any{"relays": []string{lhAddr.String()}, "use_relays": true},
	}
	// Deny every underlay address for one peer, so only a relay can reach it.
	denyDirect := func(peer netip.Addr) map[string]any {
		return map[string]any{"remote_allow_ranges": map[string]any{
			netip.PrefixFrom(peer, 32).String(): map[string]any{"0.0.0.0/0": false, "::/0": false},
		}}
	}
	with := func(base map[string]any, extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	lhCfg := func(allow map[string]any) map[string]any {
		l := map[string]any{"hosts": []string{lhAddr.String()}, "interval": 1}
		for k, v := range allow {
			l[k] = v
		}
		return l
	}

	nodes := map[string]*node{}
	defer func() {
		for _, n := range nodes {
			_ = n.svc.Close()
		}
	}()
	for name, extra := range map[string]map[string]any{
		"lh": {"lighthouse": map[string]any{"am_lighthouse": true}, "relay": map[string]any{"am_relay": true}},
		"a":  with(useLighthouse, map[string]any{"lighthouse": lhCfg(denyDirect(cAddr))}),
		"b":  useLighthouse,
		"c":  with(useLighthouse, map[string]any{"lighthouse": lhCfg(denyDirect(aAddr))}),
		// The classical node is told a's address directly.
		"d": {"static_host_map": map[string]any{aAddr.String(): []string{fmt.Sprintf("127.0.0.1:%d", ports["a"])}}},
	} {
		n, err := startNode(t, s, name, bundle, ports[name], extra)
		if err != nil {
			return fmt.Errorf("starting %s: %w", name, err)
		}
		nodes[name] = n
	}
	for _, name := range []string{"a", "b", "c"} {
		if err := echoServer(nodes[name].svc); err != nil {
			return err
		}
	}

	// a and b: a direct hybrid tunnel.
	if err := echo(nodes["a"].svc, bAddr, 20*time.Second); err != nil {
		return fmt.Errorf("a to b: %w", err)
	}
	hi := nodes["a"].control.GetHostInfoByVpnAddr(bAddr, false)
	if hi == nil || len(hi.CurrentRelaysToMe) != 0 || !hi.CurrentRemote.IsValid() {
		return fmt.Errorf("a to b is not a direct tunnel: %+v", hi)
	}
	if hi.Cert.Curve() != cert.Curve_Ed25519_MLKEM768_MLDSA65 {
		return fmt.Errorf("a to b uses curve %s", hi.Cert.Curve())
	}

	// a and c: only through the relay.
	if err := echo(nodes["a"].svc, cAddr, 30*time.Second); err != nil {
		return fmt.Errorf("a to c via relay: %w", err)
	}
	hi = nodes["a"].control.GetHostInfoByVpnAddr(cAddr, false)
	if hi == nil || !slices.Contains(hi.CurrentRelaysToMe, lhAddr) {
		return fmt.Errorf("a to c does not go through the relay: %+v", hi)
	}

	// d (classical) and a (hybrid) trust both CAs but never meet.
	if err := echo(nodes["d"].svc, aAddr, 5*time.Second); err == nil {
		return errors.New("a classical node reached a hybrid node")
	}
	if hi := nodes["a"].control.GetHostInfoByVpnAddr(dAddr, false); hi != nil {
		return fmt.Errorf("a has a tunnel to the classical node: %+v", hi)
	}
	return nil
}

func startNode(t *testing.T, s *terraform.State, name, ca string, port int, extra map[string]any) (*node, error) {
	certPEM, err := attr(s, "nebula_certificate."+name, "cert_pem")
	if err != nil {
		return nil, err
	}
	keyPEM, err := attr(s, "nebula_keypair."+name, "private_key_pem")
	if err != nil {
		return nil, err
	}
	allowAll := []map[string]any{{"proto": "any", "port": "any", "host": "any"}}
	mc := map[string]any{
		"pki":        map[string]any{"ca": ca, "cert": certPEM, "key": keyPEM},
		"listen":     map[string]any{"host": "127.0.0.1", "port": port},
		"firewall":   map[string]any{"outbound": allowAll, "inbound": allowAll},
		"handshakes": map[string]any{"try_interval": "200ms"},
		"timers":     map[string]any{"pending_deletion_interval": 2, "connection_alive_interval": 2},
	}
	for k, v := range extra {
		mc[k] = v
	}
	b, err := yaml.Marshal(mc)
	if err != nil {
		return nil, err
	}
	var c config.C
	if err := c.LoadString(string(b)); err != nil {
		return nil, err
	}
	logger := logging.NewLogger(io.Discard)
	if os.Getenv("NEBULA_TUNNEL_LOG") != "" {
		logger = logging.NewLogger(&prefixWriter{t: t, name: name})
	}
	control, err := nebula.Main(&c, false, "acc-"+name, logger, overlay.NewUserDeviceFromConfig)
	if err != nil {
		return nil, err
	}
	svc, err := service.New(control)
	if err != nil {
		return nil, err
	}
	return &node{control: control, svc: svc}, nil
}

type prefixWriter struct {
	t    *testing.T
	name string
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.t.Logf("[%s] %s", p.name, bytes.TrimSpace(b))
	return len(b), nil
}

const echoPort = 7000

func echoServer(s *service.Service) error {
	ln, err := s.Listen("tcp", fmt.Sprintf(":%d", echoPort))
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return nil
}

// echo sends a message to the peer's echo server through the overlay and
// waits for it to come back.
func echo(s *service.Service, peer netip.Addr, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := s.DialContext(ctx, "tcp", netip.AddrPortFrom(peer, echoPort).String())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	msg := []byte("hello over " + peer.String())
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo returned %q", got)
	}
	return nil
}

func freeUDPPort() (int, error) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = pc.Close() }()
	return pc.LocalAddr().(*net.UDPAddr).Port, nil
}
