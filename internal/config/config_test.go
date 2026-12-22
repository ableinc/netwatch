package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrecedence(t *testing.T) {
	p := write(t, "interface: eth0\nweb: {listen: '127.0.0.1:1'}\nflows: {idle_timeout: 90s}\n")
	c, err := Load(p, []string{"NETWATCH_WEB_LISTEN=127.0.0.1:2", "NETWATCH_DISCOVERY_ACTIVE_TCP_PORTS=22, 80", "OTHER=x"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Interface != "eth0" || c.Web.Listen != "127.0.0.1:2" || c.Flows.IdleTimeout != 90*time.Second || c.Flows.Max != 65536 || len(c.Discovery.Active.TCPPorts) != 2 {
		t.Errorf("got %+v", c)
	}
	if err := c.Set("web.listen", "127.0.0.1:3"); err != nil || c.Web.Listen != "127.0.0.1:3" {
		t.Error("flag override failed")
	}
}

func TestErrors(t *testing.T) {
	if _, err := Load(write(t, "interfaec: eth0\n"), nil); err == nil {
		t.Error("misspelled key accepted")
	}
	if _, err := Load("/does/not/exist.yaml", nil); err == nil {
		t.Error("missing explicit file accepted")
	}
	if _, err := Load(write(t, ""), []string{"NETWATCH_FLOWS_MAX=lots"}); err == nil {
		t.Error("bad env value accepted")
	}
	c := Default()
	for _, k := range []string{"nope", "web", "web.listen.x", ""} {
		if c.Set(k, "1") == nil {
			t.Errorf("Set(%q) accepted", k)
		}
	}
	c.Mode, c.Capture.BlockSize, c.LocalNets = "x", 3, []string{"10.0.0.0"}
	err := c.Validate()
	for _, want := range []string{"mode", "block_size", "local_nets"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Validate() = %v, want mention of %s", err, want)
		}
	}
}

func TestDefaultsValidAndRoundTrip(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.Enrich.GeoIP || len(c.Alerts.Disabled) != 1 || c.Alerts.Disabled[0] != "new_asn" {
		t.Errorf("GeoIP %v, disabled alerts %v", c.Enrich.GeoIP, c.Alerts.Disabled)
	}
	c.Web.Token = "super-secret-token-value"
	b, err := c.YAML()
	if err != nil || strings.Contains(string(b), "super-secret") {
		t.Fatalf("token leaked or error: %v", err)
	}
	if _, err := Load(write(t, string(b)), nil); err != nil {
		t.Errorf("printed config does not load: %v", err)
	}
	if len(Keys()) < 40 {
		t.Errorf("only %d keys", len(Keys()))
	}
}
