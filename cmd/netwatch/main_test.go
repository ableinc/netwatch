package main

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"context"
	"sync"
	"time"

	"github.com/ableinc/netwatch/internal/api"
	"github.com/ableinc/netwatch/internal/discovery"
)

const fixture = "../../internal/engine/testdata/home.pcap"

// The run command sets the umask and drops privileges for the whole process,
// which is harmless in a test binary.
func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := dispatch(t.Context(), args, &out)
	return out.String(), err
}

func skipCgo(t *testing.T, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), "not supported") {
		t.Skip("cgo build (go test -race) cannot change privileges on all threads")
	}
}

func TestReplayThenQuery(t *testing.T) {
	dir := t.TempDir()
	out, err := run(t, "run", "--read", fixture, "--once", "--state-dir", dir, "--json")
	skipCgo(t, err)
	if err != nil || !strings.Contains(out, `"packets": 130`) {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = run(t, "devices", "--state-dir", dir, "--json")
	var ds []discovery.Device
	if err != nil || json.Unmarshal([]byte(out), &ds) != nil || len(ds) != 9 {
		t.Errorf("devices: %v\n%s", err, out)
	}
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"flows", "--device", "anna-macbook", "--search", "video"}, "video.example.org"},
		{[]string{"flows", "--device", "192.168.1.30", "--json"}, `"sensitive": "password"`},
		{[]string{"export", "--format", "csv"}, "client_port"},
		{[]string{"flows", "--search", "8.8.8.8", "--json"}, `"country": "US"`},
		{[]string{"flows", "--search", "8.8.8.8", "--json"}, `"asn": 15169`},
		{[]string{"export", "--what", "devices", "--format", "csv"}, "office-printer"},
	} {
		args := append(tt.args, "--state-dir", dir)
		if tt.args[0] != "devices" {
			args = append(args, "--since", "200000h")
		}
		if out, err := run(t, args...); err != nil || !strings.Contains(out, tt.want) {
			t.Errorf("%v: %v\n%s", tt.args, err, out)
		}
	}
	out, err = run(t, "devices", "--state-dir", dir)
	if err != nil || !strings.Contains(out, "BEHIND") || !regexp.MustCompile(`(?m)kids-ipad.* ext$`).MatchString(out) {
		t.Errorf("devices behind an extender: %v\n%s", err, out)
	}
	if out, err = run(t, "flows", "--device", "192.168.1.60", "--since", "200000h", "--state-dir", dir); err != nil || strings.Contains(out, "tv.example.com") {
		t.Errorf("the extender is credited with the TV's traffic: %v\n%s", err, out)
	}
	if _, err := run(t, "flows", "--device", "nobody", "--state-dir", dir); err == nil {
		t.Error("unknown device accepted")
	}
}

func TestPcapCommandTalksToRunningInstance(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0") // find a free port
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	var runErr error
	wg.Go(func() {
		runErr = dispatch(ctx, []string{"run", "--read", fixture, "--state-dir", dir, "--listen", addr}, io.Discard)
	})
	defer wg.Wait()
	defer cancel()
	for i := 0; ; i++ {
		if _, err := os.Stat(api.TokenPath(dir)); err == nil {
			break
		}
		if i > 200 {
			cancel()
			wg.Wait()
			skipCgo(t, runErr)
			t.Fatal("no token file: ", runErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// After a replay the engine has shut down, so recording is refused; this
	// still covers device lookup, authentication and error reporting.
	for i := 0; ; i++ {
		_, err = run(t, "pcap", "--device", "anna-macbook", "--duration", "1s", "--state-dir", dir, "--set", "web.listen="+addr)
		if err != nil && strings.Contains(err.Error(), "400") || i > 100 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err == nil || !strings.Contains(err.Error(), "capture has ended") {
		t.Errorf("err = %v", err)
	}
}

func TestConfigAndUsage(t *testing.T) {
	out, err := run(t, "config", "print", "--set", "flows.max=99", "--set", "web.token=0123456789abcdefSECRET")
	if err != nil || !strings.Contains(out, "max: 99") || strings.Contains(out, "SECRET") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := run(t, "config", "print", "--json"); err != nil || !strings.Contains(out, `"idle_timeout": "1m0s"`) {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := run(t, "version", "--json"); err != nil || !strings.Contains(out, `"go"`) {
		t.Errorf("%v %s", err, out)
	}
	for _, args := range [][]string{{}, {"bogus"}, {"run"}, {"config"}, {"flows", "extra"}, {"flows", "--state-dir", filepath.Join(t.TempDir(), "none")}, {"run", "--iface", "lo", "--mode", "nope"}} {
		if _, err := run(t, args...); err == nil {
			t.Errorf("%v: want error", args)
		}
	}
}
