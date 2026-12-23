package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/engine"
	"github.com/ableinc/netwatch/internal/enrich"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/store"
	tp "github.com/ableinc/netwatch/internal/testpkt"
)

const token = "0123456789abcdef0123"

// server replays the engine's fixture and serves the result.
func server(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	c := config.Default()
	c.StateDir, c.Web.Metrics, c.Web.AllowedHosts = t.TempDir(), true, []string{"netwatch.lan"}
	log := slog.New(slog.DiscardHandler)
	src, err := capture.OpenPcap(filepath.Join("..", "engine", "testdata", "home.pcap"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	st, err := store.Open(t.Context(), filepath.Join(c.StateDir, "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	geo, err := enrich.OpenGeoIP("", "")
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(t.Context(), engine.Options{Config: &c, Source: src, Store: st, GeoIP: geo, Replay: true, Nets: discovery.NewNets(nil, nil), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := New(e, token, "test", log)
	return s, s.Handler()
}

func do(h http.Handler, method, path, body string, mod ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Authorization", "Bearer "+token)
	for _, m := range mod {
		m(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func header(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }
func host(h string) func(*http.Request)      { return func(r *http.Request) { r.Host = h } }

func TestAccessControl(t *testing.T) {
	_, h := server(t)
	anon := func(r *http.Request) { r.Header.Del("Authorization") }
	tests := []struct {
		name, method, path string
		mod                []func(*http.Request)
		want               int
	}{
		{"token", "GET", "/api/v1/devices", nil, 200},
		{"no token", "GET", "/api/v1/devices", []func(*http.Request){anon}, 401},
		{"wrong token", "GET", "/api/v1/devices", []func(*http.Request){header("Authorization", "Bearer nope")}, 401},
		{"forged cookie", "GET", "/api/v1/devices", []func(*http.Request){anon, header("Cookie", cookieName+"="+token)}, 401},
		{"metrics need the token too", "GET", "/metrics", []func(*http.Request){anon}, 401},
		{"static files are public", "GET", "/app.js", []func(*http.Request){anon}, 200},
		{"rebinding host", "GET", "/", []func(*http.Request){host("evil.example:8080")}, 403},
		{"allowed host", "GET", "/", []func(*http.Request){host("NETWATCH.lan")}, 200},
		{"IPv6 literal host", "GET", "/", []func(*http.Request){host("[::1]:8080")}, 200},
		{"cross-site write", "POST", "/api/v1/alerts/all/ack", []func(*http.Request){header("Sec-Fetch-Site", "cross-site")}, 403},
		{"same-origin write", "POST", "/api/v1/alerts/all/ack", []func(*http.Request){header("Sec-Fetch-Site", "same-origin")}, 200},
		{"path traversal", "GET", "/api/v1/captures/..%2f..%2fn.db/file", nil, 404},
	}
	for _, tt := range tests {
		w := do(h, tt.method, tt.path, "", tt.mod...)
		if w.Code != tt.want {
			t.Errorf("%s: status %d, want %d (%s)", tt.name, w.Code, tt.want, w.Body)
		}
		if w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s: no CSP", tt.name)
		}
	}
}

func TestLoginCookie(t *testing.T) {
	_, h := server(t)
	anon := func(r *http.Request) { r.Header.Del("Authorization") }
	if w := do(h, "POST", "/api/v1/login", `{"token":"wrong"}`, anon); w.Code != 401 {
		t.Errorf("wrong token: %d", w.Code)
	}
	w := do(h, "POST", "/api/v1/login", `{"token":"`+token+`"}`, anon)
	cs := w.Result().Cookies()
	if w.Code != 200 || len(cs) != 1 || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteStrictMode || strings.Contains(cs[0].Value, token) {
		t.Fatalf("%d %+v", w.Code, cs)
	}
	if w := do(h, "GET", "/api/v1/status", "", anon, func(r *http.Request) { r.AddCookie(cs[0]) }); w.Code != 200 {
		t.Errorf("cookie rejected: %d", w.Code)
	}
}

func TestEndpoints(t *testing.T) {
	_, h := server(t)
	laptop := url.PathEscape(tp.Laptop.MAC.String())
	for _, tt := range []struct {
		method, path, body string
		code               int
		want               string
	}{
		{"GET", "/api/v1/status", "", 200, `"packets":130`},
		{"GET", "/api/v1/devices", "", 200, "anna-macbook"},
		{"PATCH", "/api/v1/devices/" + laptop, `{"label":"Anna","known":true}`, 200, `"label":"Anna"`},
		{"GET", "/api/v1/devices/" + laptop, "", 200, `"known":true`},
		{"GET", "/api/v1/devices/" + url.PathEscape(tp.Extender.MAC.String()+"@"+tp.TV.IP.String()), "", 200, `"via":"` + tp.Extender.MAC.String()},
		{"PATCH", "/api/v1/devices/" + laptop, `{"mac":"x"}`, 400, "invalid"},
		{"PATCH", "/api/v1/devices/nope", `{}`, 404, ""},
		{"PATCH", "/api/v1/devices/" + laptop, `{"keep_content":true}`, 400, "plaintext"}, // a file is being read
		{"GET", "/api/v1/devices/" + laptop + "/bandwidth?range=17000h", "", 200, `"granularity":"d"`},
		{"GET", "/api/v1/devices/" + laptop + "/top?range=17000h", "", 200, "www.example.com"},
		{"GET", "/api/v1/devices/" + laptop + "/destinations", "", 200, "video.example.org"},
		{"GET", "/api/v1/devices/" + laptop + "/top?range=17000h", "", 200, `"key":"93.184.216.34","bytes_in":`},
		{"GET", "/api/v1/devices/" + laptop + "/top?range=17000h", "", 200, `"country":"US"`},
		{"GET", "/api/v1/devices/" + laptop + "/destinations", "", 200, `"country":"US"`},
		{"GET", "/api/v1/flows?range=17000h&encrypted=no&q=cam", "", 200, `"sensitive":"password"`},
		{"GET", "/api/v1/devices/" + laptop + "/lookups?q=example.com", "", 200, `"name":"www.example.com","types":[1],"outcome":"ok","answers":["93.184.216.34"]`},
		{"GET", "/api/v1/devices/" + laptop + "/lookups?problems=1", "", 200, `"lookups":[]`},
		{"GET", "/api/v1/flows/live", "", 200, "[]"},
		{"GET", "/api/v1/alerts?unacked=1", "", 200, "new_device"},
		{"POST", "/api/v1/alerts/x/ack", "", 400, ""},
		{"POST", "/api/v1/alerts/12345/ack", "", 404, ""},
		{"GET", "/api/v1/settings", "", 200, `"rules"`},
		{"GET", "/api/v1/settings", "", 200, `"geoip"`},
		{"PUT", "/api/v1/settings/alerts", `{"disabled":["new_device"],"cooldown_seconds":60,"upload_min_bytes_per_minute":1,"upload_factor":2}`, 200, "new_device"},
		{"PUT", "/api/v1/settings/alerts", `{"disabled":["bogus"],"cooldown_seconds":60,"upload_min_bytes_per_minute":1,"upload_factor":2}`, 400, "bogus"},
		{"POST", "/api/v1/captures", `{"device":"nope","seconds":5}`, 404, ""},
		{"POST", "/api/v1/captures", `{"device":"` + tp.Laptop.MAC.String() + `","seconds":999999}`, 400, "duration"},
		{"GET", "/metrics", "", 200, "netwatch_packets_total 130"},
		{"GET", "/api/v1/nothing", "", 404, ""},
	} {
		w := do(h, tt.method, tt.path, tt.body)
		if w.Code != tt.code || !strings.Contains(w.Body.String(), tt.want) {
			t.Errorf("%s %s: %d %s", tt.method, tt.path, w.Code, w.Body)
		}
	}
}

func TestClearAlerts(t *testing.T) {
	_, h := server(t)
	if w := do(h, "GET", "/api/v1/alerts", ""); !strings.Contains(w.Body.String(), "new_device") {
		t.Fatalf("no alerts to clear: %s", w.Body)
	}
	if w := do(h, "DELETE", "/api/v1/alerts", "", func(r *http.Request) { r.Header.Del("Authorization") }); w.Code != 401 {
		t.Errorf("without a token: %d", w.Code)
	}
	for range 2 { // clearing nothing is fine
		if w := do(h, "DELETE", "/api/v1/alerts", ""); w.Code != 200 {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	if w := do(h, "GET", "/api/v1/alerts", ""); w.Body.String() != "[]" {
		t.Errorf("alerts left: %s", w.Body)
	}
	if w := do(h, "GET", "/api/v1/devices", ""); !strings.Contains(w.Body.String(), "anna-macbook") {
		t.Error("devices were cleared too")
	}
}

func TestClearData(t *testing.T) {
	_, h := server(t)
	if w := do(h, "DELETE", "/api/v1/data", "", header("Sec-Fetch-Site", "cross-site")); w.Code != 403 {
		t.Errorf("cross-site: %d", w.Code)
	}
	if w := do(h, "DELETE", "/api/v1/data", "", func(r *http.Request) { r.Header.Del("Authorization") }); w.Code != 401 {
		t.Errorf("without a token: %d", w.Code)
	}
	if w := do(h, "GET", "/api/v1/devices", ""); !strings.Contains(w.Body.String(), "anna-macbook") {
		t.Error("cleared by a refused request")
	}
	if w := do(h, "DELETE", "/api/v1/data", ""); w.Code != 200 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	for _, p := range []string{"devices", "alerts", "flows?range=17000h"} {
		if w := do(h, "GET", "/api/v1/"+p, ""); w.Body.String() != "[]" {
			t.Errorf("%s: %s", p, w.Body)
		}
	}
}

func TestFlowContent(t *testing.T) {
	s, h := server(t)
	fl, err := s.engine.Store().Flows(t.Context(), store.FlowQuery{Filter: flows.Filter{Text: "cam.example.cn", App: "http"}})
	if err != nil || len(fl) != 1 {
		t.Fatal(fl, err)
	}
	path := fmt.Sprintf("/api/v1/flows/%d/content", fl[0].ID)
	// A replayed file is only read again if the engine was told its name.
	if w := do(h, "GET", path, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"messages":[]`) || !strings.Contains(w.Body.String(), `"client_port":52001`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := do(h, "GET", path, "", func(r *http.Request) { r.Header.Del("Authorization") }); w.Code != 401 {
		t.Errorf("without a token: %d", w.Code)
	}
	for p, want := range map[string]int{"/api/v1/flows/x/content": 400, "/api/v1/flows/7/content": 404} {
		if w := do(h, "GET", p, ""); w.Code != want {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

func TestExport(t *testing.T) {
	_, h := server(t)
	w := do(h, "GET", "/api/v1/export?format=csv&range=17000h", "")
	rows, err := csv.NewReader(w.Body).ReadAll()
	if err != nil || len(rows) < 10 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	w = do(h, "GET", "/api/v1/export?range=17000h", "")
	var fl []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &fl); err != nil || len(fl) != len(rows)-1 {
		t.Errorf("%d JSON flows, %v", len(fl), err)
	}
	var b bytes.Buffer
	fw := NewFlowWriter(&b, "csv")
	_ = fw.Write(&flows.Record{Flow: flows.Flow{Domain: "=HYPERLINK(1)", Client: netip.MustParseAddr("::1")}})
	_ = fw.Close()
	if !strings.Contains(b.String(), "'=HYPERLINK") {
		t.Errorf("formula not defused: %s", b.String())
	}
}

func TestEventStreamEndsOnShutdown(t *testing.T) {
	s, _ := server(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, ln) }()
	req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/api/v1/events?flows=1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	seen := map[string]bool{}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 1<<20)
	for len(seen) < 3 && sc.Scan() {
		if e, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
			seen[e] = true
		}
	}
	if !seen["status"] || !seen["devices"] || !seen["flows"] {
		t.Errorf("events %v", seen)
	}
	cancel()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil && !strings.Contains(err.Error(), "EOF") {
		t.Errorf("stream: %v", err)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("server did not stop with a stream open")
	}
}

func TestLoadToken(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadToken("", dir)
	b, err2 := LoadToken("", dir)
	if err != nil || err2 != nil || a != b || len(a) < 20 {
		t.Errorf("%q %q %v %v", a, b, err, err2)
	}
}
