// Package api serves the HTTP API, live event stream, metrics and web UI.
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/ableinc/netwatch/internal/alerts"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/engine"
	"github.com/ableinc/netwatch/internal/flows"
	"github.com/ableinc/netwatch/internal/store"
	"github.com/ableinc/netwatch/internal/web"
)

const (
	maxStreams   = 16
	streamPeriod = 2 * time.Second
	streamFlows  = 200
	writeTimeout = 30 * time.Second
)

// Server handles HTTP requests for one engine.
type Server struct {
	engine  *engine.Engine
	token   string
	version string
	log     *slog.Logger
	streams atomic.Int32
}

// New returns a server. token must not be empty.
func New(e *engine.Engine, token, version string, log *slog.Logger) *Server {
	return &Server{engine: e, token: token, version: version, log: log}
}

// Handler returns the root handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(web.Files()))
	mux.HandleFunc("POST /api/v1/login", s.login)
	mux.HandleFunc("POST /api/v1/logout", s.logout)
	for pattern, h := range map[string]http.HandlerFunc{
		"GET /api/v1/status":                    s.status,
		"GET /api/v1/devices":                   s.devices,
		"GET /api/v1/devices/{id}":              s.device,
		"PATCH /api/v1/devices/{id}":            s.editDevice,
		"GET /api/v1/devices/{id}/bandwidth":    s.bandwidth,
		"GET /api/v1/devices/{id}/top":          s.top,
		"GET /api/v1/devices/{id}/destinations": s.destinations,
		"GET /api/v1/devices/{id}/lookups":      s.lookups,
		"GET /api/v1/flows/live":                s.liveFlows,
		"GET /api/v1/flows":                     s.storedFlows,
		"GET /api/v1/flows/{id}/content":        s.flowContent,
		"GET /api/v1/export":                    s.export,
		"GET /api/v1/alerts":                    s.alerts,
		"DELETE /api/v1/alerts":                 s.clearAlerts,
		"POST /api/v1/alerts/{id}/ack":          s.ackAlert,
		"DELETE /api/v1/data":                   s.clearData,
		"GET /api/v1/settings":                  s.settings,
		"PUT /api/v1/settings/alerts":           s.setRules,
		"GET /api/v1/captures":                  s.captures,
		"POST /api/v1/captures":                 s.startCapture,
		"POST /api/v1/captures/{id}/stop":       s.stopCapture,
		"GET /api/v1/captures/{id}/file":        s.captureFile,
		"GET /api/v1/events":                    s.events,
	} {
		mux.HandleFunc(pattern, s.auth(h))
	}
	if c := s.engine.Config().Web; c.Metrics {
		h := http.HandlerFunc(s.metrics)
		if !c.MetricsOpen {
			h = s.auth(h)
		}
		mux.Handle("GET /metrics", h)
	}
	return s.protect(mux)
}

func send(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		fail(w, http.StatusInternalServerError, "encoding response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func fail(w http.ResponseWriter, code int, msg string) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// reply sends v, or logs err and hides its details from the client.
func (s *Server) reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			s.log.Error("api request failed", "err", err)
		}
		fail(w, http.StatusInternalServerError, "internal error; see the netwatch log")
		return
	}
	send(w, v)
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.UnmarshalRead(r.Body, v, json.RejectUnknownMembers(true)); err != nil {
		fail(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func intParam(r *http.Request, name string, def, limit int) int {
	n, err := strconv.Atoi(r.FormValue(name))
	if err != nil || n < 1 {
		return def
	}
	return min(n, limit)
}

// span reads a look-back window such as "24h", capped at two years.
func span(r *http.Request, def time.Duration) time.Duration {
	d, err := time.ParseDuration(r.FormValue("range"))
	if err != nil || d <= 0 {
		return def
	}
	return min(d, 2*365*24*time.Hour)
}

func filterFrom(q url.Values) flows.Filter {
	return flows.Filter{Device: q.Get("device"), App: q.Get("app"), Transport: q.Get("transport"), Encrypted: q.Get("encrypted"), Text: q.Get("q")}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if !read(w, r, &req) {
		return
	}
	if !same(req.Token, s.token) {
		s.log.Warn("failed login", "remote", r.RemoteAddr)
		fail(w, http.StatusUnauthorized, "wrong token")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.session(), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 30 * 86400})
	send(w, map[string]bool{"ok": true})
}

func (s *Server) logout(w http.ResponseWriter, _ *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	send(w, map[string]bool{"ok": true})
}

type statusReply struct {
	engine.Status
	Version string    `json:"version"`
	Now     time.Time `json:"now"`
}

func (s *Server) statusNow() statusReply {
	return statusReply{s.engine.Status(), s.version, time.Now()}
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) { send(w, s.statusNow()) }

func (s *Server) devices(w http.ResponseWriter, _ *http.Request) {
	send(w, s.engine.Registry().List())
}

func (s *Server) device(w http.ResponseWriter, r *http.Request) {
	d, ok := s.engine.Registry().Get(r.PathValue("id"))
	if !ok {
		fail(w, http.StatusNotFound, "no such device")
		return
	}
	send(w, d)
}

func (s *Server) editDevice(w http.ResponseWriter, r *http.Request) {
	var m discovery.Meta
	if !read(w, r, &m) {
		return
	}
	d, err := s.engine.EditDevice(r.PathValue("id"), m)
	if errors.Is(err, discovery.ErrNotFound) {
		fail(w, http.StatusNotFound, "no such device")
		return
	}
	if errors.Is(err, engine.ErrPlaintextDisabled) {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.reply(w, d, err)
}

func (s *Server) bandwidth(w http.ResponseWriter, r *http.Request) {
	d := span(r, time.Hour)
	gran := "d"
	switch {
	case d <= 6*time.Hour:
		gran = "m"
	case d <= 14*24*time.Hour:
		gran = "h"
	}
	now := time.Now()
	pts, err := s.engine.Store().Rollup(r.Context(), r.PathValue("id"), gran, now.Add(-d), now)
	s.reply(w, map[string]any{"granularity": gran, "from": now.Add(-d), "to": now, "points": pts}, err)
}

func (s *Server) top(w http.ResponseWriter, r *http.Request) {
	out := map[string][]store.Top{}
	for _, kind := range []string{"domain", "dest", "app", "country"} {
		t, err := s.engine.Store().Tops(r.Context(), r.PathValue("id"), kind, time.Now().Add(-span(r, 24*time.Hour)), intParam(r, "limit", 10, 100))
		if err != nil {
			s.reply(w, nil, err)
			return
		}
		out[kind] = t
	}
	for i := range out["dest"] {
		d := &out["dest"][i]
		if a, err := netip.ParseAddr(d.Key); err == nil {
			l := s.engine.Location(a)
			d.Country, d.ASOrg = l.Country, l.ASOrg
		}
	}
	send(w, out)
}

func (s *Server) destinations(w http.ResponseWriter, r *http.Request) {
	d, err := s.engine.Store().Destinations(r.Context(), r.PathValue("id"), intParam(r, "limit", 50, 1000))
	s.reply(w, d, err)
}

func (s *Server) lookups(w http.ResponseWriter, r *http.Request) {
	l, total, err := s.engine.Store().Lookups(r.Context(), r.PathValue("id"),
		store.LookupQuery{Text: r.FormValue("q"), Problems: r.FormValue("problems") == "1", Limit: intParam(r, "limit", 50, 1000)})
	on, keep := s.engine.Lookups()
	s.reply(w, map[string]any{"enabled": on, "days": int(keep.Hours() / 24), "total": total, "lookups": l}, err)
}

func (s *Server) liveFlows(w http.ResponseWriter, r *http.Request) {
	send(w, s.engine.LiveFlows(filterFrom(r.URL.Query()), intParam(r, "limit", streamFlows, 5000)))
}

func (s *Server) flowQuery(r *http.Request) store.FlowQuery {
	return store.FlowQuery{Filter: filterFrom(r.URL.Query()), Since: time.Now().Add(-span(r, 24*time.Hour))}
}

func (s *Server) storedFlows(w http.ResponseWriter, r *http.Request) {
	q := s.flowQuery(r)
	q.Limit = intParam(r, "limit", 200, 5000)
	f, err := s.engine.Store().Flows(r.Context(), q)
	s.reply(w, f, err)
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	format, ctype := "json", "application/json"
	if r.FormValue("format") == "csv" {
		format, ctype = "csv", "text/csv; charset=utf-8"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="netwatch-flows.`+format+`"`)
	rc := http.NewResponseController(w)
	fw := NewFlowWriter(w, format)
	n := 0
	err := s.engine.Store().EachFlow(r.Context(), s.flowQuery(r), func(f *flows.Record) error {
		if n++; n%1000 == 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		}
		return fw.Write(f)
	})
	if err != nil {
		s.log.Error("export failed", "err", err)
		panic(http.ErrAbortHandler) // the client must not mistake this for a complete file
	}
	_ = fw.Close()
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	a, err := s.engine.Store().Alerts(r.Context(), r.FormValue("device"), r.FormValue("unacked") == "1", intParam(r, "limit", 200, 1000))
	s.reply(w, a, err)
}

func (s *Server) clearAlerts(w http.ResponseWriter, r *http.Request) {
	s.reply(w, map[string]bool{"ok": true}, s.engine.Store().ClearAlerts(r.Context()))
}

func (s *Server) ackAlert(w http.ResponseWriter, r *http.Request) {
	var id int64
	if p := r.PathValue("id"); p != "all" {
		var err error
		if id, err = strconv.ParseInt(p, 10, 64); err != nil || id < 1 {
			fail(w, http.StatusBadRequest, "invalid alert id")
			return
		}
	}
	err := s.engine.Store().AckAlert(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound, "no such alert")
		return
	}
	s.reply(w, map[string]bool{"ok": true}, err)
}

func (s *Server) clearData(w http.ResponseWriter, r *http.Request) {
	s.reply(w, map[string]bool{"ok": true}, s.engine.Clear(r.Context()))
}

func (s *Server) settings(w http.ResponseWriter, _ *http.Request) {
	m, err := s.engine.Config().Map()
	s.reply(w, map[string]any{"config": m, "rules": s.engine.Rules(), "geoip": s.engine.GeoSources()}, err)
}

func (s *Server) setRules(w http.ResponseWriter, r *http.Request) {
	var rules alerts.Rules
	if !read(w, r, &rules) {
		return
	}
	if err := s.engine.SetRules(r.Context(), rules); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	send(w, s.engine.Rules())
}

// flowContent sends what recordings hold of a flow. Like the recordings
// themselves, it is only ever requested by a signed-in user.
func (s *Server) flowContent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid flow id")
		return
	}
	c, ok, err := s.engine.FlowContent(r.Context(), id)
	if err == nil && !ok {
		fail(w, http.StatusNotFound, "no such flow")
		return
	}
	s.reply(w, c, err)
}

func (s *Server) captures(w http.ResponseWriter, _ *http.Request) { send(w, s.engine.Captures()) }

func (s *Server) startCapture(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Device  string `json:"device"`
		Seconds int    `json:"seconds"`
	}
	if !read(w, r, &req) {
		return
	}
	c, err := s.engine.StartCapture(req.Device, time.Duration(req.Seconds)*time.Second)
	switch {
	case errors.Is(err, discovery.ErrNotFound):
		fail(w, http.StatusNotFound, "no such device")
	case errors.Is(err, engine.ErrPcapDisabled), errors.Is(err, engine.ErrPcapBusy), errors.Is(err, engine.ErrPcapEnded), errors.Is(err, engine.ErrPcapDuration):
		fail(w, http.StatusBadRequest, err.Error())
	default:
		s.reply(w, c, err)
	}
}

func (s *Server) stopCapture(w http.ResponseWriter, r *http.Request) {
	if !s.engine.StopCapture(r.PathValue("id")) {
		fail(w, http.StatusNotFound, "no such running capture")
		return
	}
	send(w, map[string]bool{"ok": true})
}

func (s *Server) captureFile(w http.ResponseWriter, r *http.Request) {
	path, ok := s.engine.CapturePath(r.PathValue("id")) // only matches listed files
	if !ok {
		fail(w, http.StatusNotFound, "no such finished capture")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.reply(w, nil, err)
		return
	}
	defer f.Close()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	_, _ = io.Copy(w, f)
}

// events streams status, changed devices, new alerts and, on request, the
// flows matching the query's filter.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if s.streams.Add(1) > maxStreams {
		s.streams.Add(-1)
		fail(w, http.StatusServiceUnavailable, "too many live streams")
		return
	}
	defer s.streams.Add(-1)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	emit := func(event string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		return err
	}
	ch, unsubscribe := s.engine.Subscribe()
	defer unsubscribe()
	filter, withFlows := filterFrom(r.URL.Query()), r.FormValue("flows") == "1"
	var lastDevices []byte
	tick := time.NewTicker(streamPeriod)
	defer tick.Stop()
	for {
		err := emit("status", s.statusNow())
		if devs, merr := json.Marshal(s.engine.Registry().List()); merr == nil && !bytes.Equal(devs, lastDevices) {
			lastDevices = devs
			_, werr := fmt.Fprintf(w, "event: devices\ndata: %s\n\n", devs)
			err = errors.Join(err, werr)
		}
		if withFlows {
			err = errors.Join(err, emit("flows", s.engine.LiveFlows(filter, streamFlows)))
		}
		if err = errors.Join(err, rc.Flush()); err != nil {
			return
		}
	wait:
		for {
			select {
			case <-r.Context().Done():
				return
			case a := <-ch:
				if emit("alert", a) != nil || rc.Flush() != nil {
					return
				}
			case <-tick.C:
				break wait
			}
		}
	}
}

// metrics writes the Prometheus text format. Per-device series are left out:
// device identifiers are personal data and would be of unbounded cardinality.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	st := s.engine.Status()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	for _, m := range []struct {
		name, kind, help string
		v                uint64
	}{
		{"packets_total", "counter", "Packets processed.", st.Packets},
		{"bytes_total", "counter", "Bytes on the wire in processed packets.", st.Bytes},
		{"kernel_drops_total", "counter", "Packets dropped by the kernel before capture.", st.KernelDrops},
		{"queue_drops_total", "counter", "Packets dropped because workers were busy.", st.QueueDrops},
		{"decode_errors_total", "counter", "Packets that could not be decoded.", st.DecodeErrors},
		{"parser_panics_total", "counter", "Parser panics that were contained.", st.ParserPanics},
		{"write_errors_total", "counter", "Failed database writes.", st.WriteErrors},
		{"flows_evicted_total", "counter", "Flows evicted because the table was full.", st.FlowsEvicted},
		{"flows", "gauge", "Flows currently tracked.", uint64(st.Flows)},
		{"devices", "gauge", "Known devices.", uint64(st.Devices)},
		{"devices_online", "gauge", "Devices currently online.", uint64(st.DevicesOnline)},
		{"payload_captures_active", "gauge", "Payload captures currently running.", uint64(len(st.Capturing))},
	} {
		fmt.Fprintf(w, "# HELP netwatch_%s %s\n# TYPE netwatch_%s %s\nnetwatch_%s %d\n", m.name, m.help, m.name, m.kind, m.name, m.v)
	}
}

// Serve runs an HTTP server on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 16 << 10,
		BaseContext:    func(net.Listener) context.Context { return ctx }, // ends event streams on shutdown
		ErrorLog:       slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- srv.Shutdown(sctx)
	})
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		if stop() {
			return err
		}
	}
	return <-done
}
