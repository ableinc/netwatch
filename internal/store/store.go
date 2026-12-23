// Package store persists devices, flows, rollups and alerts in SQLite.
package store

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/ableinc/netwatch/internal/alerts"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/flows"
)

// migrations are applied in order; never edit one that has been released.
var migrations = []string{
	`CREATE TABLE devices (
		id TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, data TEXT NOT NULL
	) WITHOUT ROWID;
	CREATE TABLE flows (
		id INTEGER PRIMARY KEY, start INTEGER NOT NULL, last INTEGER NOT NULL,
		client_dev TEXT NOT NULL, server_dev TEXT NOT NULL,
		client TEXT NOT NULL, server TEXT NOT NULL, client_port INTEGER NOT NULL, server_port INTEGER NOT NULL,
		transport TEXT NOT NULL, direction TEXT NOT NULL, app TEXT NOT NULL, domain TEXT NOT NULL, domain_src TEXT NOT NULL,
		alpn TEXT NOT NULL, ech INTEGER NOT NULL, encrypted INTEGER NOT NULL, sensitive TEXT NOT NULL, state TEXT NOT NULL,
		bytes_out INTEGER NOT NULL, bytes_in INTEGER NOT NULL, pkts_out INTEGER NOT NULL, pkts_in INTEGER NOT NULL, retrans INTEGER NOT NULL,
		vlan INTEGER NOT NULL, nat_client TEXT NOT NULL, country TEXT NOT NULL, asn INTEGER NOT NULL, as_org TEXT NOT NULL,
		pid INTEGER NOT NULL, process TEXT NOT NULL, user TEXT NOT NULL, active INTEGER NOT NULL
	);
	CREATE INDEX flows_last ON flows(last);
	CREATE INDEX flows_client ON flows(client_dev, last);
	CREATE INDEX flows_server ON flows(server_dev, last);
	CREATE TABLE rollups (
		device TEXT NOT NULL, gran TEXT NOT NULL, ts INTEGER NOT NULL,
		bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, pkts_in INTEGER NOT NULL, pkts_out INTEGER NOT NULL, flows INTEGER NOT NULL,
		PRIMARY KEY (device, gran, ts)
	) WITHOUT ROWID;
	CREATE INDEX rollups_age ON rollups(gran, ts);
	CREATE TABLE tops (
		device TEXT NOT NULL, kind TEXT NOT NULL, hour INTEGER NOT NULL, key TEXT NOT NULL,
		bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, flows INTEGER NOT NULL,
		PRIMARY KEY (device, kind, hour, key)
	) WITHOUT ROWID;
	CREATE INDEX tops_age ON tops(hour);
	CREATE TABLE destinations (
		device TEXT NOT NULL, dest TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
		PRIMARY KEY (device, dest)
	) WITHOUT ROWID;
	CREATE INDEX destinations_first ON destinations(device, first_seen);
	CREATE TABLE alerts (
		id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
		device TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, acked INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX alerts_ts ON alerts(ts);
	CREATE TABLE learned (
		device TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, PRIMARY KEY (device, kind, key)
	) WITHOUT ROWID;
	CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;`,
	// The latest known location of a destination, taken from stored flows at first.
	`ALTER TABLE destinations ADD COLUMN country TEXT NOT NULL DEFAULT '';
	ALTER TABLE destinations ADD COLUMN as_org TEXT NOT NULL DEFAULT '';
	UPDATE destinations SET country=f.country, as_org=f.as_org FROM (
		SELECT client_dev, iif(domain='', server, domain) AS dest, country, as_org, max(last) FROM flows
		WHERE direction='outbound' AND (country<>'' OR as_org<>'') GROUP BY 1, 2
	) AS f WHERE f.client_dev=destinations.device AND f.dest=destinations.dest;`,
	// Packets of plaintext flows, for devices where that is turned on.
	`CREATE TABLE content (
		id INTEGER PRIMARY KEY, flow INTEGER NOT NULL, ts INTEGER NOT NULL, flags INTEGER NOT NULL, seq INTEGER NOT NULL, len INTEGER NOT NULL, data BLOB NOT NULL
	);
	CREATE INDEX content_flow ON content(flow);`,
	`CREATE TABLE lookups (
		device TEXT NOT NULL, name TEXT NOT NULL, type INTEGER NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
		times INTEGER NOT NULL, outcome INTEGER NOT NULL, answers TEXT NOT NULL,
		PRIMARY KEY (device, name, type)
	) WITHOUT ROWID;
	CREATE INDEX lookups_age ON lookups(last_seen);`,
}

// Store is the database handle.
type Store struct {
	w *sql.DB // single writer connection; nil when read-only
	r *sql.DB
}

func dsn(path string, opts ...string) string {
	return (&url.URL{Scheme: "file", Opaque: (&url.URL{Path: path}).EscapedPath()}).String() + "?" + strings.Join(opts, "&")
}

// Open opens or creates the database and applies migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	pragmas := []string{"_pragma=busy_timeout(5000)", "_pragma=journal_mode(WAL)", "_pragma=synchronous(NORMAL)", "_pragma=secure_delete(ON)", "_txlock=immediate"}
	w, err := sql.Open("sqlite", dsn(path, pragmas...))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	if err := migrate(ctx, w); err != nil {
		w.Close()
		return nil, fmt.Errorf("database %s: %w", path, err)
	}
	r, err := sql.Open("sqlite", dsn(path, "mode=ro", "_pragma=busy_timeout(5000)"))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	return &Store{w: w, r: r}, nil
}

// OpenReadOnly opens an existing database for queries.
func OpenReadOnly(ctx context.Context, path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("no netwatch database: %w", err)
	}
	r, err := sql.Open("sqlite", dsn(path, "mode=ro", "_pragma=busy_timeout(5000)"))
	if err != nil {
		return nil, err
	}
	var v int
	if err := r.QueryRowContext(ctx, "SELECT max(version) FROM schema_migrations").Scan(&v); err != nil {
		r.Close()
		return nil, fmt.Errorf("opening %s (try running as the netwatch user or with sudo): %w", path, err)
	}
	if v != len(migrations) {
		r.Close()
		return nil, fmt.Errorf("%s has schema version %d but this binary expects %d", path, v, len(migrations))
	}
	return &Store{r: r}, nil
}

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied INTEGER NOT NULL)"); err != nil {
		return err
	}
	var have int
	if err := db.QueryRowContext(ctx, "SELECT coalesce(max(version), 0) FROM schema_migrations").Scan(&have); err != nil {
		return err
	}
	if have > len(migrations) {
		return fmt.Errorf("schema version %d is newer than this binary supports (%d)", have, len(migrations))
	}
	for v := have + 1; v <= len(migrations); v++ {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, migrations[v-1]); err == nil {
			_, err = tx.ExecContext(ctx, "INSERT INTO schema_migrations VALUES (?, ?)", v, time.Now().UnixMilli())
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", v, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %d: %w", v, err)
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error {
	err := s.r.Close()
	if s.w != nil {
		err = errors.Join(err, s.w.Close())
	}
	return err
}

// Traffic counts bytes and packets relative to a device.
type Traffic struct {
	BytesIn, BytesOut, PktsIn, PktsOut, Flows uint64
}

// RollupKey addresses one bandwidth bucket.
type RollupKey struct {
	Device string
	Gran   byte // 'm', 'h' or 'd'
	TS     int64
}

// TopKey addresses one hourly total.
type TopKey struct {
	Device, Kind, Key string
	Hour              int64
}

// newerDest merges two entries for a destination. The location is that of the
// later contact, unless it is unknown.
const newerDest = `first_seen=min(first_seen, excluded.first_seen), last_seen=max(last_seen, excluded.last_seen),
	(country, as_org)=(SELECT iif(n, excluded.country, country), iif(n, excluded.as_org, as_org)
		FROM (SELECT excluded.last_seen>=last_seen AND (excluded.country<>'' OR excluded.as_org<>'') AS n))`

// DestKey is a device and the domain or address it contacted.
type DestKey struct{ Device, Dest string }

// Contact is when a destination was contacted and where it was the last time.
type Contact struct {
	First, Last    time.Time
	Country, ASOrg string
}

// Batch is a set of changes applied atomically. Counters are deltas.
type Batch struct {
	Devices []discovery.Device
	Flows   []flows.Record
	Rollups map[RollupKey]Traffic
	Tops    map[TopKey]Traffic
	Dests   map[DestKey]Contact
	Alerts  []alerts.Alert // IDs are filled in
	Learned []alerts.Learned
	Content []Packet
	Lookups map[LookupKey]Lookup
	Moves   []Move // applied last
}

// Move credits history to another device. With a valid IP only the flows of
// that address move; totals are not kept per address. Otherwise From is gone
// and To takes over everything.
type Move struct {
	From, To string
	IP       netip.Addr
	Since    time.Time
}

// Empty reports whether there is nothing to write.
func (b *Batch) Empty() bool {
	return len(b.Devices)+len(b.Flows)+len(b.Rollups)+len(b.Tops)+len(b.Dests)+len(b.Alerts)+len(b.Learned)+len(b.Content)+len(b.Lookups)+len(b.Moves) == 0
}

const flowCols = `id, start, last, client_dev, server_dev, client, server, client_port, server_port, transport, direction, app, domain, domain_src,
	alpn, ech, encrypted, sensitive, state, bytes_out, bytes_in, pkts_out, pkts_in, retrans, vlan, nat_client, country, asn, as_org, pid, process, user, active`

// Write applies a batch in one transaction.
func (s *Store) Write(ctx context.Context, b *Batch) (err error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	// each prepares q once and runs it for every element the loop yields.
	each := func(n int, q string, loop func(exec func(args ...any) (sql.Result, error)) error) error {
		if n == 0 {
			return nil
		}
		st, err := tx.PrepareContext(ctx, q)
		if err != nil {
			return err
		}
		defer st.Close()
		return loop(func(args ...any) (sql.Result, error) { return st.ExecContext(ctx, args...) })
	}
	type exec = func(args ...any) (sql.Result, error)

	if err = each(len(b.Devices), `INSERT INTO devices VALUES (?,?,?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, data=excluded.data`, func(x exec) error {
		for i := range b.Devices {
			d := &b.Devices[i]
			data, err := json.Marshal(d)
			if err != nil {
				return err
			}
			if _, err := x(d.ID, d.FirstSeen.UnixMilli(), d.LastSeen.UnixMilli(), string(data)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Flows), `INSERT OR REPLACE INTO flows (`+flowCols+`) VALUES (?`+strings.Repeat(",?", 32)+`)`, func(x exec) error {
		for i := range b.Flows {
			f := &b.Flows[i]
			nat := ""
			if f.NATClient.IsValid() {
				nat = f.NATClient.String()
			}
			if _, err := x(int64(f.ID), f.Start.UnixMilli(), f.Last.UnixMilli(), f.ClientDevice, f.ServerDevice, f.Client.String(), f.Server.String(),
				f.ClientPort, f.ServerPort, f.Transport, f.Direction, f.App, f.Domain, f.DomainSrc, f.ALPN, f.ECH, uint8(f.Encrypted), f.Sensitive, f.State,
				int64(f.BytesOut), int64(f.BytesIn), int64(f.PktsOut), int64(f.PktsIn), f.Retrans, f.VLAN, nat, f.Country, f.ASN, f.ASOrg, f.PID, f.Process, f.User, f.Active); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Rollups), `INSERT INTO rollups VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out,
		pkts_in=pkts_in+excluded.pkts_in, pkts_out=pkts_out+excluded.pkts_out, flows=flows+excluded.flows`, func(x exec) error {
		for k, t := range b.Rollups {
			if _, err := x(k.Device, string(k.Gran), k.TS, int64(t.BytesIn), int64(t.BytesOut), int64(t.PktsIn), int64(t.PktsOut), int64(t.Flows)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Tops), `INSERT INTO tops VALUES (?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out, flows=flows+excluded.flows`, func(x exec) error {
		for k, t := range b.Tops {
			if _, err := x(k.Device, k.Kind, k.Hour, k.Key, int64(t.BytesIn), int64(t.BytesOut), int64(t.Flows)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Dests), `INSERT INTO destinations (device, dest, first_seen, last_seen, country, as_org) VALUES (?,?,?,?,?,?) ON CONFLICT DO UPDATE SET `+newerDest, func(x exec) error {
		for k, c := range b.Dests {
			if _, err := x(k.Device, k.Dest, c.First.UnixMilli(), c.Last.UnixMilli(), c.Country, c.ASOrg); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Alerts), `INSERT INTO alerts (ts, kind, severity, device, title, detail) VALUES (?,?,?,?,?,?)`, func(x exec) error {
		for i := range b.Alerts {
			a := &b.Alerts[i]
			res, err := x(a.Time.UnixMilli(), a.Kind, a.Severity, a.Device, a.Title, a.Detail)
			if err != nil {
				return err
			}
			a.ID, _ = res.LastInsertId()
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Learned), `INSERT OR IGNORE INTO learned VALUES (?,?,?)`, func(x exec) error {
		for _, l := range b.Learned {
			if _, err := x(l.Device, l.Kind, l.Key); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Content), `INSERT INTO content (flow, ts, flags, seq, len, data) VALUES (?,?,?,?,?,?)`, func(x exec) error {
		for i := range b.Content {
			p := &b.Content[i]
			if _, err := x(int64(p.Flow), p.Time.UnixMicro(), p.flags(), p.Seq, p.Len, append([]byte{}, p.Data...)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err = each(len(b.Lookups), `INSERT INTO lookups VALUES (?,?,?,?,?,?,?,?)`+addLookup, func(x exec) error {
		for k, l := range b.Lookups {
			if _, err := x(k.Device, k.Name, k.Type, l.First.UnixMilli(), l.Last.UnixMilli(), int64(l.Times), uint8(l.Outcome), l.Answers); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, m := range b.Moves {
		if err = m.apply(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (m Move) apply(ctx context.Context, tx *sql.Tx) error {
	type stmt struct {
		q    string
		args []any
	}
	var todo []stmt
	if m.IP.IsValid() {
		ip, since := m.IP.String(), m.Since.UnixMilli()
		todo = []stmt{
			{`UPDATE flows SET client_dev=? WHERE client_dev=? AND last>=? AND client=? AND nat_client=''`, []any{m.To, m.From, since, ip}},
			{`UPDATE flows SET server_dev=? WHERE server_dev=? AND last>=? AND server=?`, []any{m.To, m.From, since, ip}},
		}
	} else {
		both := []any{m.To, m.From}
		todo = []stmt{
			{`UPDATE flows SET client_dev=? WHERE client_dev=?`, both},
			{`UPDATE flows SET server_dev=? WHERE server_dev=?`, both},
			{`UPDATE alerts SET device=? WHERE device=?`, both},
			// WHERE also keeps SQLite from reading ON CONFLICT as a join condition.
			{`INSERT INTO rollups SELECT ?, gran, ts, bytes_in, bytes_out, pkts_in, pkts_out, flows FROM rollups WHERE device=? ON CONFLICT DO UPDATE SET
				bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out, pkts_in=pkts_in+excluded.pkts_in, pkts_out=pkts_out+excluded.pkts_out, flows=flows+excluded.flows`, both},
			{`INSERT INTO tops SELECT ?, kind, hour, key, bytes_in, bytes_out, flows FROM tops WHERE device=? ON CONFLICT DO UPDATE SET
				bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out, flows=flows+excluded.flows`, both},
			{`INSERT INTO destinations (device, dest, first_seen, last_seen, country, as_org)
				SELECT ?, dest, first_seen, last_seen, country, as_org FROM destinations WHERE device=? ON CONFLICT DO UPDATE SET ` + newerDest, both},
			{`INSERT INTO lookups SELECT ?, name, type, first_seen, last_seen, times, outcome, answers FROM lookups WHERE device=?` + addLookup, both},
			{`INSERT OR IGNORE INTO learned SELECT ?, kind, key FROM learned WHERE device=?`, both},
		}
		for _, t := range []string{"rollups", "tops", "destinations", "lookups", "learned"} {
			todo = append(todo, stmt{"DELETE FROM " + t + " WHERE device=?", []any{m.From}})
		}
		todo = append(todo, stmt{"DELETE FROM devices WHERE id=?", []any{m.From}})
	}
	for _, s := range todo {
		if _, err := tx.ExecContext(ctx, s.q, s.args...); err != nil {
			return fmt.Errorf("crediting %s to %s: %w", m.From, m.To, err)
		}
	}
	return nil
}

// query runs q and calls scan for each row.
func (s *Store) query(ctx context.Context, q string, args []any, scan func(*sql.Rows) error) error {
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Devices returns all stored devices ordered by first appearance.
func (s *Store) Devices(ctx context.Context) ([]discovery.Device, error) {
	out := []discovery.Device{}
	err := s.query(ctx, "SELECT data FROM devices ORDER BY first_seen, id", nil, func(r *sql.Rows) error {
		var data string
		if err := r.Scan(&data); err != nil {
			return err
		}
		var d discovery.Device
		if err := json.Unmarshal([]byte(data), &d); err != nil {
			return err
		}
		out = append(out, d)
		return nil
	})
	return out, err
}

// FlowQuery selects stored flows, newest first.
type FlowQuery struct {
	flows.Filter
	Since, Until time.Time
	Limit        int
}

// EachFlow streams matching flows to fn.
func (s *Store) EachFlow(ctx context.Context, q FlowQuery, fn func(*flows.Record) error) error {
	where, args := []string{"1"}, []any{}
	add := func(cond string, v ...any) { where, args = append(where, cond), append(args, v...) }
	if !q.Since.IsZero() {
		add("last >= ?", q.Since.UnixMilli())
	}
	if !q.Until.IsZero() {
		add("start <= ?", q.Until.UnixMilli())
	}
	if q.Device != "" {
		add("(client_dev = ? OR server_dev = ?)", q.Device, q.Device)
	}
	if q.App != "" {
		add("app = ?", q.App)
	}
	if q.Transport != "" {
		add("transport = ?", q.Transport)
	}
	switch q.Encrypted {
	case "yes":
		add("encrypted = 1")
	case "no":
		add("encrypted = 2")
	case "unknown":
		add("encrypted = 0")
	}
	if q.Text != "" {
		t := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q.Text) + "%"
		conds := make([]string, 0, 7)
		vals := make([]any, 0, 7)
		for _, c := range []string{"domain", "app", "process", "client", "server", "as_org", "country"} {
			conds, vals = append(conds, c+` LIKE ? ESCAPE '\'`), append(vals, t)
		}
		add("("+strings.Join(conds, " OR ")+")", vals...)
	}
	sqlText := "SELECT " + flowCols + " FROM flows WHERE " + strings.Join(where, " AND ") + " ORDER BY last DESC, id DESC"
	if q.Limit > 0 {
		sqlText += " LIMIT ?"
		args = append(args, q.Limit)
	}
	return s.query(ctx, sqlText, args, scanFlow(fn))
}

// Flow returns one flow by id.
func (s *Store) Flow(ctx context.Context, id uint64) (f flows.Record, ok bool, err error) {
	err = s.query(ctx, "SELECT "+flowCols+" FROM flows WHERE id=?", []any{int64(id)}, scanFlow(func(r *flows.Record) error { f, ok = *r, true; return nil }))
	return f, ok, err
}

func scanFlow(fn func(*flows.Record) error) func(*sql.Rows) error {
	return func(r *sql.Rows) error {
		var f flows.Record
		var id, start, last int64
		var client, server, nat string
		var enc uint8
		if err := r.Scan(&id, &start, &last, &f.ClientDevice, &f.ServerDevice, &client, &server, &f.ClientPort, &f.ServerPort, &f.Transport, &f.Direction,
			&f.App, &f.Domain, &f.DomainSrc, &f.ALPN, &f.ECH, &enc, &f.Sensitive, &f.State, &f.BytesOut, &f.BytesIn, &f.PktsOut, &f.PktsIn, &f.Retrans, &f.VLAN,
			&nat, &f.Country, &f.ASN, &f.ASOrg, &f.PID, &f.Process, &f.User, &f.Active); err != nil {
			return err
		}
		f.ID, f.Start, f.Last, f.Encrypted = uint64(id), time.UnixMilli(start), time.UnixMilli(last), flows.Encryption(enc)
		f.Client, _ = netip.ParseAddr(client)
		f.Server, _ = netip.ParseAddr(server)
		f.NATClient, _ = netip.ParseAddr(nat)
		return fn(&f)
	}
}

// Flows collects matching flows.
func (s *Store) Flows(ctx context.Context, q FlowQuery) ([]flows.Record, error) {
	out := []flows.Record{}
	err := s.EachFlow(ctx, q, func(f *flows.Record) error { out = append(out, *f); return nil })
	return out, err
}

// Point is one bandwidth bucket.
type Point struct {
	Time     time.Time `json:"time"`
	BytesIn  uint64    `json:"bytes_in"`
	BytesOut uint64    `json:"bytes_out"`
	Flows    uint64    `json:"flows"`
}

// Network is the pseudo device id holding internet totals for all devices.
const Network = "*"

// Rollup returns the bandwidth series of a device. gran is m, h or d.
func (s *Store) Rollup(ctx context.Context, device, gran string, from, to time.Time) ([]Point, error) {
	out := []Point{}
	err := s.query(ctx, "SELECT ts, bytes_in, bytes_out, flows FROM rollups WHERE device=? AND gran=? AND ts>=? AND ts<=? ORDER BY ts",
		[]any{device, gran, from.Unix(), to.Unix()}, func(r *sql.Rows) error {
			var p Point
			var ts int64
			err := r.Scan(&ts, &p.BytesIn, &p.BytesOut, &p.Flows)
			p.Time = time.Unix(ts, 0)
			out = append(out, p)
			return err
		})
	return out, err
}

// Top is one entry of a ranking.
type Top struct {
	Key      string `json:"key"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
	Flows    uint64 `json:"flows"`
	Country  string `json:"country,omitzero"` // of addresses; set by the API
	ASOrg    string `json:"as_org,omitzero"`
}

// Tops ranks keys of a kind (domain, dest, app or country) by total bytes.
func (s *Store) Tops(ctx context.Context, device, kind string, since time.Time, limit int) ([]Top, error) {
	out := []Top{}
	err := s.query(ctx, "SELECT key, sum(bytes_in), sum(bytes_out), sum(flows) FROM tops WHERE device=? AND kind=? AND hour>=? GROUP BY key ORDER BY sum(bytes_in)+sum(bytes_out) DESC, key LIMIT ?",
		[]any{device, kind, since.Truncate(time.Hour).Unix(), limit}, func(r *sql.Rows) error {
			var t Top
			err := r.Scan(&t.Key, &t.BytesIn, &t.BytesOut, &t.Flows)
			out = append(out, t)
			return err
		})
	return out, err
}

// Destination is a place a device has contacted.
type Destination struct {
	Dest  string    `json:"destination"`
	First time.Time `json:"first_seen"`
	Last  time.Time `json:"last_seen"`

	Country string `json:"country,omitzero"` // at the last contact
	ASOrg   string `json:"as_org,omitzero"`
}

// Destinations lists the most recently discovered destinations of a device.
func (s *Store) Destinations(ctx context.Context, device string, limit int) ([]Destination, error) {
	out := []Destination{}
	err := s.query(ctx, "SELECT dest, first_seen, last_seen, country, as_org FROM destinations WHERE device=? ORDER BY first_seen DESC, dest LIMIT ?", []any{device, limit}, func(r *sql.Rows) error {
		var d Destination
		var first, last int64
		err := r.Scan(&d.Dest, &first, &last, &d.Country, &d.ASOrg)
		d.First, d.Last = time.UnixMilli(first), time.UnixMilli(last)
		out = append(out, d)
		return err
	})
	return out, err
}

// Alerts lists alerts, newest first.
func (s *Store) Alerts(ctx context.Context, device string, unackedOnly bool, limit int) ([]alerts.Alert, error) {
	out := []alerts.Alert{}
	err := s.query(ctx, "SELECT id, ts, kind, severity, device, title, detail, acked FROM alerts WHERE (?='' OR device=?) AND (NOT ? OR acked=0) ORDER BY ts DESC, id DESC LIMIT ?",
		[]any{device, device, unackedOnly, limit}, func(r *sql.Rows) error {
			var a alerts.Alert
			var ts int64
			err := r.Scan(&a.ID, &ts, &a.Kind, &a.Severity, &a.Device, &a.Title, &a.Detail, &a.Acked)
			a.Time = time.UnixMilli(ts)
			out = append(out, a)
			return err
		})
	return out, err
}

// AckAlert marks one alert as read, or all of them when id is 0.
func (s *Store) AckAlert(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx, "UPDATE alerts SET acked=1 WHERE ?=0 OR id=?", id, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 && id != 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ClearAlerts deletes all alerts.
func (s *Store) ClearAlerts(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, "DELETE FROM alerts")
	return err
}

// Learned returns what is already considered normal per device.
func (s *Store) Learned(ctx context.Context) ([]alerts.Learned, error) {
	var out []alerts.Learned
	err := s.query(ctx, "SELECT device, kind, key FROM learned", nil, func(r *sql.Rows) error {
		var l alerts.Learned
		err := r.Scan(&l.Device, &l.Kind, &l.Key)
		out = append(out, l)
		return err
	})
	return out, err
}

// Setting loads a JSON value stored under key into v and reports whether it existed.
func (s *Store) Setting(ctx context.Context, key string, v any) (bool, error) {
	var data string
	err := s.r.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", key).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(data), v)
}

// PutSetting stores v as JSON under key.
func (s *Store) PutSetting(ctx context.Context, key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, "INSERT OR REPLACE INTO settings VALUES (?,?)", key, string(data))
	return err
}

// Clear deletes all monitoring data and the given settings. Other settings stay.
func (s *Store) Clear(ctx context.Context, settings ...string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // does nothing after a commit
	for _, t := range []string{"devices", "flows", "rollups", "tops", "destinations", "alerts", "learned", "content", "lookups"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+t); err != nil {
			return err
		}
	}
	for _, k := range settings {
		if _, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE key=?", k); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Compact returns unused space to the file system and empties the write-ahead
// log, which still has deleted data.
func (s *Store) Compact(ctx context.Context) error {
	for _, q := range []string{"VACUUM", "PRAGMA wal_checkpoint(TRUNCATE)"} {
		if _, err := s.w.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// Retain deletes data older than the configured limits.
func (s *Store) Retain(ctx context.Context, now time.Time, c config.Storage) error {
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	for _, d := range []struct {
		q    string
		args []any
	}{
		{"DELETE FROM flows WHERE last < ?", []any{ago(c.FlowDays).UnixMilli()}},
		{"DELETE FROM rollups WHERE gran='m' AND ts < ?", []any{ago(c.MinuteDays).Unix()}},
		{"DELETE FROM rollups WHERE gran='h' AND ts < ?", []any{ago(c.HourDays).Unix()}},
		{"DELETE FROM rollups WHERE gran='d' AND ts < ?", []any{ago(c.DayDays).Unix()}},
		{"DELETE FROM tops WHERE hour < ?", []any{ago(c.HourDays).Unix()}},
		{"DELETE FROM destinations WHERE last_seen < ?", []any{ago(c.HourDays).UnixMilli()}},
		{"DELETE FROM lookups WHERE last_seen < ?", []any{ago(c.LookupDays).UnixMilli()}},
		{`DELETE FROM lookups WHERE (device, name, type) IN (SELECT device, name, type FROM
			(SELECT device, name, type, row_number() OVER (PARTITION BY device ORDER BY last_seen DESC) AS n FROM lookups) WHERE n > ?)`, []any{maxLookups}},
		{"DELETE FROM alerts WHERE ts < ?", []any{ago(c.AlertDays).UnixMilli()}},
	} {
		if _, err := s.w.ExecContext(ctx, d.q, d.args...); err != nil {
			return err
		}
	}
	_, err := s.w.ExecContext(ctx, "PRAGMA optimize")
	return err
}
