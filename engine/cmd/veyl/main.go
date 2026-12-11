// Command veyl runs the Veyl engine: telemetry collection, detection, Shadow Mode,
// mitigation management and the dashboard API.
//
//	veyl serve          production (env-configured)
//	veyl serve --sim    real engine + API against the in-process simulated provider
//	veyl keygen         print a new credential-encryption key
//	veyl backup [dir]   write a consistent database snapshot now
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/alert"
	"github.com/franciscogfsm/Veyl/engine/internal/api"
	"github.com/franciscogfsm/Veyl/engine/internal/crypto"
	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/oauth"
	"github.com/franciscogfsm/Veyl/engine/internal/sigs"
	"github.com/franciscogfsm/Veyl/engine/internal/sim"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: veyl serve [--sim] | veyl keygen | veyl backup [dir] | veyl healthcheck")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "healthcheck": // for container health probes (the image has no shell or curl)
		addr := env("VEYL_ADDR", ":8080")
		if addr[0] == ':' {
			addr = "127.0.0.1" + addr
		}
		c := &http.Client{Timeout: 3 * time.Second}
		resp, err := c.Get("http://" + addr + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			os.Exit(1)
		}
	case "keygen":
		fmt.Printf("VEYL_MASTER_KEYS=k%s:%s\n", time.Now().UTC().Format("20060102"), crypto.NewKey())
	case "backup": // safe while the server runs (WAL + VACUUM INTO)
		dir := env("VEYL_BACKUP_DIR", "/data/backups")
		if len(os.Args) > 2 {
			dir = os.Args[2]
		}
		db, err := store.OpenSQLite(env("VEYL_DB_PATH", "/data/veyl.db"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		p, err := db.Backup(dir, 0, time.Now())
		db.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(p)
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		simMode := fs.Bool("sim", false, "use the simulated provider (synthetic data, accelerated time)")
		_ = fs.Parse(os.Args[2:])
		if err := serve(*simMode); err != nil {
			slog.Error("fatal", "err", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command")
		os.Exit(2)
	}
}

func serve(simMode bool) error {
	lg := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(lg)
	lg.Info("threat intel loaded", "version", sigs.IntelVersion)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	keySpec := os.Getenv("VEYL_MASTER_KEYS")
	if keySpec == "" {
		if !simMode {
			return errors.New("VEYL_MASTER_KEYS is required (run: veyl keygen)")
		}
		keySpec = "dev:" + crypto.NewKey()
	}
	keys, err := crypto.Parse(keySpec)
	if err != nil {
		return fmt.Errorf("VEYL_MASTER_KEYS: %w", err)
	}

	// The simulator defaults to memory so synthetic data never lands in a real database.
	var st store.Store = store.NewMemory()
	var db *store.SQLite
	if kind := env("VEYL_STORE", map[bool]string{true: "memory", false: "sqlite"}[simMode]); kind == "sqlite" {
		if db, err = store.OpenSQLite(env("VEYL_DB_PATH", "/data/veyl.db")); err != nil {
			return err
		}
		defer db.Close() // runs after the HTTP server stops: queued writes are drained
		st = db
	} else if kind != "memory" {
		return fmt.Errorf("VEYL_STORE must be sqlite or memory, got %q", kind)
	}

	opt := engine.DefaultOptions()
	if n, err := strconv.Atoi(os.Getenv("VEYL_WORKERS")); err == nil && n > 0 {
		opt.Workers = n
	}
	eng := engine.New(opt, st, lg)
	seq, last, err := st.LastAudit()
	if err != nil {
		return fmt.Errorf("load audit chain: %w", err)
	}
	eng.Audit.Resume(seq, last)

	redirect := env("VEYL_OAUTH_REDIRECT_URL", "")
	flow := oauth.NewFlow(
		oauth.App{ClientID: os.Getenv("VEYL_VERCEL_READ_CLIENT_ID"), ClientSecret: os.Getenv("VEYL_VERCEL_READ_CLIENT_SECRET"), RedirectURL: redirect},
		oauth.App{ClientID: os.Getenv("VEYL_VERCEL_WRITE_CLIENT_ID"), ClientSecret: os.Getenv("VEYL_VERCEL_WRITE_CLIENT_SECRET"), RedirectURL: redirect},
	)
	srv := &api.Server{Eng: eng, Store: st, Keys: keys, OAuth: flow, Log: lg,
		AdminToken: os.Getenv("VEYL_ADMIN_TOKEN"), AdminTenant: env("VEYL_ADMIN_TENANT", "self"),
		AppOrigin: env("VEYL_APP_ORIGIN", "http://localhost:3000"), AllowSignup: os.Getenv("VEYL_ALLOW_SIGNUP") == "true", FirstSignup: os.Getenv("VEYL_ALLOW_SIGNUP") == "first",
		TrustProxy: os.Getenv("VEYL_TRUST_PROXY") == "true", PublicURL: os.Getenv("VEYL_PUBLIC_URL")}
	if d := os.Getenv("VEYL_API_DOMAIN"); srv.PublicURL == "" && d != "" {
		srv.PublicURL = "https://" + d
	}

	if err := startAlerts(ctx, eng, srv, st, simMode, lg); err != nil {
		return err
	}

	if simMode {
		stopSim, err := startSim(ctx, eng, srv, st, keys)
		if err != nil {
			return err
		}
		defer stopSim()
	} else if err := restore(ctx, eng, srv, st, keys, lg); err != nil {
		return err
	}
	statePath, aiPath := "", ""
	if db != nil {
		statePath = env("VEYL_STATE_PATH", filepath.Join(filepath.Dir(env("VEYL_DB_PATH", "/data/veyl.db")), "detect-state.json"))
		loadState(eng, statePath, lg)
		aiPath = filepath.Join(filepath.Dir(statePath), "ai-cache.json")
		if err := srv.LoadAICache(aiPath); err != nil {
			lg.Warn("ai cache, starting empty", "err", err)
		}
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					saveState(eng, statePath, lg)
					if err := srv.SaveAICache(aiPath); err != nil {
						lg.Error("save ai cache", "err", err)
					}
				}
			}
		}()
	}
	if len(srv.AdminToken) > 0 && len(srv.AdminToken) < 24 && !simMode {
		return errors.New("VEYL_ADMIN_TOKEN must be at least 24 characters (or empty to use accounts only)")
	}

	mux := http.NewServeMux()
	mux.Handle("/", srv.Handler())
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		// Aggregate operational gauges only; no tenant data.
		fmt.Fprintf(w, "veyl_tracked_sources %d\n", eng.Detect.Sources())
	})
	hs := &http.Server{Addr: env("VEYL_ADDR", ":8080"), Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	go eng.Run(ctx)
	if db != nil {
		go housekeeping(ctx, db, lg)
	}
	if !simMode && os.Getenv("VEYL_VERIFY_CRAWLERS") != "false" {
		go func() { // published crawler ranges: at start, then daily (retry hourly on failure)
			for {
				wait := 24 * time.Hour
				if err := eng.RefreshCrawlers(ctx, nil); err != nil {
					lg.Warn("crawler ranges", "err", err)
					if eng.Crawlers.Len() == 0 {
						wait = time.Hour
					}
				}
				lg.Info("verified crawler ranges loaded", "prefixes", eng.Crawlers.Len())
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		}()
	}
	if !simMode && os.Getenv("VEYL_IP_ORIGIN") != "false" {
		go refreshIPInfo(ctx, eng, filepath.Join(filepath.Dir(env("VEYL_DB_PATH", "/data/veyl.db")), "ip2asn.tsv.gz"), lg)
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	lg.Info("veyl engine listening", "addr", hs.Addr, "sim", simMode, "store", fmt.Sprintf("%T", st))
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	if statePath != "" {
		saveState(eng, statePath, lg)
		if err := srv.SaveAICache(aiPath); err != nil {
			lg.Error("save ai cache", "err", err)
		}
	}
	return nil
}

// startAlerts turns on email alerts when a mail server is configured (VEYL_SMTP_*).
func startAlerts(ctx context.Context, eng *engine.Engine, srv *api.Server, st store.Store, simMode bool, lg *slog.Logger) error {
	cfg, ok, err := alert.FromEnv()
	if err != nil {
		return err
	}
	if !ok || simMode {
		return nil
	}
	n := alert.New(cfg.Send)
	n.Log = lg
	n.Recipients = srv.AlertRecipients
	n.AppURL = strings.TrimRight(strings.TrimSpace(strings.Split(srv.AppOrigin, ",")[0]), "/") + "/app"
	n.ProjectName = func(id string) string {
		rec, _, _ := eng.Project(id)
		return rec.Name
	}
	eng.OnHigh = n.High
	applied := eng.Mit.OnApplied
	eng.Mit.OnApplied = func(m model.Mitigation) {
		applied(m)
		if m.Actor == "engine" { // automatic blocks only: a person who clicked Block already knows
			inc, _ := st.GetIncident(m.TenantID, m.IncidentID)
			n.Blocked(m, inc)
		}
	}
	srv.Alerts = n
	go n.Run(ctx)
	lg.Info("email alerts on", "smtp", cfg.Host, "port", cfg.Port)
	return nil
}

// refreshIPInfo keeps the IP origin table current: the cached copy at start, a download when it
// is a day old, then daily (hourly retries while nothing is loaded), plus the Tor exit list.
func refreshIPInfo(ctx context.Context, eng *engine.Engine, path string, lg *slog.Logger) {
	age, err := eng.IPInfo.LoadFile(path)
	if err == nil {
		lg.Info("ip origin table loaded from cache", "ranges", eng.IPInfo.Len(), "age", age.Round(time.Minute).String())
	}
	for {
		wait := 24 * time.Hour
		if err != nil || age > 20*time.Hour {
			if err = eng.IPInfo.Refresh(ctx, nil, path); err != nil {
				lg.Warn("ip origin table", "err", err)
				if eng.IPInfo.Len() == 0 {
					wait = time.Hour
				}
			} else {
				lg.Info("ip origin table updated", "ranges", eng.IPInfo.Len())
			}
		}
		if terr := eng.IPInfo.RefreshTor(ctx, nil); terr != nil {
			lg.Warn("tor exit list", "err", terr)
		}
		age = 24 * time.Hour // from now on, refresh every cycle
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// saveState writes the detector's in-memory evidence atomically (temp file + rename).
func saveState(eng *engine.Engine, path string, lg *slog.Logger) {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err == nil {
		err = eng.Detect.Save(f, eng.Now())
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		lg.Error("save detector state", "err", err)
	}
}

// loadState restores evidence from the last run. A missing or broken file starts fresh.
func loadState(eng *engine.Engine, path string, lg *slog.Logger) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		defer f.Close()
		err = eng.Detect.Load(f, eng.Now())
	}
	if err != nil {
		lg.Error("load detector state, starting fresh", "err", err)
		return
	}
	lg.Info("detector state restored", "sources", eng.Detect.Sources())
}

// housekeeping applies retention hourly and writes a consistent backup on a schedule.
func housekeeping(ctx context.Context, db *store.SQLite, lg *slog.Logger) {
	every, err := time.ParseDuration(env("VEYL_BACKUP_EVERY", "24h"))
	if err != nil || every < time.Hour {
		every = 24 * time.Hour
	}
	keep, err := strconv.Atoi(env("VEYL_BACKUP_KEEP", "7"))
	if err != nil || keep < 1 {
		keep = 7
	}
	dir := env("VEYL_BACKUP_DIR", "/data/backups")
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	var lastBackup time.Time // resume the schedule from the newest snapshot, so restarts don't churn backups
	if old, _ := filepath.Glob(filepath.Join(dir, "veyl-*.db")); len(old) > 0 {
		if fi, err := os.Stat(old[len(old)-1]); err == nil {
			lastBackup = fi.ModTime()
		}
	}
	for {
		if err := db.Maintain(time.Now()); err != nil {
			lg.Error("database maintenance", "err", err)
		}
		if time.Since(lastBackup) >= every {
			if p, err := db.Backup(dir, keep, time.Now()); err != nil {
				lg.Error("database backup", "err", err)
			} else {
				lastBackup = time.Now()
				lg.Info("database backup written", "path", p)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// restore reconnects persisted projects. A project whose credentials fail is skipped,
// logged, and visible as unhealthy rather than blocking startup.
func restore(ctx context.Context, eng *engine.Engine, srv *api.Server, st store.Store, keys *crypto.Keyring, lg *slog.Logger) error {
	projects, err := st.ListProjects("")
	if err != nil {
		return fmt.Errorf("load projects: %w", err)
	}
	client := func(tenant, id string) (*vercel.Client, error) {
		if id == "" {
			return nil, nil
		}
		c, err := st.GetConnection(tenant, id)
		if err != nil {
			return nil, err
		}
		if keys.NeedsRotation(c.Sealed) {
			if c.Sealed, err = keys.Rotate(c.Sealed, c.ID); err != nil {
				return nil, err
			}
			if err := st.PutConnection(c); err != nil {
				return nil, err
			}
		}
		ts, err := srv.OAuth.TokenSource(c, keys, st)
		if err != nil {
			return nil, err
		}
		return vercel.New("", nil, ts, c.TeamID), nil
	}
	for _, p := range projects {
		read, err := client(p.TenantID, p.ReadConnectionID)
		if err != nil || read == nil {
			lg.Error("restore project", "project", p.ID, "err", "credential unavailable")
			continue
		}
		write, err := client(p.TenantID, p.WriteConnectionID)
		if err != nil {
			lg.Error("restore write access", "project", p.ID, "err", "credential unavailable; running read-only")
			write = nil
		}
		eng.AddProject(p, read, write)
	}
	mits, err := st.ListMitigations()
	if err != nil {
		return fmt.Errorf("load mitigations: %w", err)
	}
	eng.Mit.Restore(mits)
	lg.Info("restored", "projects", len(projects), "mitigations", len(mits))
	return nil
}

// startSim connects one synthetic project. 1 real second = 1 simulated minute.
func startSim(ctx context.Context, eng *engine.Engine, srv *api.Server, st store.Store, keys *crypto.Keyring) (func(), error) {
	start := time.Now().UTC().Truncate(time.Minute).Add(-2 * time.Hour)
	ps := sim.NewServer(sim.DefaultOptions(), start, uint64(time.Now().UnixNano()))
	ps.AddProject("prj_sim", "acme-storefront.vercel.app", sim.Scenario(42, 1))
	ts := httptest.NewServer(ps)
	eng.Now = ps.Clock
	srv.VercelAPI, srv.VercelHTTP = ts.URL, ts.Client()
	if srv.AdminToken == "" {
		srv.AdminToken = "dev"
	}
	tenant := srv.AdminTenant
	conn := store.Connection{ID: "conn_sim", TenantID: tenant, Provider: "vercel", Access: "write", Method: "token", Label: "Simulated provider", CreatedAt: start}
	sealed, err := oauth.Seal(keys, conn.ID, oauth.Secret{Token: "synthetic-token-not-a-real-credential"})
	if err != nil {
		return nil, err
	}
	conn.Sealed = sealed
	_ = st.PutConnection(conn)
	tok := func(context.Context) (string, error) { return "synthetic", nil }
	cl := vercel.New(ts.URL, ts.Client(), tok, "")
	rec := store.Project{ID: "prj_sim", TenantID: tenant, ReadConnectionID: conn.ID, WriteConnectionID: conn.ID, ProviderProjectID: "prj_sim",
		Name: "acme-storefront (synthetic)", Plan: "pro", Mode: model.ModeShadow, Allowlist: []string{"198.51.100.0/24"}, CreatedAt: start}
	_ = st.PutProject(rec)
	eng.AddProject(rec, cl, cl)
	if _, err := eng.Mit.InstallSensors(ctx, rec.ID, "sim", nil); err != nil {
		return nil, err
	}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for m := 0; ; m++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				ps.Step(m % 130) // loop the scenario
			}
		}
	}()
	return ts.Close, nil
}
