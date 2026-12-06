// Command veyl runs the Veyl engine: telemetry collection, detection, Shadow Mode,
// mitigation management and the dashboard API.
//
//	veyl serve          production (env-configured)
//	veyl serve --sim    real engine + API against the in-process simulated provider
//	veyl keygen         print a new credential-encryption key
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
	"strconv"
	"syscall"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/api"
	"github.com/franciscogfsm/Veyl/engine/internal/crypto"
	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/oauth"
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
		fmt.Fprintln(os.Stderr, "usage: veyl serve [--sim] | veyl keygen | veyl healthcheck")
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

	var st store.Store = store.NewMemory()
	if env("VEYL_STORE", "memory") == "supabase" {
		u, k := os.Getenv("SUPABASE_URL"), os.Getenv("SUPABASE_SERVICE_ROLE_KEY")
		if u == "" || k == "" {
			return errors.New("VEYL_STORE=supabase requires SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY")
		}
		st = store.NewSupabase(u, k)
	}

	opt := engine.DefaultOptions()
	if n, err := strconv.Atoi(os.Getenv("VEYL_WORKERS")); err == nil && n > 0 {
		opt.Workers = n
	}
	eng := engine.New(opt, st, lg)

	redirect := env("VEYL_OAUTH_REDIRECT_URL", "")
	flow := oauth.NewFlow(
		oauth.App{ClientID: os.Getenv("VEYL_VERCEL_READ_CLIENT_ID"), ClientSecret: os.Getenv("VEYL_VERCEL_READ_CLIENT_SECRET"), RedirectURL: redirect},
		oauth.App{ClientID: os.Getenv("VEYL_VERCEL_WRITE_CLIENT_ID"), ClientSecret: os.Getenv("VEYL_VERCEL_WRITE_CLIENT_SECRET"), RedirectURL: redirect},
	)
	srv := &api.Server{Eng: eng, Store: st, Keys: keys, OAuth: flow, Log: lg,
		AdminToken: os.Getenv("VEYL_ADMIN_TOKEN"), AdminTenant: env("VEYL_ADMIN_TENANT", "self"),
		AppOrigin: env("VEYL_APP_ORIGIN", "http://localhost:3000")}
	if sec := os.Getenv("VEYL_SUPABASE_JWT_SECRET"); sec != "" || os.Getenv("SUPABASE_URL") != "" {
		jwks := env("VEYL_SUPABASE_JWKS_URL", "")
		if jwks == "" && os.Getenv("SUPABASE_URL") != "" {
			jwks = os.Getenv("SUPABASE_URL") + "/auth/v1/.well-known/jwks.json"
		}
		srv.JWT = &api.Verifier{HSSecret: []byte(sec), JWKSURL: jwks}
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
	if srv.AdminToken == "" && srv.JWT == nil {
		return errors.New("no authentication configured: set VEYL_ADMIN_TOKEN (self-host) or Supabase JWT settings")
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
	if sb, ok := st.(*store.Supabase); ok {
		go func() { // data retention: delete and pseudonymize on schedule (see supabase/migrations)
			t := time.NewTicker(time.Hour)
			defer t.Stop()
			for {
				if err := sb.Retention(); err != nil {
					lg.Error("retention", "err", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	lg.Info("veyl engine listening", "addr", hs.Addr, "sim", simMode)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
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
