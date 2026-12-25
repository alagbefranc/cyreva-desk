// Command gateway runs the agent gateway. With DATABASE_URL set it uses
// Postgres, and refuses a privileged login role unless
// CYREVA_ALLOW_PRIVILEGED_DB=1 (development only); without it, an in-memory store that prints one enrolment token
// at start-up, for local development only.
//
// GATEWAY_TRUSTED_PROXIES names the reverse proxies in front of the gateway,
// as a comma-separated list of addresses or CIDR ranges. The limit on
// enrolment requests is per source address; behind a proxy every connection
// comes from the proxy, and only a connection from a proxy named here has
// its X-Forwarded-For read. Unset, the source is the connection's address.
//
// A request beyond that limit still enrols if its token is a live one. The
// look-ups that decide it use a quarter of the database pool, at least two
// connections (gateway.Limits.OverLimitLookups).
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

func main() {
	addr := os.Getenv("GATEWAY_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	var store gateway.Store
	lookups := gateway.DefaultOverLimitLookups
	if url := os.Getenv("DATABASE_URL"); url != "" {
		pg, err := gateway.NewPGStore(context.Background(), url)
		if err != nil {
			log.Fatalf("database: %v", err)
		}
		defer pg.Close()
		allow := os.Getenv("CYREVA_ALLOW_PRIVILEGED_DB") == "1"
		if err := pg.RequireRestrictedLogin(context.Background(), allow, log.Printf); err != nil {
			pg.Close()
			log.Fatalf("database: %v", err)
		}
		store = pg
		lookups = max(lookups, pg.PoolSize()/4)
	} else {
		mem := gateway.NewMemoryStore()
		token := mem.IssueToken("dev-clinic", time.Hour, time.Now())
		log.Printf("in-memory store; development enrolment token (valid 1h): %s", token)
		store = mem
	}

	proxies, err := gateway.ParseTrustedProxies(os.Getenv("GATEWAY_TRUSTED_PROXIES"))
	if err != nil {
		log.Fatalf("GATEWAY_TRUSTED_PROXIES: %v", err)
	}
	if len(proxies) == 0 {
		log.Printf("GATEWAY_TRUSTED_PROXIES is not set: behind a reverse proxy every caller then shares one source address and one enrolment allowance; set it to the proxy's address")
	}

	// A request waits at most gateway.DefaultStoreTimeout for its turn and
	// its call then runs at most gateway.DefaultStatementTimeout, 27 seconds
	// together: inside WriteTimeout and the agent's own 30 seconds.
	srv := &http.Server{
		Addr:              addr,
		Handler:           gateway.NewServerWith(store, gateway.Limits{TrustedProxies: proxies, OverLimitLookups: lookups}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("agent gateway listening on %s (plain HTTP: development only)", addr)
	log.Fatal(srv.ListenAndServe())
}
