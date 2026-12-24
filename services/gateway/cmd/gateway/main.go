// Command gateway runs the agent gateway. With DATABASE_URL set it uses
// Postgres, and refuses a privileged login role unless
// CYREVA_ALLOW_PRIVILEGED_DB=1 (development only); without it, an in-memory store that prints one enrolment token
// at start-up, for local development only.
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
	} else {
		mem := gateway.NewMemoryStore()
		token := mem.IssueToken("dev-clinic", time.Hour, time.Now())
		log.Printf("in-memory store; development enrolment token (valid 1h): %s", token)
		store = mem
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           gateway.NewServer(store).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("agent gateway listening on %s (plain HTTP: development only)", addr)
	log.Fatal(srv.ListenAndServe())
}
