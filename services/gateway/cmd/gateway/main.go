// Command gateway runs the agent gateway with an in-memory store for local
// development. It prints one enrolment token at start-up.
package main

import (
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
	store := gateway.NewMemoryStore()
	token := store.IssueToken("dev-clinic", time.Hour, time.Now())
	log.Printf("development enrolment token (valid 1h): %s", token)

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
