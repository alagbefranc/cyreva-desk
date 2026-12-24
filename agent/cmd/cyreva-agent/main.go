// Command cyreva-agent enrols this device on first run, then checks in on an
// interval, reporting inventory each time. It does not execute commands yet;
// it only logs what it receives.
package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/alagbefranc/cyreva-desk/agent"
)

func main() {
	gatewayURL := flag.String("gateway", "http://127.0.0.1:8443", "agent gateway URL")
	token := flag.String("enrol-token", "", "one-time enrolment token (first run only)")
	identityPath := flag.String("identity", "cyreva-identity.json", "path to the device identity file")
	interval := flag.Duration("interval", time.Minute, "check-in interval")
	once := flag.Bool("once", false, "check in once and exit")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	client := agent.NewClient(*gatewayURL)

	id, err := agent.LoadIdentity(*identityPath)
	if errors.Is(err, fs.ErrNotExist) {
		if *token == "" {
			log.Fatal("not enrolled: pass -enrol-token")
		}
		host, _ := os.Hostname()
		if id, err = client.Enrol(ctx, *token, host, agent.Platform()); err != nil {
			log.Fatalf("enrolment failed: %v", err)
		}
		if err = id.Save(*identityPath); err != nil {
			log.Fatalf("could not save identity: %v", err)
		}
		log.Printf("enrolled as %s", id.DeviceID)
	} else if err != nil {
		log.Fatalf("could not load identity: %v", err)
	}

	for {
		cmds, err := client.Checkin(ctx, id, agent.Collect(ctx))
		if err != nil {
			log.Printf("check-in failed: %v", err)
		} else {
			log.Printf("checked in; %d command(s) received", len(cmds))
			for _, c := range cmds {
				log.Printf("command %s: %s (not executed: executor not built yet)", c.ID, c.Action)
			}
		}
		if *once {
			if err != nil {
				os.Exit(1)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*interval):
		}
	}
}
