// Command cyreva-agent enrols this device on first run, then checks in on an
// interval, reporting inventory each time. It does not execute commands yet;
// it logs and acknowledges what it receives.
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
	token := flag.String("enrol-token", "", "one-time enrolment token (needed until enrolment completes)")
	identityPath := flag.String("identity", "cyreva-identity.json", "path to the device identity file")
	interval := flag.Duration("interval", time.Minute, "check-in interval")
	once := flag.Bool("once", false, "check in once and exit")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	client := agent.NewClient(*gatewayURL)

	id, err := agent.LoadIdentity(*identityPath)
	if errors.Is(err, fs.ErrNotExist) {
		// Store the key before spending the token: if anything fails after
		// this point, the next run retries enrolment with the same key.
		if id, err = agent.NewIdentity(); err != nil {
			log.Fatalf("could not generate device key: %v", err)
		}
		if err = id.Save(*identityPath); err != nil {
			log.Fatalf("could not save identity: %v", err)
		}
	} else if err != nil {
		log.Fatalf("could not load identity: %v", err)
	}
	if !id.Enrolled() {
		if *token == "" {
			log.Fatal("not enrolled: pass -enrol-token")
		}
		host, _ := os.Hostname()
		if err = client.Enrol(ctx, id, *token, host, agent.Platform()); err != nil {
			log.Fatalf("enrolment failed (safe to retry with the same token): %v", err)
		}
		if err = id.Save(*identityPath); err != nil {
			log.Fatalf("enrolled as %s but could not save identity (retry with the same token): %v", id.DeviceID, err)
		}
		log.Printf("enrolled as %s", id.DeviceID)
	}

	// The inbox survives restarts, so a -once run acknowledges what the
	// previous run received and does not treat a re-sent command as new.
	inboxPath := agent.InboxPath(*identityPath)
	inbox, err := agent.LoadInbox(inboxPath, id.DeviceID)
	if err != nil {
		log.Printf("inbox file unusable, starting with an empty one: %v", err)
		if err = inbox.Save(inboxPath); err != nil {
			log.Printf("could not replace inbox file: %v", err)
		}
	}
	for {
		acks := inbox.Acks()
		cmds, err := client.Checkin(ctx, id, agent.Collect(ctx), acks)
		if err != nil {
			log.Printf("check-in failed: %v", err)
		} else {
			fresh := inbox.Receive(acks, cmds)
			// Save before reporting the commands, so one recorded as seen
			// is never reported as new again.
			if err = inbox.Save(inboxPath); err != nil {
				log.Printf("could not save inbox (acknowledgements may repeat): %v", err)
			}
			log.Printf("checked in; %d acknowledged, %d new command(s), %d acknowledgement(s) waiting",
				len(acks), len(fresh), inbox.PendingAcks())
			for _, c := range fresh {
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
