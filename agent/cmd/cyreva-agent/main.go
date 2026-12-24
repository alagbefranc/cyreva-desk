// Command cyreva-agent enrols this device on first run, then checks in on an
// interval, reporting inventory each time. Commands on its allow-list are
// simulated (observe mode, the default) or carried out (-enforce), and the
// result of each is reported at the following check-in.
package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/alagbefranc/cyreva-desk/agent"
)

func main() {
	gatewayURL := flag.String("gateway", "http://127.0.0.1:8443", "agent gateway URL")
	token := flag.String("enrol-token", "", "one-time enrolment token (needed until enrolment completes)")
	identityPath := flag.String("identity", "cyreva-identity.json", "path to the device identity file")
	interval := flag.Duration("interval", time.Minute, "check-in interval")
	once := flag.Bool("once", false, "check in once and exit")
	enforce := flag.Bool("enforce", false, "carry out commands; without it the agent only reports what it would do (observe mode)")
	flag.Parse()

	executor, err := agent.NewExecutor(runtime.GOOS, *gatewayURL, *enforce)
	if err != nil {
		log.Fatalf("-gateway: %v", err)
	}
	if *enforce {
		log.Print("*** ENFORCE MODE: commands from the gateway WILL be carried out on this machine ***")
	} else {
		log.Print("*** OBSERVE MODE: commands are reported as simulated and NOTHING is changed; start with -enforce to carry them out ***")
	}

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

	// The inbox survives restarts, so a -once run reports the results of
	// what the previous run received and does not run a re-sent command again.
	inboxPath := agent.InboxPath(*identityPath)
	inbox, err := agent.LoadInbox(inboxPath, id.DeviceID)
	if errors.Is(err, agent.ErrInboxUnreadable) {
		// The file may be intact; replacing it would forget which commands
		// have already run.
		log.Fatalf("%v; not starting, so that no command can run twice", err)
	}
	if err != nil {
		log.Printf("inbox file unusable, starting with an empty one: %v", err)
		if err = inbox.Save(inboxPath); err != nil {
			log.Printf("could not replace inbox file: %v", err)
		}
	}
	loop := &agent.Loop{
		Client: client, Identity: id, Inbox: inbox, InboxPath: inboxPath,
		Executor: executor, Facts: agent.Collect, Logf: log.Printf,
	}
	// A command a previous run started and did not finish is reported as
	// failed and never run again.
	loop.Recover()
	for {
		err := loop.Cycle(ctx)
		if *once {
			if err != nil {
				os.Exit(1)
			}
			return
		}
		wait := *interval
		// Report fresh results soon: a restart may be less than a minute away.
		if inbox.PendingResults() > 0 && wait > resultReportDelay {
			wait = resultReportDelay
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// resultReportDelay is how soon the agent checks in again when it has
// results to report. It stays above the gateway's minimum check-in interval.
const resultReportDelay = 10 * time.Second
