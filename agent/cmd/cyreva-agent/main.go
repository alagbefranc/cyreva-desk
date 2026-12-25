// Command cyreva-agent enrols this device on first run, then checks in on an
// interval, reporting inventory each time. Commands on its allow-list are
// simulated (observe mode, the default) or carried out (-enforce), and the
// result of each is reported at the following check-in.
//
// Unless -no-decoys is given it also places a few decoy files, looks at them
// every -decoy-interval and reports a change as an alert. That is reporting,
// not enforcement, so it happens in observe mode too. -decoy-dir names more
// directories on this computer's own storage; -decoy-shared-dir names
// folders other computers can write to, where a touch is recorded and
// isolates nobody.
//
// "cyreva-agent ticket" instead opens one support ticket for this device and
// exits; see runTicket. "cyreva-agent decoys remove" deletes the decoy files
// and "cyreva-agent decoys plant" allows them again; see runDecoys.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"github.com/alagbefranc/cyreva-desk/agent"
	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "ticket" {
		os.Exit(runTicket(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "decoys" {
		os.Exit(runDecoys(os.Args[2:], os.Stdout, os.Stderr))
	}
	gatewayURL := flag.String("gateway", "http://127.0.0.1:8443", "agent gateway URL")
	token := flag.String("enrol-token", "", "one-time enrolment token (needed until enrolment completes)")
	identityPath := flag.String("identity", "cyreva-identity.json", "path to the device identity file")
	interval := flag.Duration("interval", time.Minute, "check-in interval")
	once := flag.Bool("once", false, "check in once and exit")
	enforce := flag.Bool("enforce", false, "carry out commands; without it the agent only reports what it would do (observe mode)")
	noDecoys := flag.Bool("no-decoys", false, "do not place or watch decoy files")
	decoyInterval := flag.Duration("decoy-interval", agent.DefaultDecoyInterval, "how often the decoy files are looked at")
	var decoyDirs dirList
	flag.Var(&decoyDirs, "decoy-dir", "a directory on this computer's own storage to place decoys in, besides the one next to the identity file; a touch there can get this computer isolated. Its real path, not a symbolic link. Not for a folder other computers can write to: see -decoy-shared-dir")
	var decoySharedDirs dirList
	flag.Var(&decoySharedDirs, "decoy-shared-dir", "a shared or network folder to place decoys in; a touch there is reported at medium and isolates nobody, because it may come from another computer. -decoy-dir and -decoy-shared-dir may be given up to seven times together")
	flag.Parse()
	if *decoyInterval < agent.MinDecoyInterval {
		log.Fatalf("-decoy-interval: at least %s", agent.MinDecoyInterval)
	}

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
	if *noDecoys {
		loop.DecoysOff = "off"
		if _, err := os.Stat(agent.DecoyStatePath(*identityPath)); err == nil {
			log.Print("decoys are off (-no-decoys): decoys placed earlier stay where they are, unwatched; \"cyreva-agent decoys remove\" deletes them")
		}
	} else {
		// Placing and watching decoys changes nothing the clinic uses and
		// reports only, so it is not held back by observe mode.
		loop.Decoys, err = agent.LoadDecoysShared(*identityPath, decoyDirs, decoySharedDirs, client, id, log.Printf)
		switch {
		case errors.Is(err, agent.ErrTooManyDecoyDirs):
			// Running with some of the directories would look like running
			// with all of them.
			log.Fatalf("-decoy-dir, -decoy-shared-dir: %v; not starting", err)
		case loop.Decoys == nil:
			loop.DecoysOff = "failed"
			log.Printf("*** NO DECOYS: decoys are off for this run and a touch cannot be noticed: %v. The check-in reports decoys.state \"failed\" ***", err)
		case err != nil:
			log.Printf("decoy state unusable, starting with an empty one: alerts that waited in it are lost; decoys in the default directory that are still as placed are watched again, those in other directories are left where they are, unwatched: %v", err)
		}
	}
	// A command a previous run started and did not finish is reported as
	// failed and never run again.
	loop.Recover()
	schedule := agent.DefaultSchedule(*interval, *decoyInterval)
	if *once {
		if err := loop.RunOnce(ctx, schedule); err != nil {
			os.Exit(1)
		}
		return
	}
	loop.Run(ctx, schedule)
}

// dirList collects a flag that may be given several times.
type dirList []string

func (d *dirList) String() string     { return strings.Join(*d, ", ") }
func (d *dirList) Set(v string) error { *d = append(*d, v); return nil }

// runDecoys is "cyreva-agent decoys remove|plant". remove deletes the decoy
// files this agent placed and are still exactly as placed, and leaves a
// marker so that a running agent does not report the deletions and no decoys
// are placed again; plant takes the marker away. Neither contacts the gateway.
// Run it as the account the agent runs as: it acts on what the agent's state
// file says, and deletes only files that have a decoy's name and content.
func runDecoys(args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, "usage: cyreva-agent decoys remove|plant [-identity path]")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	flags := flag.NewFlagSet("cyreva-agent decoys "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	identityPath := flags.String("identity", "cyreva-identity.json", "path to the device identity file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 {
		return usage()
	}
	switch args[0] {
	case "remove":
		removed, left, ignored, err := agent.RemoveDecoys(*identityPath)
		if err != nil {
			fmt.Fprintf(stderr, "decoys: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%d decoy file(s) deleted", removed)
		if left > 0 {
			fmt.Fprintf(stdout, "; %d left in place because their content is not what the agent wrote", left)
		}
		if ignored > 0 {
			fmt.Fprintf(stdout, "; %d record(s) in the state file named something that is not a decoy of this agent and nothing was done with them", ignored)
		}
		fmt.Fprintln(stdout, "; none will be placed or watched until \"cyreva-agent decoys plant\"")
		return 0
	case "plant":
		if err := agent.PlantDecoys(*identityPath); err != nil {
			fmt.Fprintf(stderr, "decoys: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "decoys are allowed again; a running agent places them within its decoy interval, otherwise at its next start")
		return 0
	}
	return usage()
}

// runTicket is "cyreva-agent ticket": it opens one support ticket for this
// device, signed with the device key, and prints the ticket's number. It is
// what the tray "Get help" button will call. It never enrols, checks in or
// runs a command. The subject and the details are not printed or logged:
// they may contain patient information.
func runTicket(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("cyreva-agent ticket", flag.ContinueOnError)
	flags.SetOutput(stderr)
	gatewayURL := flags.String("gateway", "http://127.0.0.1:8443", "agent gateway URL")
	identityPath := flags.String("identity", "cyreva-identity.json", "path to the device identity file")
	subject := flags.String("subject", "", "one line saying what is wrong (required, at most 200 characters); \"-\" reads it from the first line of standard input")
	details := flags.String("details", "", "more about the problem, at most 8000 bytes; \"-\" reads it from standard input (after the subject line, if that is read too)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintln(stderr, "ticket: unexpected argument; put the subject in -subject and quote it")
		return 2
	}
	// Command-line arguments can be seen by other users of the machine in the
	// process list, so both texts can come from standard input instead: with
	// -subject - the first line is the subject, with -details - the rest (or
	// all of it) is the details.
	title, text := *subject, *details
	if title == "-" || text == "-" {
		// One byte more than the limits allow, to tell "too long" from "full".
		limit := int64(protocol.MaxTicketDetailsBytes + 1)
		if title == "-" {
			limit += 4*protocol.MaxTicketSubjectChars + 2
		}
		data, err := io.ReadAll(io.LimitReader(stdin, limit))
		if err != nil {
			fmt.Fprintln(stderr, "ticket: could not read standard input")
			return 1
		}
		rest := string(data)
		if title == "-" {
			title, rest, _ = strings.Cut(rest, "\n")
			title = strings.TrimSuffix(title, "\r")
		}
		if text == "-" {
			text = rest
		}
	}
	id, err := agent.LoadIdentity(*identityPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(stderr, "ticket: could not load identity: %v\n", err)
		return 1
	}
	if err != nil || !id.Enrolled() {
		fmt.Fprintln(stderr, "ticket: this device is not enrolled; run the agent with -enrol-token first")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	resp, err := agent.NewClient(*gatewayURL).OpenTicket(ctx, id, title, text)
	if err != nil {
		// Errors from OpenTicket and the gateway are fixed sentences; neither
		// repeats the subject or the details.
		fmt.Fprintf(stderr, "ticket: not opened: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "ticket #%d opened\n", resp.Number)
	return 0
}
