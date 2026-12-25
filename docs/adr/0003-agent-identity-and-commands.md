# ADR 0003: Agent identity, enrolment and commands

Status: accepted for the skeleton; items marked "before pilot" are open

## Decision

- Enrolment uses a single-use, expiring token tied to one clinic. Tokens
  are stored hashed.
- The agent generates an Ed25519 key pair, saves it, and only then spends
  the token. The enrolment request is signed with the new key (proof of
  possession). A key belongs to at most one device. Repeating enrolment with
  the same token and key returns the same device, so a lost response or a
  crash never strands a machine.
- Every later request is signed over device ID, method, path, timestamp and
  body hash, and carries a nonce. The gateway rejects stale timestamps and
  repeated nonces, and limits how often a device may check in.
- Command delivery is two-phase. A command handed to a device is "sent"; it
  becomes "delivered" (and is audited) only when the device acknowledges it,
  and is handed over again if no acknowledgement arrives within the lease.
  The agent de-duplicates by command ID.
- Each command step is written to the audit log by the gateway: the hand-over
  and every re-send (`command.sent`), the acknowledgement
  (`command.delivered`), cancellation by a kill switch, and an acknowledgement
  that arrives after a cancellation. Queuing is covered by the audited action
  request or approval that caused it.
- A check-in hands over at most 50 commands, oldest first. "Oldest" is
  `commands.created_at`, which the API sets from the clock while the
  decision that queues the command holds the clinic's decision lock, not
  from the start of its transaction: a clinic's commands are handed over in
  the order they were decided (ADR 0009, "A release on its way"). While a clinic or
  global AI kill switch is on, AI-requested commands are cancelled, not held,
  and nothing queued before a switch-off is delivered after it.
- The gateway bounds how long a request can wait on the database. A
  check-in, a ticket and an enrolment each start by waiting for their
  clinic's audit lock (ADR 0008, "Lock order"). At most two check-ins and
  tickets of one clinic and one enrolment into it are in the database at a
  time, at most four requests of one device wait or run at a time, and the
  pool has at least 8 connections unless the connection string sets its
  size. A request waits at most 15 seconds for its turn and for a
  connection. Once its call has been sent to the database the gateway does
  not give it up: the call ends when the database answers, and the database
  ends a lock wait after 5 seconds and any call after 12 (`lock_timeout`,
  `statement_timeout`). So the slowest answer comes after 27 seconds, inside
  the agent's 30 second timeout. A request that runs into one of these
  bounds is answered 503 with `Retry-After: 5`, and a 503 always means that
  nothing was written: either the call was never sent, or the database
  reported that it ended the call and rolled it back. (Before, the request's
  deadline also cut off a running call, and such a call could commit after
  its 503.) If the connection to the database is lost during a call the
  gateway cannot know, and answers 500, not 503. The agent does not read
  `Retry-After`: a failed check-in is tried again at the next interval, with
  its acknowledgements and results kept in the inbox, and `cyreva-agent
  ticket` reports the failure and has to be run again. After a 503 that is
  safe; after a 500 or a timeout the ticket may exist.
- Enrolment is the one route that needs no credential to try. The gateway
  counts enrolment requests per source address (30 a minute by default,
  then 429 with `Retry-After` unless the request is a complete, signed
  enrolment with a live token; IPv6 by /64; ADR 0008 has what bounds the
  look-ups behind that "unless" and what it leaves open). The
  source is the address the connection comes from; `X-Forwarded-For` is
  read only from a proxy named in `GATEWAY_TRUSTED_PROXIES`, from the right,
  up to the first address that is not such a proxy. The count is kept in
  the gateway process: it is per gateway instance, lost on restart, and
  holds 50,000 sources; while that many are active, further sources are not
  limited. A request that passes is checked and its token looked up
  (`gateway_enrol_clinic`, a read that takes no lock) before it waits for
  anything, so a made-up, expired or used token is refused with 401 at once
  (429 from a source over its limit) and cannot keep a real enrolment
  waiting. An enrolment token is `enr_` and 24 random bytes (192 bits);
  the per-address limit does not bound guesses at one, and does not need
  to (ADR 0008).
- The agent keeps an inbox file next to the identity file
  (`<identity name>.inbox.json`): the command IDs it still has to acknowledge
  and the IDs it has already seen, the commands it has received and not yet
  run, the commands it has started, and the results the gateway has not
  accepted yet. It is written atomically with mode 0600 and loaded on start,
  so all of this survives a restart and works for an agent run with `-once`.
  It is tied to the device ID. A corrupt or foreign inbox file is logged and
  replaced, never fatal; the cost is that the record of what was already run
  is lost, so commands without a result are handed over again after the
  lease and taken as new.
- The inbox is bounded: 8192 seen IDs and 4096 pending acknowledgements,
  oldest dropped first; 2 MiB of queued commands; 1024 waiting results. A
  dropped pending ID is handed over again by the gateway; a dropped seen ID
  would make a much later re-send look new, except while the command is
  queued, started or has a result waiting. A new command that does not fit
  in the queue is not recorded at all, so the gateway hands it over again.
  No command is started while 1024 results are waiting. A command larger
  than 4 KiB is not stored; it is refused.
- The agent sends at most 256 acknowledgements per check-in (the gateway's
  limit) and carries the rest forward. It reads responses up to 16 MiB and
  reports a larger one as an error instead of parsing a truncated body.
- Commands are typed and allow-listed. There is no remote shell.

### Carrying out commands

- The agent's allow-list is closed and separate from the platform's
  catalogue: `device.restart`, `device.lock`, `device.isolate`,
  `device.release`. Any other action, including `device.wipe` and
  `device.patch`, gets the result `refused`, "not supported by this agent
  version". The platform may approve a wipe; this agent version still will
  not do it.
- Each action is a pure function from validated parameters to a list of
  programs with arguments, per platform (`agent/actions.go`). The arguments
  are passed as an argument vector through an injectable runner with a
  timeout of 30 seconds per program. Nothing goes through a shell and no
  command carries code. Program output is discarded.
- Parameters are checked before anything else. Restart, lock and release
  take none. Isolate takes only `allow`: at most 32 comma-separated host
  names, IPv4/IPv6 addresses or networks, no wider than /8 (IPv4) or /32
  (IPv6). Anything else makes the whole command `refused`. Command IDs are
  limited to letters, digits and `-_.:`; others are ignored.
- Two modes. Observe is the default: the agent decides and reports
  `simulated`, runs nothing and resolves nothing. Enforce (`-enforce`) runs
  the programs. The mode is logged at start. Observe exists so a clinic can
  see what the platform would do to its machines before allowing it.
- `device.restart` is delayed by 60 seconds so the result can be reported
  first; the agent checks in again 10 seconds after producing a result.
- `device.lock` on Windows calls `LockWorkStation`, which only locks the
  caller's session. A service runs in session 0, so this does not lock the
  user's session; the result detail says so. macOS has no supported command
  for it from a system service, so lock is refused there.
- `device.isolate` blocks inbound and outbound traffic except loopback, DHCP,
  DNS, the gateway's address (from the agent's own `-gateway` URL, never from
  the command) and the `allow` entries. Host names are resolved by the agent
  when the isolation is applied; the rules contain addresses only, at most
  64. A name that does not resolve fails the command before anything
  changes: isolating a clinic machine without its EHR is worse than not
  isolating it for one more check-in.
  - Linux: one nftables table, `inet cyreva_isolation`, with input, forward
    and output chains that drop by default, written in one transaction that
    replaces the table. A drop there cannot be undone by another table.
    Output has no "established" rule, so connections opened before the
    isolation to hosts that are not allowed stop.
  - Windows: block rules that share the name `CyrevaIsolation`. A block rule
    beats every allow rule in Windows Firewall, so the rules list the
    complement of the allowed addresses, for TCP, UDP and ICMP, with the
    DNS and DHCP ports left out. The default policy and other rules are not
    touched. netsh cannot assign a rule group, hence the shared name.
  - macOS: rules loaded from standard input into the pf anchor
    `com.apple/cyreva_isolation`, every rule `quick`, then `pfctl -E`.
- `device.release` removes exactly those objects by their fixed names: the
  table, the rules with that name, the anchor's rules. It keeps no state, so
  it works after an agent restart or reinstall, and it succeeds when nothing
  is there. On Windows it then checks that no rule with the name is left.
  The names must not change in a later version without handling the old ones.
- Applying isolation twice gives the same rules as applying it once. A failed
  isolation never runs the release steps, because that would remove an
  isolation already in place: Linux and macOS load the new rules in one
  transaction, and Windows adds them under a staging name and swaps names
  only when all exist. Every rule set keeps the gateway reachable, so a
  partly applied isolation can still be cleared with `device.release`. On
  macOS existing connections are cut by flushing pf's state table.
- The agent never uses an HTTP proxy from the environment: under isolation
  only the gateway's own address is reachable.
- A command is acknowledged only after the inbox file holding it is saved.
  If the save fails the command is set aside and the gateway sends it again.
  If the inbox file exists but cannot be read, the agent does not start.
- Migration 0006 and the gateway that sends results must be deployed
  together: the older four-argument check-in function is removed.
- At most once. A command is saved in the queue when it is received, saved
  as started before its first program runs, and saved with its result
  afterwards. If the start cannot be saved the command is not run. A started
  command with no result at start-up is reported as `failed`, "interrupted
  before completion", and is not run again: the agent cannot know whether
  it took effect, and a second restart or a second isolation with other
  parameters is worse than a report that a person has to follow up.
- A result is kept until the gateway accepts a check-in that carried it, at
  most 64 per check-in. A result takes the place of the acknowledgement for
  its command. Its detail is a fixed sentence, at most with a count, a step
  number, a program name or a validated host name in it, limited to plain
  characters and 512 bytes; it never contains program output or a parameter
  that failed validation.

Not built: `device.wipe`, `device.patch`, the Windows user-session lock
helper, server-signed commands.

Not verified: the Windows (`netsh`) and macOS (`pfctl`) firewall commands
have unit tests for the generated arguments and have not been run on a real
Windows or macOS machine. The Linux rules are loaded by a test with the real
`nft` in a network namespace (isolate, isolate again, release, and another
table left alone); no test on any platform sends traffic through the rules.
- All authentication failures get the same response.
- The gateway connects to Postgres as `cyreva_gateway`, a role with no table
  access. It can only call `gateway_enrol`, `gateway_enrol_clinic`,
  `gateway_device`, `gateway_checkin` and `gateway_open_ticket` (ADR 0008),
  so a compromised
  gateway cannot read clinic data or queue commands. It could open tickets
  in the name of enrolled devices, up to each device's hourly limit.

## Before pilot

- While isolated, re-resolve the gateway's address and re-apply the rules,
  and add a dead-man rule (release after a set time without contact) plus a
  documented local release. Today the gateway's name is resolved once when
  isolation is applied; if its address then changes, the device cannot be
  released remotely.
- Run isolation and release in enforce mode on real Windows and macOS
  machines, with traffic tests. The netsh and pf commands have only been
  checked as generated text.

- Terminate TLS with certificate pinning in front of the gateway; add mutual
  TLS on top of request signing.
- Move the private key from a file into the TPM (Windows) or Secure Enclave
  (macOS). On macOS and Linux the agent refuses an identity file that other
  users can read. On Windows nothing restricts the file yet: file modes have
  no effect there and the agent sets no ACL, so any user who can read the
  install directory can copy the device key. The default identity path is
  relative to the working directory, which makes this easy to get wrong.
- Run the firewall commands on real Windows and macOS machines, and test on
  all three platforms that an isolated device reaches the gateway and its
  allow-list and nothing else.
- Windows isolation: block IP protocols other than TCP, UDP and ICMP; check
  that Windows Firewall is on; decide whether to use the filtering platform
  instead of netsh rules.
- macOS isolation: do not depend on the stock `/etc/pf.conf` evaluating
  `com.apple/*` anchors; on release, turn pf off again if isolation turned
  it on.
- Restrict DNS during isolation to the configured resolvers.
- Re-resolve allow-list host names while a device is isolated.
- Call system programs by absolute path, not through `PATH`.
- Build the Windows user-session helper for lock.
- Decide how long seen IDs must be kept relative to how long the gateway may
  re-send, and keep the record of run commands somewhere a corrupt inbox
  file does not erase.
- Store the audit chain's latest sequence and hash outside the database, to
  detect removal of the newest entries.
- Sign commands server-side so a compromised gateway cannot issue them.
- Signed, staged self-update with rollback.
- Independent security review of agent and gateway.
