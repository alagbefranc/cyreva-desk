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
- A check-in hands over at most 50 commands, oldest first. While a clinic or
  global AI kill switch is on, AI-requested commands are cancelled, not held,
  and nothing queued before a switch-off is delivered after it.
- The agent keeps an inbox file next to the identity file
  (`<identity name>.inbox.json`): the command IDs it still has to acknowledge
  and the IDs it has already seen. It is written atomically with mode 0600
  after every successful check-in and loaded on start, so acknowledgement and
  de-duplication survive a restart and work for an agent run with `-once`. It
  is tied to the device ID. A corrupt or foreign inbox file is logged and
  replaced, never fatal; the cost is that unacknowledged commands are handed
  over again after the lease and reported as new once more.
- The inbox is bounded: 8192 seen IDs and 4096 pending acknowledgements,
  oldest dropped first. A dropped pending ID is handed over again by the
  gateway; a dropped seen ID would make a much later re-send look new.
- The agent sends at most 256 acknowledgements per check-in (the gateway's
  limit) and carries the rest forward. It reads responses up to 16 MiB and
  reports a larger one as an error instead of parsing a truncated body.
- Commands are typed and allow-listed. There is no remote shell.
- All authentication failures get the same response.
- The gateway connects to Postgres as `cyreva_gateway`, a role with no table
  access. It can only call `gateway_enrol`, `gateway_device` and
  `gateway_checkin`, so a compromised gateway cannot read clinic data or
  queue commands.

## Before pilot

- Terminate TLS with certificate pinning in front of the gateway; add mutual
  TLS on top of request signing.
- Move the private key from a file into the TPM (Windows) or Secure Enclave
  (macOS). On macOS and Linux the agent refuses an identity file that other
  users can read. On Windows nothing restricts the file yet: file modes have
  no effect there and the agent sets no ACL, so any user who can read the
  install directory can copy the device key. The default identity path is
  relative to the working directory, which makes this easy to get wrong.
- Before the agent executes anything: record a command as seen and act on it
  as one step (today the inbox is saved before the command is reported, so a
  crash in between loses the report, not the record), and decide how long
  seen IDs must be kept relative to how long the gateway may re-send.
- Store the audit chain's latest sequence and hash outside the database, to
  detect removal of the newest entries.
- Sign commands server-side so a compromised gateway cannot issue them.
- Signed, staged self-update with rollback.
- Independent security review of agent and gateway.
