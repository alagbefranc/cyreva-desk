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
  (macOS). Until then the identity file is only as private as its directory
  on Windows, where file modes do not restrict access.
- Persist the agent's record of commands already acted on, so de-duplication
  survives a restart (required before the agent executes anything).
- Retention for device fact history.
- Store the audit chain's latest sequence and hash outside the database, to
  detect removal of the newest entries.
- Sign commands server-side so a compromised gateway cannot issue them.
- Signed, staged self-update with rollback.
- Independent security review of agent and gateway.
