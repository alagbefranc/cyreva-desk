# ADR 0003: Agent identity, enrolment and commands

Status: accepted for the skeleton; items marked "before pilot" are open

## Decision

- Enrolment uses a single-use, expiring token tied to one clinic. Tokens
  are stored hashed.
- The agent generates an Ed25519 key pair at enrolment and sends only the
  public key. Every later request is signed over method, path, timestamp
  and body hash, and carries a nonce. The gateway rejects stale timestamps
  and repeated nonces.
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
  (macOS).
- Sign commands server-side so a compromised gateway cannot issue them.
- Signed, staged self-update with rollback.
- Independent security review of agent and gateway.
