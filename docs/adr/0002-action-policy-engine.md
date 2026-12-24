# ADR 0002: The AI proposes, a fixed rule engine decides

Status: accepted

## Decision

The AI operator has no direct access to device or account controls. It
submits a typed action request. `packages/policy-engine` returns one of:
execute, execute pending confirmation, require approval, shadow, pause and
escalate, or deny. Only the service that owns that engine can dispatch
commands.

- The catalogue of actions is closed. Anything not listed is denied.
- Tier 3 (wipe, delete, permanent offboarding, breach notices) always needs
  a fresh approval from a clinic manager that matches the exact clinic,
  action and target. No autonomy setting can lower this. The requester
  cannot approve their own request.
- The approver sends back the action, target and parameters they were shown;
  the stored request is dispatched only if all three match. The approver's
  role and status are read from the users table at approval time, and a
  manager token stops working once its user is disabled or demoted.
- Tier 1 and 2 run automatically only for action types that have been
  granted autonomy for that clinic; otherwise they are in shadow mode.
- The AI is limited in how many distinct devices or accounts it can touch
  per clinic per hour. Past the limit it pauses and a person is paged.
- A kill switch (global or per clinic) puts the AI in notify-only mode.
  People can still act. Turning the clinic switch on also cancels AI
  commands not yet confirmed delivered, and while either switch is on the
  gateway holds back any AI-requested command. A command already handed to
  a device cannot be recalled; the audit entry records which ones those were.
- The engine is a pure function of structured inputs. It never reads ticket
  text, email text or model output other than the typed request.

## Why

Tickets and emails are attacker-controlled input to a system with authority
over clinic computers. The safety of that system must not depend on the
model resisting manipulation every time.

## Consequences

- Adding an action means changing the catalogue in code, with review.
- Every decision is written to `action_requests` and the audit log.
