# ADR 0004: Integrations are built directly, behind adapters

Status: accepted

## Decision

Security-critical integrations (Microsoft Entra ID, Intune, Defender,
Google Workspace) are built directly against the vendor APIs and run inside
our regional deployments. Each sits behind an adapter interface that feeds
the normalised device and user model.

Third-party integration platforms such as Composio may be used through the
same adapter interface for low-risk, non-clinical extras (chat
notifications, calendar, accounting), never for containment actions and
never holding clinic administrator credentials.

## Why

- An integration platform would hold administrator tokens for every clinic,
  making it a single point of compromise outside our control.
- Canadian data residency could not be confirmed for the hosted service.
- No Intune or Defender coverage was found, so the hardest integrations
  would be built directly regardless.
- Containment targets cannot depend on a third party's availability.
