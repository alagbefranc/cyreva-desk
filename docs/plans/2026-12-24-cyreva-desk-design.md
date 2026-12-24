# Cyreva Desk: design and implementation plan

Date: 2026-12-24
Status: draft for review

## 1. What we are building

Cyreva Desk is a single platform that gives a small healthcare practice the
IT and security functions it cannot staff itself:

1. **Device management**: inventory, enrolment, patching, encryption, remote lock and wipe.
2. **User lifecycle and access**: onboarding, offboarding, MFA and access reviews.
3. **Threat detection and response**: endpoint alerts, vulnerabilities, incident workflow.
4. **Compliance reporting**: HIPAA, Manitoba PHIA and PIPEDA control mapping with evidence.
5. **End-user IT support**: ticketing, self-service portal, knowledge base.

Decisions already made:

| Decision | Choice |
|---|---|
| Primary customer | Small clinics and practices (roughly 5 to 100 staff, little or no IT) |
| Scope | All five modules above |
| Device approach | Own endpoint agent **and** integrations, both from the start |
| Regulation | United States (HIPAA) and Canada from day one; in Canada, Manitoba (PHIA) first |
| Operating model | Managed service run by an autonomous AI operator; Cyreva staff are the escalation point |
| Coverage | 24 hours a day, every day, by the AI operator |
| Reporting | The AI acts first and reports to the clinic manager, the way an employee reports to a manager |
| Competitive moat | The defence system (section 5.3) |

### The main risk in these decisions

Five modules, an own agent, integrations and two regulatory regimes is a
large first release. Shipping all of it at once would take a small team well
over a year before any clinic sees value. The plan therefore keeps every
module in scope but delivers them as **four shippable releases**, each
usable on its own (section 9). The architecture is built for the full scope
from the first commit, so nothing is retrofitted later.

## 2. Users

| Persona | Needs |
|---|---|
| **Clinic staff** (nurse, receptionist, physician) | Get help fast, without knowing what is wrong. One button. |
| **Clinic manager / privacy officer** | See that the clinic is safe and compliant; approve new hires and leavers; hand an auditor a report. Not technical. |
| **Technician** (Cyreva staff or the clinic's outside IT person) | Work tickets, manage devices, respond to alerts across one or many clinics. |
| **Auditor / insurer** | Read-only evidence of controls over a period. |

Design consequence: the clinic-facing product must be plain-language and
opinionated (secure defaults, few settings). The technician console can be
dense.

## 3. Product principles

- **Secure by default.** A new clinic gets a healthcare baseline policy
  (disk encryption, screen lock, patching, MFA) without configuring anything.
- **One score, plain language.** The manager sees one security and compliance
  score and a short list of "fix this next" items.
- **Every action is evidence.** Anything the platform does or observes is
  recorded once and reused for compliance reports.
- **Minimise PHI.** The platform manages devices and accounts, not patient
  records. It never reads EHR data. Tickets are the one place PHI can leak
  in, so they get special handling (section 7).
- **The agent is the most dangerous thing we ship.** It runs with high
  privilege on clinic machines, so it does only allow-listed, signed actions.

## 4. Architecture

```
 Clinic devices                    Cyreva cloud (per region: US, CA)
+------------------+   mTLS    +----------------------------------------+
| Agent (Win/mac)  |<--------->| Agent gateway                          |
|  - osquery       |           |   enrolment, check-in, command queue   |
|  - posture       |           +-------------------+--------------------+
|  - actions       |                               |
|  - "Get help"    |           +-------------------v--------------------+
+------------------+           | Core API                               |
                               |  devices | users | tickets | alerts    |
 Browsers                      |  policies | compliance | audit log     |
+------------------+   HTTPS   +----+-----------+-----------+-----------+
| Clinic portal    |<--------->|    |           |           |
| Technician       |           | Postgres    Job queue   Object store
| console          |           | (RLS per    (workers)   (evidence,
+------------------+           |  tenant)                 attachments)
                               +----+-----------+-----------------------+
                                    |
                    +---------------v----------------+
                    | Integration workers            |
                    | Microsoft Graph (Entra, Intune,|
                    | Defender), Google Workspace,   |
                    | email, SMS                     |
                    +--------------------------------+
```

### Key architectural decisions

1. **Regional cells.** Two fully separate deployments, `us` and `ca`. A
   tenant is created in one region and its data never leaves it. A thin
   global layer holds only tenant-to-region routing and login discovery.
   This is the simplest way to make a data-residency promise that is true.
2. **Three-level tenancy: provider > clinic > site.** A "provider" is whoever
   runs IT for a set of clinics (Cyreva itself at first). This costs little
   now and means selling to MSPs later is a pricing change, not a rewrite.
3. **Tenant isolation in the database.** Every table carries `tenant_id`;
   Postgres row-level security enforces it, and the API also checks it.
   Automated tests attempt cross-tenant reads on every endpoint.
4. **One normalised device and user model, many sources.** A device record
   is fed by our agent, by Intune, or by both. Each fact records its source
   and time. Modules read the normalised model and never call a vendor API
   directly.
5. **Append-only audit and evidence log.** Hash-chained, written by every
   module. Compliance reports are queries over it.
6. **Event-driven modules.** Modules publish events (`device.noncompliant`,
   `user.offboarded`, `alert.opened`) and react to each other. Example: a
   critical alert opens a ticket automatically; an approved offboarding
   ticket triggers account disablement.

## 5. Modules

### 5.1 Device management

- Enrolment by install link, email invitation, or Intune push.
- Inventory: hardware, OS, installed software, disk encryption, firewall,
  screen lock, antivirus state, last check-in, assigned user.
- Policy baselines with drift detection and auto-remediation where safe.
- OS and third-party patching with maintenance windows (clinic hours aware).
- Actions: lock, restart, run approved script, isolate from network, wipe.
- Lost or stolen device workflow that feeds the breach risk assessment.

Platform coverage:

| Platform | Own agent | Via integration |
|---|---|---|
| Windows 10/11 | Full | Intune, Defender |
| macOS | Posture, patching, scripts | Lock and wipe through MDM (Intune or Apple Business Manager) |
| iOS, Android | None | Intune only |
| Medical and IoT devices | None | Discovery by network scan from an agent, inventory only |

macOS lock and wipe, and all phone management, require the Apple and Google
MDM protocols. We do not build an MDM server in this plan; we drive the
clinic's existing one.

### 5.2 User lifecycle and access

- Directory sync from Microsoft Entra ID and Google Workspace.
- Onboarding and offboarding as templated checklists by role
  ("front desk", "physician", "locum"), with manager approval.
- Offboarding automation: block sign-in, revoke sessions, reset password,
  convert mailbox, reassign files, remove licences, recover devices. Each
  destructive step is confirmed and logged.
- MFA coverage, stale accounts, shared accounts and admin-role reports.
- Quarterly access reviews the manager completes in a few clicks.

### 5.3 Defence system (the moat)

Individual security features can be copied. The moat comes from four
things a general security vendor cannot easily assemble: the helpdesk and
the security desk being one team with one data set, a network that gets
stronger with every clinic, healthcare-specific content, and response that
understands patient care must continue.

We still do not build an antivirus engine. Microsoft Defender for Business
supplies commodity malware protection and its alerts are ingested. Our
engineering goes into the layers below.

**A. Fused helpdesk and security desk.** Because Cyreva answers every
ticket, each ticket is a security sensor. "My computer is slow", "I got a
strange email" and "I can't open my files" are correlated with device,
identity and alert data in one graph. Three slow-computer tickets at one
clinic in an hour is an incident, not three tickets. Staff get a one-click
"report phish" button, and the desk verifies caller identity before any
password or MFA reset, which closes the helpdesk social-engineering route
attackers now favour.

**B. Deception built for clinics.** The agent plants decoys that no real
user ever touches: canary files in document folders, fake patient-record
exports, decoy EHR and admin credentials, decoy network shares. Any touch
is a near-certain attack signal with almost no false alarms. Ransomware
encrypting a canary triggers isolation in seconds, before real files are
reached.

**C. Care-safe automatic containment.** Generic isolation cuts a machine
off completely, which a clinic cannot accept mid-appointment. Our isolation
blocks everything except an approved clinical allow-list (the EHR, the
booking system, Cyreva itself), so the front desk keeps working while the
threat is contained. Each clinic pre-approves what may be contained
automatically, so response at 3 a.m. needs no phone call.

**D. Collective defence network.** An attack technique seen at one clinic
becomes a detection and a retroactive hunt across every clinic within
minutes: the phishing sender, the malicious file, the attacker's
infrastructure, the behaviour pattern. Protection improves with each clinic
that joins, which is the part competitors cannot buy.

**E. Identity and email attack detection.** Most small-clinic breaches
start with a stolen Microsoft 365 or Google account, not malware. We watch
for stolen session tokens, impossible travel, malicious inbox rules,
rogue app consents, MFA fatigue and new forwarding addresses, and respond
by revoking sessions and locking the account automatically.

**F. Clinic rhythm baselining.** Clinics are unusually regular: fixed
hours, fixed staff, a handful of applications. The system learns each
clinic's rhythm by role and flags what breaks it, such as a reception
workstation running administrative tools at midnight.

**G. Patient-record snooping detection.** Ingest EHR audit logs and flag
inappropriate access: staff opening records of family, neighbours,
colleagues or public figures, or bulk lookups. Manitoba's PHIA regulation
requires trustees to keep and audit a record of user activity, and almost
no small clinic actually does it. This is both a defence feature and a
compliance one.

**H. Autonomous AI operator.** An AI operator runs the desk and the
defence system around the clock. It investigates every alert, contains
threats, answers and resolves tickets, and reports what it did. It is
described in full in section 5.6.

**I. Proven recovery.** Monitored, tamper-proof backups with scheduled
restore drills, and a measured "time back to seeing patients" for each
clinic.

Supporting layers: agent detection rules over osquery telemetry,
vulnerability matching against CVE and CISA Known Exploited Vulnerabilities
feeds, passive discovery of medical and IoT devices on the clinic network,
and guided playbooks (phishing, ransomware, lost device, compromised
account) with an incident record that captures the timeline needed for
breach notification.

Priority if effort is short: A, B, C and E first. They are the cheapest to
build relative to the protection they give, and A and D are the hardest
for anyone else to copy.

### 5.4 Compliance reporting

- A control library mapped to HIPAA Security Rule safeguards
  (45 CFR 164.308, 164.310, 164.312), Manitoba's PHIA and its Personal
  Health Information Regulation (written security policy, staff training
  and confidentiality pledges, record of user activity and its audit,
  periodic safeguard audits) and PIPEDA (Principle 7, safeguards). One technical check can satisfy
  controls in several frameworks.
- Automated evidence from the other modules; manual attestation with file
  upload for controls software cannot observe (policies, training, physical).
- Guided security risk assessment, which HIPAA requires and most small
  practices have never done properly.
- Breach workflow with both regimes' rules: risk-of-harm assessment,
  notification deadlines, regulator and individual notice templates
  (HHS OCR in the US; the Manitoba Ombudsman, with notice to individuals
  where there is a real risk of significant harm).
- Exportable auditor and cyber-insurance report for any date range.

Frameworks are data, not code, so Ontario (PHIPA), Alberta (HIA) and other provinces
and states can be added without a release. Control wording needs review by healthcare privacy
counsel in each country before it is sold as compliance support.

### 5.5 End-user IT support

- Ticket intake from email, web portal, and a "Get help" tray button in the
  agent that attaches device diagnostics automatically.
- Queues, priorities, SLAs, internal notes, canned replies, satisfaction rating.
- Knowledge base with suggested articles before a ticket is submitted.
- Service catalogue: new hire, leaver, new device, access request. These
  forms start the automations in 5.1 and 5.2.
- Tickets link to the device, user, alert or incident they concern.
- Remote assistance: launch a session through an integrated tool at first
  (section 12, open question 2).

### 5.6 Autonomous AI operator

The AI operator is the 24-hour workforce. Nobody watches a queue. It
behaves like a capable employee: it does the work, and it tells its manager
what it did.

#### What it does on its own

- Investigates every alert: gathers device, identity, ticket and network
  context, reconstructs the timeline, reaches a verdict.
- Contains threats: care-safe isolation, session revocation, account lock,
  blocking a sender or file across the clinic, quarantining email.
- Answers staff tickets at any hour and resolves the routine ones itself:
  password and MFA resets after identity verification, software installs
  from the approved list, printer and access fixes, how-to questions.
- Keeps devices healthy: patching, policy remediation, restarting failed
  services.
- Hunts across all clinics when a new attack technique appears.
- Collects compliance evidence and drafts reports and breach assessments.

#### How it reports

| When | What the clinic manager receives |
|---|---|
| Immediately | Incident notice in plain language: what happened, what was done, what (if anything) the manager needs to do |
| Each morning | Short brief: overnight activity, tickets closed, anything waiting on them |
| Weekly | Security score change, top risks, staff who need follow-up |
| Monthly | Report suitable for owners, insurers and auditors |

Delivered by email, text message or the portal, as the manager prefers. The
manager can reply in plain language ("why did you lock Sara's account?",
"release the front desk computer") and the operator answers or acts.

#### Three tiers of authority

Full automation applies to everything that can be undone. The line is
drawn at actions that cannot.

| Tier | Examples | Rule |
|---|---|---|
| 1. Act, then report | Isolate device, revoke sessions, lock account, block sender, patch, reset password, resolve ticket | Fully automatic. Reversible in one click. |
| 2. Act, then confirm | Disable an account for more than 24 hours, isolate several devices at once, change a clinic-wide policy | Automatic, with an immediate notice; lapses back unless the manager confirms |
| 3. Ask first | Wipe a device, delete data or mailboxes, permanent offboarding, sending a breach notification to a regulator or patients | The operator prepares everything and asks; one tap from the manager approves |

Tier 3 exists because these actions are irreversible or carry legal
weight. Under PHIA and HIPAA the clinic, as trustee or covered entity,
is accountable for breach decisions, so a person at the clinic must make
them. This is still "reporting to a manager": a good employee asks before
wiping a laptop.

#### Guardrails that make autonomy safe

An AI with authority over clinic computers is itself an attack target. An
attacker can write a ticket or an email designed to trick it. The design
assumes this will be tried.

- **The AI proposes, a fixed rule engine disposes.** The model never calls
  device or account controls directly. It requests a typed action; a
  deterministic policy engine checks tier, scope and limits before anything
  runs. No wording in a ticket can widen what is allowed.
- **Untrusted text stays untrusted.** Ticket bodies, emails, file names and
  log contents are handled as data and never as instructions.
- **Blast-radius limits.** Caps on how many devices or accounts can be
  touched per clinic per hour; exceeding a cap pauses and pages a human.
- **Identity checks before resets.** Password and MFA resets require
  verification through a second channel, never the requester's word alone.
- **Complete, tamper-evident record** of every investigation, its reasoning
  and every action, kept in the audit log.
- **Kill switch** per clinic and global, returning to notify-only mode.
- **Earned autonomy.** Each action type runs in shadow mode first (the AI
  decides, a person acts) and is switched to automatic only after its
  decisions match a human reviewer's at an agreed rate.
- **Continuous testing.** A standing suite of simulated attacks and
  manipulation attempts runs against the operator before every release.

#### Where people remain

- A Cyreva duty lead is on call for what the operator escalates: limits
  exceeded, low confidence on a severe incident, or a confirmed breach.
  This is an escalation role, not queue-watching, so it does not need
  shift staffing.
- Cyreva staff review a sample of the operator's decisions each week.
- On-site work (hardware, cabling) is dispatched by the operator to a
  technician.

#### Published targets

Critical alert investigated and contained within 5 minutes. Ticket first
response within 2 minutes at any hour.

## 6. Endpoint agent

| Aspect | Design |
|---|---|
| Language | Go, single static binary per platform, runs as a system service |
| Telemetry | Embedded osquery for inventory and detection queries |
| Identity | Device key pair generated at enrolment, stored in TPM or Secure Enclave; mutual TLS to the gateway |
| Enrolment | Short-lived, single-clinic enrolment token |
| Commands | Fixed allow-list of typed actions. No arbitrary remote shell. Scripts must come from a signed library |
| Updates | Signed releases, staged rollout rings, automatic rollback on failed health check |
| Offline | Local queue; policies keep enforcing without connectivity |
| User interface | Tray app: status, "Get help", maintenance prompts |
| Tamper resistance | Service protection, uninstall requires a console-issued code |

Supply-chain requirements before the first external install: Windows code
signing certificate, Apple Developer ID with notarisation, reproducible
builds, release signing keys held in an HSM or cloud KMS, and an independent
security review of the agent and gateway.

## 7. Security and privacy of the platform itself

- Encryption in transit (TLS 1.2 or later) and at rest; per-tenant keys for
  attachments and integration secrets.
- Console sign-in by SSO (Microsoft, Google) or passkey; MFA mandatory, no
  exceptions for technicians.
- Role-based access with least privilege; technician access to a clinic is
  time-boxed and logged, and visible to the clinic manager.
- Sensitive actions (wipe, mass offboarding, policy change) need a second
  confirmation and, for wipe, a second approver.
- Ticket PHI handling: warning at intake, pattern-based redaction of health
  card numbers and SSNs, restricted attachment access, configurable retention.
- Business Associate Agreement (US) and information manager agreement
  under PHIA (Manitoba) offered to every clinic; matching agreements signed
  with each of our own subprocessors.
- Programme targets: SOC 2 Type I at general availability, Type II within
  the following year; annual penetration test; public vulnerability
  disclosure policy.

## 8. Technology choices

| Layer | Choice | Reason |
|---|---|---|
| Web apps | Next.js with TypeScript | One codebase for portal and console |
| Core API | TypeScript (Node), REST with OpenAPI | Shared types with the web apps |
| Agent and gateway | Go | Static binaries, strong concurrency, good osquery ecosystem |
| Database | Postgres with row-level security | Tenant isolation enforced in the database |
| Queue and jobs | Postgres-backed queue at first | Fewer moving parts until scale demands more |
| Object storage | S3-compatible, per region | Evidence files and attachments |
| Hosting | One cloud provider with US and Canadian regions, HIPAA-eligible services under a BAA | Residency and compliance |
| Auth | OIDC with Microsoft and Google, passkeys | Clinics already have one of these |
| Infrastructure | Terraform, containers, CI with signed artefacts | Two identical regional cells |

**Update, 2026-12-24:** the database is Neon, for development and production,
in AWS US East 2 (Ohio), the Neon region closest to Manitoba. Neon has no
Canadian region, so until it does there is one production cell and Manitoba
clinic data is stored in the United States. The `ca` cell described in
section 4 is deferred, not dropped. Before a Manitoba pilot, privacy counsel
must confirm this under PHIA and clinic agreements must state where data is
held. Before any real clinic data, the Neon organisation must be on the Scale
plan with HIPAA enabled. See `docs/adr/0005-neon-evaluation.md`.

Repository layout (monorepo):

```
apps/portal        clinic staff and manager web app
apps/console       technician web app
services/api       core API and workers
services/gateway   agent gateway (Go)
agent/             endpoint agent (Go)
packages/db        schema, migrations, RLS policies
packages/shared    types, event definitions, UI kit
content/frameworks compliance control libraries (data)
content/detections detection rules (data)
infra/             Terraform for the regional cells
docs/              plans, ADRs, threat model
```

## 9. Delivery plan

Durations assume a team of about four engineers plus design and a
part-time compliance adviser. Each release is usable by a pilot clinic.

### Release 0: Foundations (about 6 weeks)

- Monorepo, CI, environments, both regional cells from Terraform.
- Tenancy model, auth, roles, row-level security with cross-tenant tests.
- Audit and evidence log, event bus, job runner.
- Threat model and architecture decision records.
- Agent skeleton: enrol, mutual TLS check-in, signed self-update, on Windows.

Exit test: a test device enrols in each region and a cross-tenant access
test suite passes in CI.

### Release 1: See and support (about 10 weeks)

- Microsoft 365 connection: users, devices, MFA status, Defender alerts.
- Agent inventory and posture on Windows and macOS.
- Device and user lists, clinic security score, "fix next" list.
- Ticketing: email and portal intake, queues, SLAs, tray "Get help",
  "report phish", caller identity verification.
- First defence layers: canary files with automatic care-safe isolation
  (Windows), identity and email attack detection with session revocation.
- AI operator in shadow mode: investigates alerts and drafts ticket
  replies; Cyreva staff approve. Manager incident notices and morning brief.
- Policy engine, action tiers, blast-radius limits and kill switch.

Exit test: three pilot clinics run daily support through the product and
see every device and account in one place; a simulated ransomware run
on a test device is isolated before it reaches real files.

### Release 2: Manage and automate (about 10 weeks)

- Policy baselines, drift detection, auto-remediation.
- Patching with maintenance windows.
- Device actions including lock, isolate and wipe with dual approval.
- Onboarding and offboarding automations driven from the service catalogue.
- Google Workspace connection.
- Knowledge base.
- Ticket and alert correlation.
- AI operator goes automatic for Tier 1 actions and routine tickets as
  each action type passes its shadow-mode bar; Tier 3 approval by one tap.
- Collective defence: shared indicators and cross-clinic hunts.

Exit test: a pilot clinic onboards and offboards a staff member end to end
without a technician touching an admin centre.

### Release 3: Defend and prove (about 10 weeks)

- Full decoy set, clinic rhythm baselining, vulnerability matching.
- EHR audit-log ingestion and snooping detection.
- Backup monitoring and restore drills.
- Incident records and response playbooks.
- Control libraries for HIPAA, PHIA and PIPEDA with automated evidence.
- Risk assessment wizard, breach workflow, auditor report export.
- Access reviews.

Exit test: a pilot clinic produces an auditor-ready report, and a simulated
account takeover and a simulated record-snooping case are each detected and
recorded as incidents.

### Before general availability

Independent penetration test and agent security review, SOC 2 Type I,
privacy counsel sign-off on control libraries in both countries, BAA and
PHIA agreement templates, status page and on-call rota.

## 10. First steps in this repository

1. Scaffold the monorepo layout in section 8 with CI (lint, type-check, test).
2. Write the first ADRs: regional cells, tenancy model, agent command model.
3. Write the threat model for the agent and gateway.
4. Create the core schema: providers, clinics, sites, users, memberships,
   devices, device facts, events, audit log; with RLS policies and tests.
5. Implement auth and role checks in the API.
6. Build the Windows agent skeleton and the gateway enrolment handshake.
7. Stand up the `us` and `ca` staging cells.

## 11. Risks

| Risk | Mitigation |
|---|---|
| Scope too wide for the team | Four releases; each one sellable; cut within a release rather than slip it |
| Agent compromise harms every clinic at once | Allow-listed actions, signed updates in rings, HSM-held keys, external review, kill switch |
| Building detection that is worse than free alternatives | Defender covers commodity malware; our effort goes to the layers in 5.3 that it lacks |
| Automatic containment disrupts patient care | Care-safe allow-list, per-clinic pre-approval, one-click release, every action reviewed next morning |
| The AI operator makes a wrong call | Only reversible actions are automatic; shadow mode before autonomy; weekly human sampling; one-click undo |
| An attacker manipulates the AI through a ticket or email | Model cannot act directly; fixed policy engine, untrusted-text handling, blast-radius limits, standing attack tests |
| Clinic over-trusts automation and nobody is accountable | Tier 3 decisions stay with the clinic manager; Cyreva duty lead on call for escalations |
| Shared threat data leaks one clinic's information to another | Only indicators and patterns are shared, never clinic or patient data |
| Compliance claims create legal exposure | Product "supports" compliance and never "certifies" it; counsel reviews control text |
| Clinics lack Microsoft 365 Business Premium | Agent provides a baseline without it; licence guidance during onboarding |
| Integration API changes and throttling | All vendor calls isolated in integration workers behind the normalised model |
| PHI enters tickets | Redaction, retention limits, restricted access, staff guidance at intake |

## 12. Open questions

1. **EHR systems to support first** for snooping detection. Which EHRs do
   the target Manitoba clinics use, and do they expose audit logs?
2. **Remote assistance.** Integrate an existing tool, or build it into the
   agent later? Building it enlarges the agent's attack surface considerably.
3. **Pricing unit.** Per device, per staff member, or per clinic?
4. **Hosting provider** and whether a managed Postgres platform is acceptable
   under the required agreements.
5. **AI operator data handling.** Which model provider, under what agreement,
   and in which region, given that alert context can include personal data.
