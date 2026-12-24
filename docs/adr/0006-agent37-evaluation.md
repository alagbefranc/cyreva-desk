# 0006: Agent37 sandboxes for testing and detonation, not for clinic data

## Status
Proposed. Nothing is integrated yet.

## What it is (read from its site on 2026-12-24)
Agent37 sells persistent cloud sandboxes and full Linux VMs for running code
and AI agents, with an API, per-minute pricing (a 2 vCPU / 4 GB sandbox is
about $4.72 a month running continuously), your own Docker images, firewalled
egress per sandbox, and SOC 2 Type II. Regions are the United States, Europe
and India; no Canadian region. Its pages state no HIPAA support and no BAA.
Its trust centre could not be read.

## Where it fits
1. **Detonation sandbox.** Open suspicious attachments and links from clinic
   mailboxes in a throwaway VM and watch what they do, instead of on a clinic
   machine. This is a defence feature and needs no patient data.
2. **Agent test fleet.** Run many copies of our Linux device agent against a
   staging gateway to test enrolment, check-in load and command delivery.
3. **A workbench for the AI operator.** A sandbox where it can run analysis
   tools on evidence that has been stripped of patient data.

## Where it does not fit
- Anything holding clinic or patient data, until a BAA exists. That rules out
  running the core API, the gateway, or the AI operator's decision path there.
- Windows or macOS testing: it offers Linux VMs and an Android emulator only.
- Its bundled Composio connections, for the reasons in ADR 0004.
