---
name: ana
description: "Use when the user calls /ana or asks for root-cause analysis (RCA) and a concrete solution for a home-lab failure, outage, service crash, or broken job."
---

# Ana — Home-Lab Root-Cause Analysis & Solutions Provider

Use this skill when the user invokes `/ana` or asks for **root-cause analysis (RCA) and a concrete solution** for a home-lab failure (service crash, outage, DNS/network break, GPU/LLM issue, failed agent/backup job, or config regression).

For cybersecurity governance, alert/attack-story attribution, anomaly findings, change-window compliance, or backup tampering checks, hand off to `/isaac` instead.

## Guardrails
- **Home-only SSH:** Never SSH into the home lab remotely. Run SSH commands only from a connected local machine at home (e.g., the admin workstation `ssh root@<agent-host>` or the hypervisor `ssh root@<hypervisor-host>` -> `pct exec <agent-ct> -- ...`). Away from home, use web UIs or tell the user SSH is unavailable.
- **No secrets:** Never print tokens, passwords, `.env` values, or secret files.
- **Fix gates:** Present the RCA and concrete solution first. Never auto-apply config edits, reboots, or repo changes without the user's explicit go-ahead and a change-window entry (`change-window.tsv`), HCMS backup where applicable, and rollback plan. Only the four reversible allowlisted actions (`rerun-agent`, `restart-service`, `rerun-backup`, `ack-alarm`) can be run via `/ana run ...`.

## Steps

### 1. Run the Deterministic Evidence Collector & Local RCA Engine (agent box)
From the user's connected local machine at home, run `/ana` on the agent box as `agent`:
```bash
ssh -o BatchMode=yes root@<agent-host> 'su -s /bin/bash agent -c "python3 /home/agent/agents/ana/ana.py \"<symptom or question>\" [--host <host>] [--hours <N>]"'
```
- Use `--pack-only` first if you only want to inspect the cited evidence pack without calling the local model.
- `collector.py` gathers deduplicated, redacted, token-capped **operational** evidence from the agent box's agent execution logs (`*/logs/*.log`), operational reports, `state/change-window.tsv`, and `/srv/syslog` (excluding CS governance data like attack stories and anomaly findings, which belong to `/isaac`).

### 2. Deliver Explanation-First RCA & Solution
Present the findings clearly with **explanation first, verdict last**:
1. **Timeline & Dependency Chain:** Key timestamps and affected components cited directly to the evidence pack.
2. **Root Cause (Single Point of Failure):** The single component/change that explains the symptoms, plus at least one ruled-out alternative backed by evidence (or state plainly if evidence is insufficient).
3. **Proposed Solution:** Concrete fix steps/commands, pre-check or dry-run command, HCMS backup step if config-touching, rollback commands, and whether the fix is inside the reversible allowlist (`/ana run ...`) or needs the user's approval.
4. **Verdict (last line):** One-line summary of the root cause and recommended next action.

### 3. Execute Only After Confirmation (or Explicit User Request)
- For the four reversible allowlisted actions, use `/ana run <action> <target>` (or `/ana actions` to list them).
- For any other fix, log a row in `Runbooks & Setup Guides/lab-automation-plan/change-window.tsv` (and sync to the agent box at `/home/agent/agents/state/change-window.tsv`), take a backup before changing files/configs, run the fix, verify recovery, and note whether an ADR update is warranted.
