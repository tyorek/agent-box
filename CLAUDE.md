# agent box (CT 107 `/home/agent/agents`)

Rules (ADRs in the workspace's `ADRs/Scripts - Agent Box/agent-box-platform/`):
- This repo is the source of truth: change, commit, `bash tests/run.sh`, `deploy/build.sh`, `deploy/install.sh` dry run then `--apply` (0001, 0006)
- Shared behaviour in `lib/`; a run.sh sources `lib/agentlib.sh`, calls `agent_init`, holds only its own logic (0002, 0004)
- Agent names only in `agents.json`, read via `bin/agents` or `agentlib.registry()` (0003)
- Temp files in `$RUN_TMP`; secrets only in agent.env (0002)
- New behaviour gets an offline test in `tests/`, commands stubbed under `$T/stubs` (0006)
- Prompts: shared rules only in `lib/prompts/common.md`, imported by each `CLAUDE.md`; per-agent files hold only job and format (0010)
- Alarm state only through `bin/ack` / `agentlib.ack_*` (state/acks.json); agents read, the supervisor writes (0011)
- Runtime data paths live in `deploy/runtime-paths`; the installer reports anything else on the box (0012)
