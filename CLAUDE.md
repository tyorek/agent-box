# Rules for working on the agent box code

- This repo is the source of truth for `/home/agent/agents` on CT 107. Change code here, commit, run
  `bash tests/run.sh`, build with `deploy/build.sh`, install with `deploy/install.sh` (dry run first).
- Never write patch scripts that edit deployed files in place, and never edit files on the box by
  hand. If the box has drifted, pull a snapshot into a commit before changing anything.
- Shared behaviour goes in `lib/` (agentlib.sh, agentlib.py, llmreport.py), not copied into run.sh
  files. A run.sh starts with `. "$(dirname "$(readlink -f "$0")")/../lib/agentlib.sh"` and
  `agent_init`, and contains only that agent's own logic.
- The list of agents is `agents.json`. Don't hard-code agent names anywhere else (crontab,
  supervisor, digest); read them through `bin/agents` or `agentlib.registry()`.
- Temp files go in `$RUN_TMP`, never fixed `/tmp` names. Secrets stay in agent.env, never in the repo.
- New behaviour gets a test in `tests/`. Keep the tests offline: stub commands under `$T/stubs`.
- Record design decisions as ADRs in the workspace's `ADRs/Scripts - Agent Box/` folder.
