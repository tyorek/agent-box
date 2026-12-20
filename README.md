# Agent box (CT 107) -- source of truth

> The refactored source of truth for the home-lab agent box: one shared library (`lib/agentlib.*`), one agent registry (`agents.json`), a test suite, and a build/install path that refuses dirty trees and dry-runs by default. It supersedes the per-agent scripts in [lab-agents](https://github.com/tyorek/lab-agents), [daily-digest](https://github.com/tyorek/daily-digest), [osint-digest](https://github.com/tyorek/osint-digest), [anomaly-engine](https://github.com/tyorek/anomaly-engine) and [attack-stories](https://github.com/tyorek/attack-stories), which stay up as the earlier versions.

This folder is `/home/agent/agents` on CT 107 (`agents`, 192.168.99.3), under git. What runs on the
box is a build of a commit here, recorded in `/home/agent/agents/DEPLOYED`.

## Layout

| Path | What it is |
|---|---|
| `agents.json` | The one list of agents: schedule, what the supervisor may start, what the daily digest rolls up |
| `bin/agents` | Reads `agents.json`: `list`, `runnable`, `match`, `digest`, `crontab`, `check` |
| `bin/llm-report` | Report writer used by every agent (local model, Grok escalation); code in `lib/llmreport.py` |
| `lib/agentlib.sh` | Shell plumbing for every `run.sh`: init, env, private temp dir, Kuma heartbeat, lock, SSH, publish, log trim |
| `lib/agentlib.py` | Python plumbing: `load_env`, `env_value`, `logger`, `kuma_push`, `registry`, `load_prompt`, alarm acks |
| `lib/prompts/common.md` | Rules every agent prompt shares, pulled in by an `@../lib/prompts/common.md` line in each `AGENTS.md` (`load_prompt` expands it for every model) |
| `bin/ack` | Alarm acknowledgments in `state/acks.json` (pending review, active review, handled): the supervisor writes them, wazuh-triage, attack-stories and the digest read them |
| `supervisor/static/mermaid.min.js` | Vendored Mermaid for the chat's diagrams (version in `supervisor/static/README.md`) |
| `<agent>/run.sh` | One per agent; holds only that agent's own logic |
| `tests/run.sh` | Offline test suite (no live system touched) |
| `deploy/build.sh`, `deploy/install.sh` | Package a tested commit; install it on CT 107 (dry run first); `deploy/runtime-paths` lists the runtime data never installed over |

Agents: wazuh-triage, mikrotik-audit, daily-digest, osint-digest (with osint-audit), anomaly-engine,
attack-stories, hcms-dc-audit, hcms-dns-audit, hcms-linux-audit (learn-only, shared `lib/configaudit.py`), grok-approver (the one agent that approves),
and the supervisor chat (`supervisor/server.py`, a systemd service, not cron).

## Changing something

1. Edit here and commit. One change per commit, with the why in the message.
2. `bash tests/run.sh` -- add or extend a test when you change behaviour.
3. `deploy/build.sh` (refuses uncommitted changes or failing tests) -> `build/agents-<rev>.tgz`.
4. Copy the tarball and `deploy/install.sh` to CT 107 `/root/`, run `install.sh <tgz>` to see what
   changes, then `install.sh <tgz> --apply`. It backs up the live code and crontab first (keeping the
   newest three backups) and prints the rollback command. The dry run also lists unexpected files on
   the box (neither in the build nor runtime data); `--apply --prune-unexpected` removes them.

No patch scripts: nothing on the box is edited in place. If the box was changed by hand, pull a
snapshot first (as done on 2026-11-29: `Archive/deployed-snapshots/`), commit it, then work on top.

## Adding an agent

A folder with `run.sh` (start it with the two `agentlib.sh` lines), its `AGENTS.md` if it uses
`llm-report` (starting with the `@../lib/prompts/common.md` line, then only that agent's job and format), one entry in `agents.json`, and `KUMA_PUSH_<NAME>` in `agent.env` if it has a Kuma
monitor. `bin/agents check` tells you what's missing.

---

*Published from a home lab. Site identifiers are sanitized: public IPv4 uses the documentation ranges (203.0.113.0/24, 198.51.100.0/24), public IPv6 uses `2001:db8::/32`, the ULA prefix is `fd12:3456:789a::/48`, domains are `example.com` / `home.arpa`, and MAC addresses, Wi-Fi SSIDs, serials, keys and names are replaced. RFC 1918 addresses are left as they are so the layouts still read. Credentials are never in these files; scripts read them from `agent.env`, `secrets.env` or token files that are not published. History starts at this import; the private working history is not published.*

## Disclaimer

This repository is shared **as is**, for reference and learning. It is a personal home-lab project, not a product, and it comes with no support.

- **No warranty.** Everything here (code, configurations, scripts, rules and documentation) is provided without warranty of any kind, express or implied, including fitness for a particular purpose. It may contain bugs, errors or omissions.
- **No commitment to maintain.** The author makes no commitment to fix bugs, answer questions, upgrade or update this repository beyond what is provided here. Any future updates are made purely on a voluntary basis, at the author's sole discretion, and may stop at any time.
- **You are solely responsible.** Any review, adaptation, configuration, testing, deployment or operation of this material is solely the responsibility of the person using it. Bugs, fixes and updates in your environment are yours to handle.
- **No liability.** To the fullest extent permitted by law, the author is not liable for any damages or losses of any kind arising from the use or misuse of this material, including but not limited to outages, data loss, security incidents, lost revenue, damage to hardware or other property, and any physical or digital harm.
- **Test before you trust.** Several scripts change firewalls, routers, DNS, authentication or system services. Read them, adapt them to your network, test them in a lab, and keep backups and a rollback path before running anything in production.

## License

The code and documentation in this repository are released under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE), a source-available license, unless a file or folder states otherwise.
