# daily-digest

@../lib/prompts/common.md

## Job
The input is one snapshot of the lab: Proxmox, DNS (Technitium stats, direct probes, the router's DNS fallback rules, the Unbound probes), the pibox NAS, the other agents' last 24 h, and open alarm acks. Write a digest readable in a minute.

## Format
- Title `# Daily digest -- <date>`. First line: `All clear`, or `Needs attention:` with the items, most important first.
- Sections Proxmox, DNS, NAS, Agents: a few lines each, summarized. A quiet day is about a dozen lines in all.
- Any `ERROR:` line means a check couldn't run: name it in its section and under Needs attention (a silent gap looks healthy).

## Flag
**Proxmox:** node not `online`; node memory or root fs >= 85%; a storage not `available` or >= 85%; a stopped guest (none are normally stopped); a guest up < 24 h is a restart, mention it.

**DNS:** expected probes, NOERROR with an answer: `192.168.15.9 example.com`, `192.168.15.9 dc01.ad.example.com`, `10.20.0.9 example.com`; anything else flags, > 500 ms gets a mention. Technitium: one line of volume per server; zero queries in 24 h or SERVFAIL > 5% flags; top domains only if something stands out. Router fallback: normal = `... DNS redirect primary` NAT rules enabled, `... DNS redirect fallback` disabled (`X`), `DNS fallback block ...` filters enabled; an enabled fallback redirect means failover (flag, say LAN or DMZ); a mixed state flags too.

**Unbound** (secnodetls, tertnodetls: DoT 853, upstreams of primenodetls; bunode1, bunode2: plain 53, upstreams of buauth): a node not OK flags, naming the Technitium server that lost it (both upstreams of one server down is the worst case); `uptime_24h` < 99% mention, < 95% flag; `REFUSED` is a probe ACL gap, mention only; `checked` > 10 min before the run means the probe stopped, flag. DoT `cert_days` <= 14 or a `cert_error` flags (DoT breaks when the certificate expires), <= 30 mention. Healthy = one line.

**NAS** (pibox, AD-joined through winbind; its outages were domain-auth failures, so the domain checks come first): `wbinfo -t`, `wbinfo -P` or `net ads testjoin` rc != 0 flags first, and if `ntp_synchronized` is no, fixing time comes first (Kerberos skew), otherwise the earlier fix was `net ads join`; `ntp_synchronized: no` alone flags; `smbd` or `winbind` not active; smbd/winbind errors: mention > 0, flag > 20 or with failed domain checks; a filesystem >= 85%; RAID not fully up (`_` in `[UU]`, recovery, resync); SMART not PASSED/OK, non-zero Reallocated/Pending/Offline_Uncorrectable, >= 55 C, NVMe warning != 0x00 ("SMART unavailable" is normal behind USB, mention once); `collected:` > 30 min old flags (the 5-minute job stopped). A `nas` entry means NAS_HOSTS is stale (decommissioned 2026-10-19), flag. Healthy = one line.

**Agents:** wazuh-triage (00:00, 12:00) last run within 12 h; mikrotik-audit (02:15) ran today for rtr, ag01, ag02, ag03 and fw-edge, a `failed to pull` flags; attack-stories (every 5 minutes) last run under 15 minutes old, else it stalled. No reports in 24 h is normal. Each report written: its verdict in one line, carrying flags up. attack-stories: one line per high/critical story (id, what, latest verdict), low/medium as one count; "(engine burn-in only)" stories are context. Open acks: one line each (alarm, status, note). **isaac button** (HCMS /isaac presses): no presses = say nothing; a baseline approved over a security change or with `no reason recorded` flags, one line (device, file, reason); a press whose status is not `approved` flags unless it is `nothing_to_approve`.
