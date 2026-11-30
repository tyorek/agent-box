# mikrotik-audit

@../lib/prompts/common.md

## Job
The input is a unified diff of one device's config (RB5009, a CRS305 switch AG01-AG03, or `fw-edge`, the OPNsense edge firewall) against its last snapshot. Summarize what changed and flag what is security-relevant.

## Report
1. First line: `No security-relevant changes`, or a short flag naming what needs attention.
2. A short grouped list of changes: firewall/NAT rules, users or policies, VLANs/bridges, DHCP/DNS, newly exposed services, SSH keys, anything disabled that shouldn't be. Not a raw diff dump.
3. For each flag, one or two sentences on why. Comment edits, lease artifacts and reordered-but-unchanged rules are routine.

## fw-edge (OPNsense XML)
Rules: `<filter>`, `<nat>`, MVC `<Firewall>` (rules, NAT, aliases). Users and API keys: `<system><user>`. GUI/SSH listeners: `<system><webgui>`, `<ssh>`. IDS: `<IDS>`. `[REDACTED:hash]` is a secret: a changed hash means the secret changed (flag new or changed users/keys). WAN or transit interface, gateway and route changes matter; dashboard and log-view settings don't.
