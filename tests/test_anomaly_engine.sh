#!/bin/bash
# anomaly-engine 0013 (2026-12-07): fragments of an allowed datagram and blocked/unanswered TCP attempts are not
# DMZ-to-internal "connections"; the allow-list includes fw-edge 1037 (NPM -> HCMS). Offline, on a copy.
. "$(dirname "$0")/lib.sh"
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 - <<'PY'
import json, engine as E
r = {}
r["frag_syslog"] = E.allow_match("10.20.0.9", "192.168.99.11", 0, "UDP", 0)          # buauth syslog fragments (1051)
r["frag_other_dst"] = E.allow_match("10.20.0.9", "192.168.99.12", 0, "UDP", 0)        # no rule for that pair
r["port0_with_sport"] = E.allow_match("10.20.0.9", "192.168.99.11", 0, "UDP", 5000)   # not a fragment
r["npm_hcms"] = E.allow_match("10.20.0.2", "192.168.99.12", 8741, "TCP", 43520)        # rule 1037
r["npm_secnode"] = E.allow_match("10.20.0.2", "192.168.15.10", 9090, "TCP", 40000)     # no allow-list rule for NPM -> secnodetls 9090
# 2026-12-20: Caddy (10.20.0.7) retired; its fw-edge rule 1052 is gone, the DMZ bauth agents still use 1050.
r["retired_caddy_wazuh"] = E.allow_match("10.20.0.7", "192.168.5.12", 1514, "TCP", 50000)
r["retired_caddy_enrol"] = E.allow_match("10.20.0.7", "192.168.5.12", 1515, "TCP", 50000)
r["bauth_wazuh"] = E.allow_match("10.20.0.9", "192.168.5.12", 1514, "TCP", 50000)        # rule 1050
syn = (1.0, "10.20.0.2", "192.168.15.10", 40000, 9090, "TCP", "......S.", 1, 60)
est = (1.0, "10.20.0.2", "192.168.99.12", 43520, 8741, "TCP", "...AP.SF", 9, 900)
back = (1.1, "192.168.99.12", "10.20.0.2", 8741, 43520, "TCP", "...AP.SF", 7, 700)
_, first = E.initiators([syn, est, back])
r["syn_only_unanswered"] = E.unanswered(syn, first)
r["answered"] = E.unanswered(est, first)
r["udp_never_unanswered"] = E.unanswered((1.0, "10.20.0.9", "192.168.99.11", 1, 514, "UDP", "", 1, 100), first)
print(json.dumps(r))
PY
)
j() { python3 -c "import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])" "$out" "$1"; }
expect "fragments of an allowed UDP pair are allowed" "[ \"\$(j frag_syslog)\" = True ]"
expect "fragments to a pair with no rule are not" "[ \"\$(j frag_other_dst)\" = False ]"
expect "port 0 with a source port is not a fragment" "[ \"\$(j port0_with_sport)\" = False ]"
expect "NPM -> HCMS 8741 is allowed (fw-edge 1037)" "[ \"\$(j npm_hcms)\" = True ]"
expect "NPM -> secnodetls 9090 is still outside the allow-list" "[ \"\$(j npm_secnode)\" = False ]"
expect "retired caddy -> Wazuh manager 1514 is no longer allow-listed (fw-edge 1052 removed)" "[ \"$(j retired_caddy_wazuh)\" = False ]"
expect "retired caddy -> Wazuh enrolment 1515 is no longer allow-listed" "[ \"$(j retired_caddy_enrol)\" = False ]"
expect "bauth -> Wazuh manager 1514 is still allowed (fw-edge 1050)" "[ \"$(j bauth_wazuh)\" = True ]"
expect "a SYN with no flow back is an unanswered attempt" "[ \"\$(j syn_only_unanswered)\" = True ]"
expect "an answered TCP flow is a connection" "[ \"\$(j answered)\" = False ]"
expect "UDP is never treated as unanswered" "[ \"\$(j udp_never_unanswered)\" = False ]"

# anomaly-engine 0014 (2026-12-07): resolver -> pinned upstream DNS is not DMZ bytes out; anything else still is.
out2=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import json, engine as E
print(json.dumps([E.resolver_upstream("10.20.0.13","9.9.9.9",53), E.resolver_upstream("10.20.0.14","1.1.1.1",853),
  E.resolver_upstream("10.20.0.13","9.9.9.9",443), E.resolver_upstream("10.20.0.13","203.0.113.53",53),
  E.resolver_upstream("10.20.0.2","8.8.8.8",53)]))')
expect "bunode1 -> Quad9 53 is resolver upstream" "[ \"\$(echo '$out2' | python3 -c 'import json,sys;print(json.load(sys.stdin)[0])')\" = True ]"
expect "bunode2 -> Cloudflare 853 is resolver upstream" "[ \"\$(echo '$out2' | python3 -c 'import json,sys;print(json.load(sys.stdin)[1])')\" = True ]"
expect "a resolver on 443 still counts" "[ \"\$(echo '$out2' | python3 -c 'import json,sys;print(json.load(sys.stdin)[2])')\" = False ]"
expect "a resolver to an unknown DNS server still counts" "[ \"\$(echo '$out2' | python3 -c 'import json,sys;print(json.load(sys.stdin)[3])')\" = False ]"
expect "NPM querying DNS out still counts" "[ \"\$(echo '$out2' | python3 -c 'import json,sys;print(json.load(sys.stdin)[4])')\" = False ]"

# anomaly-engine 0015 (2026-12-08): "port unreachable" for a late DC02 answer is not a connection; other ICMP is.
out3=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import engine as E
B, D = "10.20.0.9", "192.168.20.6"
ans = (100.0, D, B, 53, 39816, "UDP", "", 1, 354)
big = (100.0, D, B, 53, 39817, "UDP", "", 1, 900)
other = (100.0, D, B, 4444, 39818, "UDP", "", 1, 200)
icmp = lambda ts, byt, pkt=1, dst=D: (ts, B, dst, 0, 0, "ICMP", "", pkt, byt)
rows = [ans, big, other]
f = E.icmp_unreachable_reply
print(*[int(x) for x in (f(icmp(100.0, 382), rows), f(icmp(101.0, 576), rows), f(icmp(100.0, 84), rows),
  f(icmp(110.0, 382), rows), f(icmp(99.0, 382), rows), f(icmp(100.0, 228), rows), f(icmp(100.0, 382, 2), rows),
  f(icmp(100.0, 382, dst="192.168.20.7"), rows))])')
expect "only the unreachable for an allowed DNS answer is skipped" "[ '$out3' = '1 1 0 0 0 0 0 0' ]"

# anomaly-engine 0016 (2026-12-08): the same exemption over IPv6; ICMPv6 and other destinations still count.
out4=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import engine as E
g = E.CFG["dns_upstream"]["resolvers"][4]
f = E.resolver_upstream
print(*[int(x) for x in (f(g, "2620:fe::fe", 53), f(g, "2620:119:53::53", 853), f(g, "2620:fe::fe", 0), f(g, "2001:db8::53", 53))])')
expect "resolver IPv6 DNS to pinned upstreams is skipped, the rest counts" "[ '$out4' = '1 1 0 0' ]"
out=$(AGENTS_DIR="$AGENTS_DIR" python3 -c '
import os, sys, json
sys.path.insert(0, os.environ["AGENTS_DIR"] + "/anomaly-engine"); import engine as E
f = E.resolver_upstream
print(json.dumps([f("10.20.0.13","9.9.9.9",0,"ICMP"), f(E.CFG["dns_upstream"]["resolvers"][4],"2620:fe::fe",0,"ICMP6"),
  f("10.20.0.13","203.0.113.53",0,"ICMP"), f("10.20.0.2","9.9.9.9",0,"ICMP"), f("10.20.0.13","9.9.9.9",443,"TCP")]))')
expect "resolver ICMP to a pinned upstream is left out; nothing else is" "[ '$out' = '[true, true, false, false, false]' ]"
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import json, engine as E
syn = (10.0, "192.168.5.9", "10.20.0.2", 48849, 22, "TCP", "......S.", 3, 156)
rej = (10.0, "10.20.0.2", "192.168.5.9", 0, 0, "ICMP", "........", 3, 240)
f = E.icmp_unreachable_reply
other = rej[:2] + ("192.168.5.8",) + rej[3:]
print(json.dumps([f(rej, [syn, rej]), f(rej, [rej]), f(other, [syn, other]), f(rej[:8] + (1200,), [syn]),
  f(rej, [syn[:6] + ("...AP...",) + syn[7:]]), f((20.0,) + rej[1:], [syn])]))')
expect "ICMP refusing an internal host'\''s own SYNs is not a connection; anything else is" "[ '$out' = '[true, false, false, false, false, false]' ]"

# anomaly-engine 0020 (2026-12-12): echo replies and refused DNS probes are not connections.
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import json, engine as E
B, P, R = "10.20.0.9", "192.168.5.9", "172.16.255.2"
ping = (10.0, P, B, 0, 0, "ICMP", "", 1, 84)
pong = (10.0, B, P, 0, 0, "ICMP", "", 1, 84)
qs = [(10.0 + 2 * i, R, B, 40000 + i, 53, "UDP", "", 1, 57) for i in range(16)]
no = (10.0, B, R, 0, 0, "ICMP", "", 16, 1360)
f = E.reply_to_internal_probe
print(json.dumps([f(pong, [ping, pong]), f(pong, [pong]), f(pong, [(13.0,) + ping[1:]]), f(pong[:8] + (1084,), [ping]),
  f(pong, [(10.0, "192.168.5.8") + ping[2:]]), f(no, qs), f(no, qs[:15]), f(no[:8] + (1600,), qs),
  f(no, [q[:4] + (4444,) + q[5:] for q in qs])]))')
expect "only echo replies and refused DNS probes from the internal side are skipped" \
  "[ '$out' = '[true, false, false, false, false, true, false, false, false]' ]"

# anomaly-engine 0021/0022 (2026-12-14): the OneDrive upload is counted apart; several late DNS answers rejected at once.
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import json, engine as E
f = E.backup_upload
print(json.dumps([f("10.20.0.2","13.107.137.11",443,"TCP"), f("10.20.0.2","13.107.140.11",443,"TCP"),
  f("10.20.0.7","13.107.137.11",443,"TCP"), f("10.20.0.2","13.107.137.11",80,"TCP")]))')
expect "only the OneDrive upload from pibox is counted apart" "[ '$out' = '[true, false, false, false]' ]"
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import json, engine as E
R, D = "10.20.0.9", "192.168.20.6"
ans = [(10.0, D, R, 53, 40000 + i, "UDP", "", 1, n) for i, n in enumerate((135, 95, 135, 96, 164))]
rej = (10.0, R, D, 0, 0, "ICMP", "", 2, 247)
f = E.icmp_unreachable_reply
print(json.dumps([f(rej, ans), f(rej, []), f(rej[:8] + (2000,), ans), f(rej[:7] + (6, 741), ans),
  f((13.0,) + rej[1:], ans), f(rej[:2] + ("192.168.20.9",) + rej[3:], ans)]))')
expect "rejecting several late answers from the DC is not a connection; anything else is" \
  "[ '$out' = '[true, false, false, false, false, false]' ]"

# anomaly-engine 0023 (2026-12-18): the apt cache's package downloads are counted apart, with their own ceiling.
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import json, engine as E
f = E.apt_upstream
print(json.dumps([f("10.20.0.20","203.0.113.20",80,"TCP"), f("10.20.0.20","203.0.113.20",443,"TCP"),
  f("10.20.0.20","203.0.113.20",22,"TCP"), f("10.20.0.7","203.0.113.20",443,"TCP"), f("10.20.0.20","203.0.113.20",443,"UDP"),
  E.FIXED_CEILING == {"backup_upload": "backup upload", "apt_upstream": "apt cache download"}]))')
expect "only the apt cache's http/https downloads are counted apart" "[ '$out' = '[true, true, false, false, false, true]' ]"

# 2026-12-20: dmz_bytes_out_spike only on a meaningful volume (KB-level blips like 7 KB on caddy never fire).
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import json, engine as E
f = lambda c, m, s: E.dmz_bytes_spike(c, m, s)[0]
print(json.dumps([f(7388, 1069, 1545), f(12562, 1511, 2634), f(1000000, 1069, 1545), f(927873, 92565, 118415),
  f(30000000, 1000, 1500), f(662369786, 24935, 16888), f(4543908081, 183597824, 803812710),
  f(160000000, 147000000, 20000000), f(200000000, 1000000, 100000),
  E.TH["zscore"] == 4.0]))')
expect "dmz_bytes_out_spike: KB/1 MB blips and sub-MB spikes do not fire; 30 MB+ real spikes do" \
  "[ '$out' = '[false, false, false, false, true, true, true, false, true, true]' ]"

# end to end through roll_hours on a scratch state.db
out=$(cd "$AGENTS_DIR/anomaly-engine" && python3 -c '
import os, sqlite3, tempfile, engine as E
E.DB = sqlite3.connect(":memory:")
E.DB.executescript("CREATE TABLE hourly(metric TEXT, entity TEXT, hour INTEGER, count REAL, PRIMARY KEY(metric, entity, hour));"
                   "CREATE TABLE stats(metric TEXT, entity TEXT, hod INTEGER, n INTEGER, mean REAL, m2 REAL, PRIMARY KEY(metric, entity, hod));")
E.ACTIVE = True
cur = int(E.NOW // 3600)
hod = __import__("datetime").datetime.fromtimestamp((cur - 1) * 3600, E.TZ).hour
for ent in ("quiet-kb", "quiet-30mb", "lines-host"):
    m = "lines" if ent == "lines-host" else "dmz_bytes_out"
    E.DB.execute("INSERT INTO stats VALUES(?,?,?,?,?,?)", (m, ent, hod, 20, 1000.0, 19 * 1500.0 ** 2))
E.DB.execute("INSERT INTO hourly VALUES(?,?,?,?)", ("dmz_bytes_out", "quiet-kb", cur - 1, 7388))
E.DB.execute("INSERT INTO hourly VALUES(?,?,?,?)", ("dmz_bytes_out", "quiet-30mb", cur - 1, 30000000))
E.DB.execute("INSERT INTO hourly VALUES(?,?,?,?)", ("lines", "lines-host", cur - 1, 20000))
got = []
E.emit = lambda det, entity, *a, **k: got.append(det + ":" + entity)
E.roll_hours()
print(",".join(sorted(got)))')
expect "roll_hours: 7 KB DMZ hour is silent, 30 MB DMZ hour alerts, lines volume_spike unchanged" \
  "[ '$out' = 'dmz_bytes_out_spike:quiet-30mb,volume_spike:lines-host' ]"
