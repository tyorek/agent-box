#!/bin/bash
# attack-stories 0011: The Division 2 alerts on the two gaming PCs are dropped; anything else still alerts. Offline.
. "$(dirname "$0")/lib.sh"
out=$(cd "$AGENTS_DIR/attack-stories" && python3 - <<'PY'
import json
import stories as S
PC, EAC = "desktop-01", r"C:\\Program Files (x86)\\EasyAntiCheat_EOS\\EasyAntiCheat_EOS.sys"
BAM = r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-1-2-3-1104"
GAME = r"\Device\HarddiskVolume5\SteamLibrary\steamapps\common\Tom Clancy's The Division 2" + "\\"
def svc(agent=PC, name="EasyAntiCheat_EOSSys", path=EAC, rule="61138"):
    return S.app_quiet({"agent": {"name": agent}, "data": {"win": {"eventdata": {"serviceName": name, "imagePath": path}}}}, {"id": rule})
def reg(path, value=None, rule="750", agent=PC):
    sc = {"path": path}
    if value: sc["value_name"] = value
    return S.app_quiet({"agent": {"name": agent}, "syscheck": sc}, {"id": rule})
print(json.dumps({
  "service": svc(), "laptop": svc("DESKTOP-K49Q9G5"),
  "other_host": svc("DC01"), "other_name": svc(name="evil"),
  "other_path": svc(path=r"C:\\Users\\x\\EasyAntiCheat_EOS.sys"),
  "other_service": svc(name="Discord System Helper", path=r"C:\\x.exe"),
  "eac_key": reg(r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation", rule="594"),
  "other_key": reg(r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\evil", rule="594"),
  "game_ran": reg(BAM, GAME + "TheDivision2.exe"), "launcher": reg(BAM, r"\Device\HarddiskVolume3\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\upc.exe"),
  "other_exe": reg(BAM, r"\Device\HarddiskVolume3\Users\x\evil.exe"),
  "subfolder": reg(BAM, GAME + r"mods\evil.exe"),
  "bare_bam": reg(BAM)}))
PY
)
j() { python3 -c "import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])" "$out" "$1"; }
for k in service laptop eac_key game_ran launcher; do expect "quiet: $k" "[ \"\$(j $k)\" = True ]"; done
for k in other_host other_name other_path other_service other_key other_exe subfolder bare_bam; do expect "alerts: $k" "[ \"\$(j $k)\" = False ]"; done
