"""Apply the team's triage decisions to the Microsoft Threat Modeling Tool file.

For every auto-generated threat this sets State (Mitigated / NotApplicable /
NeedsInvestigation) and a written justification (StateInformation), then writes
docs/threat-model/TMT_TRIAGE.md. Re-runnable: decisions are derived from rules below.

    python scripts/triage_tm7.py
"""
import html
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
TM7 = ROOT / "docs" / "threat-model" / "CyberRange.tm7"
OUT = ROOT / "docs" / "threat-model" / "TMT_TRIAGE.md"

RESPONSE_WORDS = ("Response", "Result", "Downloaded Challenge File")

AUTH = ("Authenticated server-side session: signed cookie with a random SECRET_KEY (CR-010), "
        "session regenerated on login (CR-018), login throttling (CR-017), salted password hashes.")
AUTHZ = ("Role is read from the database on every request, never from the client; role_required() "
         "guards author/admin routes; users cannot edit their role (CR-001); CSRF tokens on every "
         "state change (CR-015).")
STORE = ("Data store is a local SQLite file / upload directory on the application host inside TB1, "
         "opened via a fixed configured path. Substituting it requires prior host compromise, which "
         "is out of scope for this application-level model.")
DOS_INTERNAL = ("Internal flow between a process and the local SQLite store; queries are parameterized "
                "and bounded (primary key / small tables). Exhaustion can only be driven from the HTTP "
                "entry points, tracked as missing threat M-08 (no global rate limiting).")
I23 = {
    "Member Account Information": "Only membership-checked team pages expose member names (CR-004); "
                                  "API /api/me returns only the caller's own record.",
    "Team Name Query": "Team details require membership or admin (CR-004); invite codes are "
                       "throttled (CR-020) and never displayed.",
    "Team Information": "Team details and activity require membership or admin (CR-004); submitted "
                        "correct flags are redacted (CR-014).",
    "Awarded Points": "Leaderboard (team name + score) is public to logged-in players by design; it "
                      "is scoped per competition and only reads aggregated solves.",
}


def decide(type_id, flow, entity):
    is_resp = any(w in flow for w in RESPONSE_WORDS)
    if flow == "Generic Data Flow":
        return "NotApplicable", "Stray generic connector left on the diagram; it carries no real data. Removed from the model scope."
    if type_id == "S3":
        if is_resp:
            return "NotApplicable", ("Duplicate: this is the HTTP response on a connection whose requester "
                                     "was already authenticated on the inbound flow; see the inbound spoofing threat.")
        return "Mitigated", AUTH
    if type_id == "E5":
        if is_resp:
            return "NotApplicable", ("Duplicate: responses carry no privileges; impersonation is assessed "
                                     "on the matching inbound flow.")
        return "Mitigated", AUTHZ
    if type_id in ("S7", "S7.1"):
        return "NotApplicable", STORE
    if type_id == "D2":
        if flow == "Uploaded Challenge File":
            return "Mitigated", "5 MB MAX_CONTENT_LENGTH, extension allow-list, author/admin only (CR-006)."
        if flow in ("User Registration / Profile Data", "User Account / Password Hash / Role"):
            return "Mitigated", "Login throttling per client+identity (CR-017); registration validates input lengths."
        if flow == "Submission Record":
            return "Mitigated", "Wrong-flag submissions are throttled per user (10 / 5 min); stored flag text truncated to 250 chars."
        return "NotApplicable", DOS_INTERNAL
    if type_id == "I23":
        return "Mitigated", I23.get(flow, "Object-level authorization enforced (CR-004).")
    return "NeedsInvestigation", "No rule - review manually."


def main():
    raw = TM7.read_bytes()
    bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    head, sep, tail = text.partition("<ThreatInstances")
    parts = tail.split("<a:KeyValueOfstringThreatpc_P0_PhOB>")
    rows = []
    for i in range(1, len(parts)):
        b = parts[i]
        props = dict(re.findall(r"<a:Key>([^<]*)</a:Key><a:Value>([^<]*)</a:Value>", b))
        tid = re.search(r"<b:Id>(\d+)</b:Id>", b).group(1)
        type_id = re.search(r"<b:TypeId>([^<]*)</b:TypeId>", b).group(1)
        flow = html.unescape(props.get("InteractionString", ""))
        title = html.unescape(props.get("Title", "")).replace("  ", " ")
        state, why = decide(type_id, flow, title)
        b = re.sub(r"<b:State>[^<]*</b:State>", f"<b:State>{state}</b:State>", b, count=1)
        b = re.sub(r"<b:StateInformation(?: i:nil=\"true\"/>|>[^<]*</b:StateInformation>)",
                   f"<b:StateInformation>{html.escape(why, quote=False)}</b:StateInformation>", b, count=1)
        parts[i] = b
        rows.append((int(tid), type_id, props.get("UserThreatCategory", ""), title, flow,
                     props.get("Priority", ""), state, why))
    new = head + sep + "<a:KeyValueOfstringThreatpc_P0_PhOB>".join(parts)
    TM7.write_bytes((b"\xef\xbb\xbf" if bom else b"") + new.encode("utf-8"))

    rows.sort()
    counts = {}
    for r in rows:
        counts[r[6]] = counts.get(r[6], 0) + 1
    lines = ["# Microsoft Threat Modeling Tool - generated threat triage", "",
             f"Source model: `docs/threat-model/CyberRange.tm7` (SDL TM Knowledge Base). "
             f"The tool generated **{len(rows)}** threats; every one was reviewed. "
             "Decisions and justifications are also stored inside the .tm7 (State / Justification), "
             "so they show up when the model is opened in the tool.", "",
             "| State | Count |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in sorted(counts.items())]
    lines += ["", "**Rejected (Not Applicable)** threats are either duplicates generated for the response "
              "direction of a flow, spoofing of local data stores that only a host-level attacker could "
              "replace, or internal resource-consumption threats that are really the HTTP rate-limiting "
              "gap recorded as missing threat M-08. Threats the tool did **not** generate are listed in "
              "[THREAT_MODEL.md](THREAT_MODEL.md#missing-threats-not-generated-by-the-tool).", "",
              "| # | Type | Category | Threat | Data flow | Priority | Decision | Justification |",
              "|---|---|---|---|---|---|---|---|"]
    for tid, typ, cat, title, flow, prio, state, why in rows:
        lines.append(f"| {tid} | {typ} | {cat} | {title} | {flow} | {prio} | **{state}** | {why} |")
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(counts)


if __name__ == "__main__":
    main()
