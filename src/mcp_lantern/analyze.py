"""Turn parsed servers into a full analysis result (a plain dict, JSON-ready)."""
from __future__ import annotations

import json
import os

from . import __version__, checks
from .clients import client_label
from .flows import RULES, SEV_ORDER, compute_flows, smallest_fix
from .infer import tool_capabilities
from .parse import Server
from .redact import scrub_args, scrub_text

STATIC_SCOPE = "Static analysis of configuration files only. No server was started, contacted or executed."

CAP_ORDER = ["untrusted_input", "private_data", "egress", "exec", "write"]


def load_catalog():
    here = os.path.dirname(__file__)
    with open(os.path.join(here, "catalog.json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_annotations(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("annotations must be a JSON object mapping server name to {\"caps\": [...]}")
    valid = set(CAP_ORDER)
    out = {}
    for name, spec in data.items():
        caps = spec.get("caps") if isinstance(spec, dict) else None
        if not isinstance(caps, list) or not all(isinstance(c, str) and c in valid for c in caps):
            raise ValueError(f"annotation for {name!r}: caps must be a list drawn from {sorted(valid)}")
        out[name] = {"caps": caps, "note": str(spec.get("note", "Declared by you in the annotations file."))}
    return out


def classify(server, catalog, annotations):
    if server.name in annotations:
        a = annotations[server.name]
        return {"caps": a["caps"], "basis": "annotation", "confidence": "high", "note": a["note"], "catalog_id": None}
    hay = server.haystack
    for entry in catalog["servers"]:
        if any(m in hay for m in entry["match"]):
            return {"caps": list(entry["caps"]), "basis": "catalog", "confidence": entry["confidence"],
                    "note": entry["note"], "catalog_id": entry["id"]}
    name_hay = f"{server.name.lower()} {hay}"
    for guess in catalog["keyword_guesses"]:
        if any(w in name_hay for w in guess["words"]):
            return {"caps": list(guess["caps"]), "basis": "keyword", "confidence": "low",
                    "note": "Guessed from words in the name or command; verify against the server's real tool list.", "catalog_id": None}
    return {"caps": [], "basis": "unknown", "confidence": "none",
            "note": "Not in the catalog. Capabilities are unknown, which is not the same as safe.", "catalog_id": None}


def _finding(server, rule, severity, confidence, title, detail, fix):
    return {"rule": rule, "severity": severity, "confidence": confidence, "server": server.ident,
            "title": title, "detail": detail, "fix": fix, "location": f"{server.source} {server.pointer}"}


def add_live(server, info, reading):
    """Merge a tool list read from the server into what is already known.

    Returns (info, findings). A live list only ever adds capabilities.
    """
    if "error" in reading:
        return info, [_finding(server, "LNT-C011", "info", "high", "Tool list could not be read",
                               reading["error"], "Check that the server starts and answers, or declare it with --annotate.")]
    tools = []
    for t in reading["tools"]:
        found = tool_capabilities(t)
        tools.append({"name": scrub_text(t["name"][:400])[:100], "caps": [c for c in CAP_ORDER if c in found]})
    seen = {c: [t["name"] for t in tools if c in t["caps"]] for c in CAP_ORDER}
    seen = {c: names for c, names in seen.items() if names}
    why = "; ".join(f"{c.replace('_', ' ')} from {', '.join(names[:3])}"
                    + (f" and {len(names) - 3} more" if len(names) > 3 else "") for c, names in seen.items())
    count = f"{len(tools)} tool{'' if len(tools) == 1 else 's'} listed (protocol {scrub_text(reading['protocol'])[:20]})."
    note = f"{count} " + (f"Signals: {why}." if why else "No capability signal was recognised; read the list yourself.")
    if info["basis"] == "annotation":
        extra = [c for c in seen if c not in info["caps"]]
        more = [_finding(server, "LNT-C012", "medium", "low", "Tool list suggests more than your annotation declares",
                         f"{note} Your annotation does not declare: {', '.join(c.replace('_', ' ') for c in extra)}.",
                         "Check those tools, then update the annotation.")] if extra else []
        return {**info, "tools": tools}, more
    caps = [c for c in CAP_ORDER if c in seen or c in info["caps"]]
    kept = [c for c in info["caps"] if c not in seen]
    if kept:
        origin = "the catalog" if info["basis"] == "catalog" else "words in its name"
        note += f" Kept from {origin}: {', '.join(c.replace('_', ' ') for c in kept)}."
    return {"caps": caps, "basis": "live", "confidence": "medium" if seen else "low", "note": note,
            "catalog_id": info["catalog_id"], "tools": tools}, []


def _flows_for(rows):
    flow_input = [{"id": r["id"], "caps": r["caps"]} for r in rows if not r["disabled"]]
    return compute_flows(flow_input), smallest_fix(flow_input, ("high",))


def analyze(servers, annotations=None, per_client=False, live=None):
    """`live` maps a server id to {"protocol", "tools"} or {"error"}."""
    annotations = annotations or {}
    live = live or {}
    catalog = load_catalog()
    rows, findings = [], []
    assign_ids(servers)
    for s in servers:
        info = classify(s, catalog, annotations)
        if s.ident in live:
            info, more = add_live(s, info, live[s.ident])
            findings += more
        rows.append({"id": s.ident, "name": s.name, "source": s.source, "kind": s.kind,
                     "disabled": s.disabled == "honoured", "launch": _launch_text(s), **info})
        if per_client:
            rows[-1]["client"] = client_label(s.source)
        findings += checks.check_secrets(s) + checks.check_pinning(s) + checks.check_command_shape(s)
        findings += checks.check_remote(s) + checks.check_broad_paths(s, info["caps"])
        findings += checks.check_disabled(s) + checks.check_approvals(s, info["caps"])
        if info["basis"] == "unknown":
            findings.append({"rule": "LNT-C008", "severity": "info", "confidence": "high", "server": s.ident,
                             "title": "Server is not in the catalog", "detail": info["note"],
                             "fix": "Declare its capabilities with --annotate so flows can include it.",
                             "location": f"{s.source} {s.pointer}"})
    clients = []
    if per_client:
        flows = []
        for label in dict.fromkeys(r["client"] for r in rows):
            members = [r for r in rows if r["client"] == label]
            found, (remove, _) = _flows_for(members)
            flows += [{**f, "client": label} for f in found]
            clients.append({"name": label, "servers": [r["id"] for r in members], "smallest_fix_high": remove})
        flows.sort(key=lambda f: SEV_ORDER[f["severity"]])     # stable: client order, then rule
        fix_ids, exact = sorted(i for c in clients for i in c["smallest_fix_high"]), True
    else:
        flows, (fix_ids, exact) = _flows_for(rows)
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["rule"], f["server"]))
    scope = STATIC_SCOPE
    if live:
        asked = ", ".join(r["id"] for r in rows if r["id"] in live)
        scope = ("Static analysis of configuration files. At your request these servers were started or contacted "
                 f"to read their tool lists: {asked}. No tool was called.")
    return {
        "tool": "mcp-lantern", "version": __version__,
        "scope": scope,
        "servers": rows, "flows": flows, "findings": findings,
        **({"clients": clients} if per_client else {}),
        "rules": [{k: r[k] for k in ("id", "name", "severity", "roles", "why", "fix")} for r in RULES],
        "role_help": catalog["roles"],
        "smallest_fix_high": {"remove": fix_ids, "exact": exact},
    }


def assign_ids(servers):
    """Short ids: the bare name when unique, else file:name, else file:name#n."""
    names = [s.name for s in servers]
    for s in servers:
        s.uid = s.name if names.count(s.name) == 1 else f"{os.path.basename(s.source)}:{s.name}"
    seen = {}
    for s in servers:
        seen[s.uid] = seen.get(s.uid, 0) + 1
        if seen[s.uid] > 1:
            s.uid = f"{s.uid}#{seen[s.uid]}"


def _launch_text(s: Server) -> str:
    """Display text for how the server starts. Env values are never included."""
    if s.kind == "remote":
        return scrub_text(s.url)
    return " ".join([scrub_text(s.command), *scrub_args(s.args, s.command)]).strip()


def worst_severity(result):
    sevs = [f["severity"] for f in result["findings"]] + [f["severity"] for f in result["flows"]]
    return min(sevs, key=lambda s: SEV_ORDER[s]) if sevs else None
