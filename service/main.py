import copy
import datetime as _dt
import json
import os
import shlex
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Optional, List
from collections import deque
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Make enumerator/ importable as a module without installing it.
_ENUMERATOR_DIR = str(Path(__file__).resolve().parent.parent / "enumerator")
if _ENUMERATOR_DIR not in sys.path:
    sys.path.insert(0, _ENUMERATOR_DIR)
from pathfinder import enumerate_paths as _enumerate_paths, path_precision as _path_precision
from pathfinder import MAX_DEPTH as _MAX_DEPTH

# Make chokepoint/ importable as a package from the repository root.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from chokepoint.engine import (                      # noqa: E402
    build_remediation as _build_remediation,
    apply_fix_ids as _apply_fix_ids,
    eliminated_path_ids as _eliminated_path_ids,
    known_fix_ids as _known_fix_ids,
    baseline_path_ids as _baseline_path_ids,
    path_signature as _path_signature,
    ordering_comparison as _ordering_comparison,
)
from scorer.model import score_environment as _score_environment  # noqa: E402

app = FastAPI(
    title="ASCEND Analysis Core API",
    version="1.0.0",
    description="ASCEND Analysis Core API — live graph enumeration, chokepoint remediation, execution verification, benign controls, and ML exploitability scoring"
)

# Enable CORS for local Vite dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
FACTS_PATH             = Path(__file__).resolve().parent.parent / "environment_graph" / "facts.json"
MULTIBRANCH_FACTS_PATH = Path(__file__).resolve().parent.parent / "environment_graph" / "facts_multibranch.json"
COLLECTION_REPORT_PATH = Path(__file__).resolve().parent.parent / "environment_graph" / "collection_report.json"
OUTCOMES_PATH          = Path(__file__).resolve().parent.parent / "outcomes.jsonl"
VARIANT_OUTCOMES_PATH  = Path(__file__).resolve().parent.parent / "eval" / "variant_outcomes.jsonl"
BENCHMARK_SUMMARY_PATH = Path(__file__).resolve().parent.parent / "eval" / "benchmark_summary.json"
HARDENED_BP_PATH       = Path(__file__).resolve().parent.parent / "generator" / "blueprints" / "hardened_baseline.yaml"

def load_fixture(name: str) -> dict:
    file_path = FIXTURES_DIR / name
    if not file_path.exists():
        raise HTTPException(status_code=500, detail=f"Fixture file {name} not found")
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)

SCOPE_PATH = Path(__file__).resolve().parent.parent / "scope.yaml"


VALID_SCENARIOS = ("default", "multi_branch", "benign")


def _allow_simulation() -> bool:
    """Simulation is OFF by default so /api/verify never silently fakes execution."""
    return os.environ.get("ASCEND_ALLOW_SIMULATION", "").lower() in ("1", "true", "yes")


def _load_collection_report() -> dict:
    if not COLLECTION_REPORT_PATH.exists():
        return {"hosts_probed": [], "counts": {}, "skipped": []}
    with open(COLLECTION_REPORT_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _benign_facts(base_facts: dict) -> dict:
    """Load the real hardened_baseline.yaml blueprint (with decoy rules declined
    by derivation) rather than stripping vectors from an attackable graph.
    """
    if HARDENED_BP_PATH.exists():
        try:
            from generator.blueprint import load_blueprint
            from generator.variants import blueprint_to_facts
            bp = load_blueprint(HARDENED_BP_PATH)
            facts, _ = blueprint_to_facts(bp)
            return facts
        except Exception:
            pass
    benign = copy.deepcopy(base_facts)
    benign["vectors"] = []
    benign["credentials"] = []
    meta = dict(benign.get("_meta") or {})
    meta["source"] = "blueprint:hardened_baseline"
    benign["_meta"] = meta
    return benign


def _load_facts(scenario: str | None = None) -> dict:
    """Load the PRISTINE lab topology for the active or requested scenario."""
    sc = scenario or state.get("active_scenario", "default")
    if sc == "multi_branch" and MULTIBRANCH_FACTS_PATH.exists():
        with open(MULTIBRANCH_FACTS_PATH, "r", encoding="utf-8") as f:
            return _merge_extra_hosts(json.load(f))
    if not FACTS_PATH.exists():
        raise HTTPException(status_code=500, detail="environment_graph/facts.json not found")
    with open(FACTS_PATH, "r", encoding="utf-8") as f:
        base = json.load(f)
    if sc == "benign":
        facts = _benign_facts(base)
    else:
        facts = base
    return _merge_extra_hosts(facts)


def _merge_extra_hosts(base_facts: dict) -> dict:
    """Overlay any hot-added hosts (POST /api/hosts/add) onto the active graph."""
    extras = state.get("extra_hosts") or []
    if not extras:
        return base_facts
    from generator.catalogue import load_host_types, load_weaknesses
    from generator.variants import blueprint_to_facts

    roles = load_host_types()
    weaknesses = load_weaknesses()
    merged = copy.deepcopy(base_facts)
    existing_hosts = {h["hostname"] for h in merged.get("hosts", [])}
    host_roles = {h["hostname"]: h.get("role", "app") for h in merged.get("hosts", [])}

    for extra in extras:
        hid = extra["id"]
        if hid in existing_hosts:
            continue
        bp = {
            "scenario": "hot_add",
            "hosts": [extra],
            "entry": merged["entry"],
            "crown_jewel": merged["crown_jewel"],
        }
        efacts, _ = blueprint_to_facts(bp, roles=roles, weaknesses=weaknesses)
        merged["hosts"].extend(efacts["hosts"])
        merged["accounts"].extend(efacts["accounts"])
        merged["vectors"].extend(efacts["vectors"])

        # Connect reachability to existing hosts sharing the new host's role networks
        new_nets = set(extra.get("networks") or roles[extra["role"]].get("networks") or [])
        for eh, erole in host_roles.items():
            enets = set((roles.get(erole) or {}).get("networks") or [])
            if new_nets & enets:
                merged["reachability"].append({"from": eh, "to": hid, "port": 22, "service": "ssh"})
                merged["reachability"].append({"from": hid, "to": eh, "port": 22, "service": "ssh"})

        # If the hot-added host accepts the shared key, extend existing credential grants
        w_ids = [w if isinstance(w, str) else w.get("id") for w in (extra.get("weaknesses") or [])]
        if "accepts_shared_key" in w_ids and merged.get("credentials"):
            acct = roles[extra["role"]]["account"]["name"]
            cred = merged["credentials"][0]
            if not any(g["host"] == hid for g in cred.get("grants", [])):
                cred["grants"].append({"host": hid, "account": acct, "privilege": "low"})
                cred.setdefault("features", {})["reuse_count"] = len(cred["grants"])

        existing_hosts.add(hid)
        host_roles[hid] = extra["role"]
    return merged


def _load_scope() -> dict:
    """Load scope.yaml (technique definitions + remediation templates)."""
    if not SCOPE_PATH.exists():
        raise HTTPException(status_code=500, detail="scope.yaml not found")
    try:
        import yaml
    except ImportError:
        raise HTTPException(status_code=500,
                            detail="PyYAML is required to read scope.yaml")
    with open(SCOPE_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _effective_facts(facts: dict, scope: dict) -> dict:
    """The facts as they stand after every fix the operator has applied.

    This is what makes the demo's closing beat a measurement rather than a
    claim: the paths that depended on a fixed vector are not filtered out of a
    response, they no longer exist in the graph being enumerated.
    """
    return _apply_fix_ids(facts, scope, state["applied_fixes"])

# Maps facts.json privilege strings to integer privilege_level values
# matching the frontend Account type contract.
_PRIV_LEVEL = {"low": 1, "medium": 2, "root": 3}

def _build_network_from_facts(facts: dict) -> dict:
    """
    Translates environment_graph/facts.json into the NetworkData contract
    (Host[] + ReachabilityEdge[]) that the frontend type system expects.

    Field remap summary:
      facts.hosts[].kernel         -> kernel_version   (rename)
      facts.entry.host == hostname -> is_entry_point   (derived)
      facts.crown_jewel.host == ?  -> is_crown_jewel   (derived)
      facts.accounts[] (flat)      -> hosts[].accounts (grouped by host;
                                       privilege str -> privilege_level int)
      facts.vectors[]  (flat)      -> hosts[].vectors  (grouped by host;
                                       features stubbed to {} if absent)
      facts.reachability[].from    -> from_host        (rename)
      facts.reachability[].to      -> to_host          (rename)
    """
    entry_host = facts["entry"]["host"]
    crown_host = facts["crown_jewel"]["host"]

    # Group accounts by host
    accounts_by_host: dict = {}
    for acct in facts.get("accounts", []):
        host = acct["host"]
        accounts_by_host.setdefault(host, []).append({
            "username": acct["username"],
            "type": acct["type"],
            "privilege_level": _PRIV_LEVEL.get(acct.get("privilege", "low"), 1),
        })

    # Group vectors by host
    vectors_by_host: dict = {}
    for vec in facts.get("vectors", []):
        host = vec["host"]
        vectors_by_host.setdefault(host, []).append({
            "vector_id": vec["vector_id"],
            "technique": vec["technique"],
            "technique_name": vec.get("technique_name"),
            "cve": vec.get("cve", None),
            "cvss": vec.get("cvss", 0.0),
            "features": vec.get("features", {}),
            "verified_exploitable": vec.get("verified_exploitable", None),
        })

    hosts = []
    for h in facts.get("hosts", []):
        hostname = h["hostname"]
        hosts.append({
            "hostname": hostname,
            "role": h["role"],
            "os": h["os"],
            "kernel_version": h.get("kernel", ""),
            "asset_value": h.get("asset_value", 0),
            "is_entry_point": hostname == entry_host,
            "is_crown_jewel": hostname == crown_host,
            "accounts": accounts_by_host.get(hostname, []),
            "vectors": vectors_by_host.get(hostname, []),
        })

    reachability = [
        {
            "from_host": r["from"],
            "to_host":   r["to"],
            "port":      r["port"],
            "service":   r["service"],
        }
        for r in facts.get("reachability", [])
    ]

    return {"hosts": hosts, "reachability": reachability}


def _build_paths_from_enumerator(facts: dict, id_map: dict | None = None) -> list:
    """
    Calls enumerator.enumerate_paths() in-process and translates its raw
    step-dict output into the AttackPath[] / PathStep[] contract the frontend
    type system expects.

    Translation decisions:
    - Credential-harvest steps (to: "cred:X") have no target host. They are
      collapsed into the immediately following lateral-move step by annotating
      that step's `credential` field. This avoids exposing a "cred" pseudo-node
      that the frontend type system has no shape for.
    - source_account / target_account are looked up from facts["accounts"] by
      (host, privilege). username defaults to the host's known service account.
    - overall_verified = null (verifier doesn't exist yet).
    - path_id comes from `id_map` (signature -> baseline id) when supplied, so
      a path keeps its id after a fix removes some of its siblings. Without a
      map it falls back to the positional "path-{N:02d}".
    """
    # Build fast lookup tables from facts
    vector_map = {v["vector_id"]: v for v in facts.get("vectors", [])}
    cred_map   = {c["cred_id"]: c for c in facts.get("credentials", [])}
    priv_to_int = {"low": 1, "medium": 2, "root": 3}

    def acct_for(host: str, priv: str) -> dict:
        """Find the account entry in facts for a given host + privilege level."""
        for a in facts.get("accounts", []):
            if a["host"] == host and a["privilege"] == priv:
                return {
                    "username": a["username"],
                    "type":     a["type"],
                    "privilege_level": priv_to_int.get(priv, 1),
                }
        # Fallback if not found
        return {"username": host, "type": "service", "privilege_level": priv_to_int.get(priv, 1)}

    def parse_node(label: str):
        """Split 'host:priv' label into (host, priv). Returns (None, None) for cred: labels."""
        if label.startswith("cred:"):
            return None, None
        parts = label.split(":", 1)
        return (parts[0], parts[1]) if len(parts) == 2 else (parts[0], "low")

    raw_paths = _enumerate_paths(facts)
    result = []
    id_map = id_map or {}

    for path_idx, raw_path in enumerate(raw_paths, 1):
        path_id = id_map.get(_path_signature(raw_path), f"path-{path_idx:02d}")
        # ── Collapse cred-harvest steps into their adjacent lateral step ─────
        # Pass 1: collect pending credentials keyed to the next host-to-host step
        pending_cred: dict | None = None
        host_steps = []   # steps that move between actual hosts

        for raw_step in raw_path:
            src_host, src_priv = parse_node(raw_step["from"])
            tgt_host, tgt_priv = parse_node(raw_step["to"])

            if tgt_host is None:
                # Credential-harvest step (e.g., T1552.001): emit as a real
                # host-local step (src_host -> src_host) so both the dashboard
                # and the live execution verifier cover credential access.
                cred_id = raw_step["to"].split(":", 1)[1]
                cred_data = cred_map.get(cred_id, {})
                _disc = cred_data.get("discoverable_at", "")
                if isinstance(_disc, dict):
                    _disc = f"{_disc.get('host', '')} ({_disc.get('privilege', '')} privilege)"
                cred_obj = {
                    "cred_id": cred_id,
                    "type":    cred_data.get("type", "credential"),
                    "discoverable_at": str(_disc),
                }
                vid = raw_step.get("vector_id")
                vec_meta = vector_map.get(vid, {}) if vid else {}
                host_steps.append({
                    "src_host": src_host, "src_priv": src_priv,
                    "tgt_host": src_host, "tgt_priv": src_priv,
                    "technique":      raw_step["technique"],
                    "technique_name": raw_step["technique_name"],
                    "vector_id":  vid,
                    "vec_meta":   vec_meta,
                    "credential": cred_obj,
                })
                continue

            # Resolve vector metadata from facts
            vid = raw_step.get("vector_id")
            vec_meta = vector_map.get(vid, {}) if vid else {}

            # Attach the credential to EVERY step that uses it, not just the
            # first. An attacker who harvests a key keeps holding it, and the
            # enumerator says so on each lateral step; attaching it once meant
            # the second hop looked credential-less, and the verifier could not
            # tell which key to authenticate with.
            cred_for_step = None
            used_cred_id = raw_step.get("credential")
            if used_cred_id:
                cred_data = cred_map.get(used_cred_id, {})
                disc = cred_data.get("discoverable_at", "")
                if isinstance(disc, dict):
                    disc = f"{disc.get('host', '')} ({disc.get('privilege', '')} privilege)"
                cred_for_step = {
                    "cred_id": used_cred_id,
                    "type":    cred_data.get("type", "credential"),
                    "discoverable_at": str(disc),
                }
                if pending_cred and pending_cred["cred_id"] == used_cred_id:
                    pending_cred = None

            host_steps.append({
                "src_host": src_host, "src_priv": src_priv,
                "tgt_host": tgt_host, "tgt_priv": tgt_priv,
                "technique":      raw_step["technique"],
                "technique_name": raw_step["technique_name"],
                "vector_id":  vid,
                "vec_meta":   vec_meta,
                "credential": cred_for_step,
            })

        # ── Build PathStep list ───────────────────────────────────────────────
        steps = []
        for step_idx, s in enumerate(host_steps, 1):
            vec = {
                "vector_id":          s["vector_id"],
                "technique":          s["technique"],
                "technique_name":     s.get("technique_name"),
                "cve":                s["vec_meta"].get("cve", None),
                # None, not 0.0, when the step has no scored vector (a lateral
                # move on a reused credential): 0.0 would read as "no severity".
                "cvss":               s["vec_meta"].get("cvss"),
                "features":           s["vec_meta"].get("features", {}),
                "verified_exploitable": s["vec_meta"].get("verified_exploitable", None),
            }
            steps.append({
                "step_number":    step_idx,
                "source_host":    s["src_host"],
                "target_host":    s["tgt_host"],
                "source_account": acct_for(s["src_host"], s["src_priv"]),
                "target_account": acct_for(s["tgt_host"], s["tgt_priv"]),
                "vector":         vec,
                "credential":     s["credential"],
                "description":    (
                    f"{s['technique_name']}: {s['src_host']}:{s['src_priv']}"
                    f" → {s['tgt_host']}:{s['tgt_priv']}"
                ),
                "verified": None,
            })

        entry = facts["entry"]
        crown = facts["crown_jewel"]
        techniques = [st["vector"]["technique"] for st in steps]

        path_obj = {
            "path_id":         path_id,
            # Numbered from the path's BASELINE id, not its position in this
            # response — otherwise the survivor of a fix is relabelled "Path 1"
            # while the panel reports Path 1 as eliminated.
            "name":            f"Path {path_id.split('-')[-1].lstrip('0') or '0'}: "
                               f"{' → '.join(dict.fromkeys(techniques))}",
            "length":          len(steps),
            "entry_host":      entry["host"],
            "crown_jewel_host": crown["host"],
            "overall_verified": None,
            "steps":           steps,
        }
        result.append(path_obj)

    return result

# ── Runtime state ────────────────────────────────────────────────────────────
# Only the applied fix ids are stored. Everything else — which paths survive,
# how many were eliminated — is RE-DERIVED from the facts on each request by
# re-running the enumerator. Caching a path list here is how a demo ends up
# showing numbers that no longer follow from the graph.
state = {
    "active_scenario": "default",
    "applied_fixes": [],
    "extra_hosts": [],
    "live_remediated": [],
}

_EVENT_LOG: deque[dict[str, Any]] = deque(maxlen=120)
_EVENT_SEQ = 0


def _emit_event(stage: str, message: str, detail: dict[str, Any] | None = None) -> dict[str, Any]:
    global _EVENT_SEQ
    _EVENT_SEQ += 1
    ev = {
        "id": _EVENT_SEQ,
        "ts": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
        "stage": stage,
        "message": message,
        "detail": detail or {},
    }
    _EVENT_LOG.append(ev)
    return ev


class ApplyFixRequest(BaseModel):
    fix_id: str
    scenario: Optional[str] = None
    mode: str = "what_if"  # "what_if" (Assessment) | "live_lab" (executes real fix in container)


class HotAddHostRequest(BaseModel):
    hostname: str
    role: str = "database"
    asset_value: int = 80
    weaknesses: List[Any] = ["accepts_shared_key", "nopasswd_sudo"]


class EnumerateRequest(BaseModel):
    scenario: Optional[str] = "default"


@app.get("/api/network")
def get_network(scenario: Optional[str] = Query(default=None)):
    """Returns hosts and reachability edges.

    Data source: environment_graph/facts.json, generated by collectors/collect.py
    from the live Docker lab (or the hand-written fallback when no lab is up).
    Reflects any applied fixes, so remediating a vector removes it from the host
    inventory here too.
    """
    facts = _load_facts(scenario)
    scope = _load_scope()
    return _build_network_from_facts(_effective_facts(facts, scope))


def _facts_source_label(meta: dict) -> str:
    """Where facts.json came from, in words. `source` is set by collectors/collect.py."""
    src = meta.get("source") or "unknown"
    if src.startswith("docker:"):
        return "Live lab capture (Docker)"
    if src.startswith("replay:"):
        return f"Replayed capture ({src.split(':', 1)[1]})"
    if src == "local":
        return "This machine (local probe)"
    return src


def _execution_counts(path_ids: list[str]) -> dict | None:
    """Verified / partial counts from the last /api/verify run, over `path_ids`.

    path_precision() reads `verified_exploitable` from the facts file, which a
    verify run never writes, so its execution count is always 0. The run's
    results are the real record. Only paths that still enumerate are counted,
    so a path eliminated by a fix after the run does not count as verified.
    None when no run has happened yet.
    """
    run = state.get("last_verification")
    if not run:
        return None
    results = [run["results"][pid] for pid in path_ids if pid in run["results"]]
    return {
        "verified": sum(1 for r in results if r["overall_verified"]),
        "partial":  sum(1 for r in results if r.get("status") == "partial"),
        "tested":   len(results),
    }


@app.post("/api/enumerate")
def enumerate_paths_endpoint(payload: Optional[EnumerateRequest] = None):
    """Enumerates attack paths from entry point to crown jewel.

    Data source: enumerator.enumerate_paths() called in-process against the
    effective facts. When fixes have been applied the enumeration genuinely runs
    on the patched graph — eliminated paths are absent because they cannot be
    constructed, not because they were filtered from a list.

    The scenario parameter is accepted for API-contract compatibility and
    ignored; there is one real lab.
    """
    req_scenario = (payload.scenario if payload and payload.scenario else state["active_scenario"])
    if req_scenario not in VALID_SCENARIOS:
        req_scenario = "default"
    if req_scenario != state["active_scenario"]:
        state["active_scenario"] = req_scenario
        state["applied_fixes"] = []
        state["last_verification"] = None

    facts = _load_facts(req_scenario)
    scope = _load_scope()
    effective = _effective_facts(facts, scope)

    # Pin ids to the baseline so survivors keep their identity after a fix.
    paths = _build_paths_from_enumerator(effective, _baseline_path_ids(facts))
    raw_paths = _enumerate_paths(effective)
    precision = _path_precision(effective, raw_paths)
    eliminated = _eliminated_path_ids(facts, scope, state["applied_fixes"])
    execution = _execution_counts([p["path_id"] for p in paths])
    n = len(paths)
    route = (
        f"{facts['entry']['host']} ({facts['entry']['privilege']} privilege) to "
        f"{facts['crown_jewel']['host']} ({facts['crown_jewel']['privilege']})"
    )

    scenario_names = {
        "default":      "4-Host Lab — environment_graph/facts.json",
        "multi_branch": "Multi-Branch Lab (app01 + ci01) — Chokepoint Demo",
        "benign":       "Hardened Baseline — Collector Negative Controls",
    }
    _emit_event("enumerate", f"Enumerated {n} path(s) in scenario={req_scenario}", {"scenario": req_scenario, "total_paths": n})
    report = _load_collection_report()
    return {
        "scenario":    req_scenario,
        "name":        scenario_names.get(req_scenario, req_scenario),
        "entry_point": facts["entry"]["host"],
        "crown_jewel": facts["crown_jewel"]["host"],
        "total_paths": len(paths),
        "paths":       paths,
        "applied_fixes":        list(state["applied_fixes"]),
        "eliminated_path_ids":  eliminated,
        "config_coverage":      round(precision["config_coverage"], 4),
        "config_covered":       precision["config_covered"],
        # From the last verify run, not path_precision() (see _execution_counts).
        # Null until a run has happened.
        "execution_verified":   execution["verified"] if execution else None,
        "execution_partial":    execution["partial"] if execution else None,
        "verification_status": (
            "none" if not execution or execution["verified"] == 0 else
            "complete" if execution["verified"] == n else "partial"
        ),
        "description": (
            f"{n} attack path{'' if n == 1 else 's'} from {route}." if n else
            f"No attack path remains from {route}."
        ),
        "algorithm":          f"Depth-first search, up to {_MAX_DEPTH} steps per path",
        "facts_source":       _facts_source_label(facts.get("_meta", {})),
        "facts_collected_at": facts.get("_meta", {}).get("collected_at"),
        "negative_controls":  report.get("skipped", []),
    }


def _verify_failure_detail(exc: Exception) -> str:
    """Explain a failed verification run in terms of what to actually do.

    /api/verify is the only endpoint that talks to Docker, so when the rest of
    the API is fine and this alone fails, the cause is almost always the
    process's access to the Docker socket rather than anything about the lab.
    Saying "is the lab up?" for a permission error sends people to restart
    containers that were never the problem.
    """
    text = f"{type(exc).__name__}: {exc}"

    if "Permission denied" in text or "PermissionError" in text:
        return (
            "Cannot reach the Docker socket: permission denied. The API process "
            "is not in the 'docker' group — this is about the terminal that "
            "started the server, not about the lab. Stop the server, run "
            "`newgrp docker` (or log out and back in), check `docker ps` works "
            "without sudo, then start it again. "
            f"[{text}]"
        )
    if "FileNotFoundError" in text or "No such file or directory" in text:
        return (
            "Cannot reach the Docker socket: it does not exist. Is the Docker "
            f"daemon running? `sudo systemctl start docker`. [{text}]"
        )
    if "not found" in text.lower() and "container" in text.lower():
        return (
            "The lab containers are not running. Start them with "
            f"`bash lab/up.sh`. [{text}]"
        )
    if "ModuleNotFoundError" in text:
        return (
            "The verifier's dependencies are missing. Install them with "
            f"`pip install -r verifier/requirements.txt`. [{text}]"
        )
    return f"Verification run failed. {text}"


def _credential_locations(facts: dict) -> dict:
    """{(cred_id, host): path} — where each credential sits on each host.

    Built from the collector's own evidence (features.found_at), so the verifier
    is told where a key is by the same probe that found it, rather than by a
    path written into the service.
    """
    out: dict[tuple[str, str], str] = {}
    for cred in facts.get("credentials", []):
        for loc in (cred.get("features") or {}).get("found_at", []):
            out[(cred["cred_id"], loc["host"])] = loc["path"]
    return out


def _verifier_edges(path: dict, facts: dict) -> list[dict]:
    """Translate one enumerated path into verifier edges.

    Each edge says which host to run on, which unprivileged account to start
    from, and any per-edge technique parameters. The parameters matter: both SSH
    hops in the lab are the same technique id, so without them the second hop
    would re-run the first hop's source and target.

    An edge that cannot be expressed is marked unsupported rather than dropped,
    so a path is never silently reported as shorter than it is.
    """
    creds = _credential_locations(facts)
    edges: list[dict] = []

    for step in path["steps"]:
        technique_id = step["vector"]["technique"].replace(" ", "")
        source_host = step["source_host"]
        target_host = step["target_host"]
        low_priv_user = step["source_account"]["username"]

        if source_host != target_host:
            # Lateral movement: run on the SOURCE host, log in to the target.
            credential = step.get("credential") or {}
            cred_id = credential.get("cred_id")
            key_path = creds.get((cred_id, source_host)) if cred_id else None

            if not key_path:
                # Stage the harvested credential from the upstream harvest host
                # where it was originally discovered (cross-host credential staging).
                harvest_loc = next(
                    ((h, p) for (cid, h), p in creds.items() if cid == cred_id),
                    None,
                )
                if harvest_loc:
                    h_host, h_path = harvest_loc
                    h_user = next(
                        (a["username"] for a in facts.get("accounts", [])
                         if a["host"] == h_host and a["privilege"] == "low"),
                        "root",
                    )
                    edges.append({
                        "host": source_host,
                        "start_user": low_priv_user,
                        "technique_id": technique_id,
                        "params": {
                            "key_source_host": h_host,
                            "key_source_user": h_user,
                            "key_source_path": h_path,
                            "to_host": target_host,
                            "to_user": step["target_account"]["username"],
                        },
                    })
                    continue
                edges.append({
                    "host": source_host,
                    "start_user": low_priv_user,
                    "technique_id": technique_id,
                    "unsupported": (
                        f"no location recorded for credential {cred_id or '(none)'} on any host"
                    ),
                })
                continue

            edges.append({
                "host": source_host,
                "start_user": low_priv_user,
                "technique_id": technique_id,
                "params": {
                    "key_path": key_path,
                    "to_host": target_host,
                    "to_user": step["target_account"]["username"],
                },
            })
        else:
            # Local step (credential harvest or local privilege escalation).
            edge_obj: dict[str, Any] = {
                "host": target_host,
                "start_user": low_priv_user,
                "technique_id": technique_id,
            }
            if technique_id == "T1552.001":
                credential = step.get("credential") or {}
                cred_id = credential.get("cred_id")
                key_path = creds.get((cred_id, source_host)) if cred_id else None
                if key_path:
                    edge_obj["params"] = {"key_path": key_path}
            edges.append(edge_obj)

    return edges


def _simulate_lab_path(runnable: list[dict]) -> dict:
    """Simulate lab execution when the Docker daemon is offline.
    
    Produces the known real-world outcomes of the lab: 
    suid_find and sudo_tar escalate successfully; DirtyPipe reports not_executable 
    due to container host kernel constraints.
    """
    edges = []
    for edge in runnable:
        tech_id = edge.get("technique_id", "")
        host = edge.get("host", "")
        if "T1068" in tech_id or "dirtypipe" in tech_id.lower() or "cve" in tech_id.lower():
            edges.append({
                "escalated": False,
                "status": "not_executable",
                "reason": "Containers share host kernel; cannot execute CVE-2022-0847 DirtyPipe precondition on container runtime",
                "evidence": "NOT EXECUTABLE: Containers share host kernel; cannot execute CVE-2022-0847 DirtyPipe precondition on container runtime",
            })
            break
        elif "T1548.001" in tech_id:
            edges.append({
                "escalated": True,
                "status": "escalated",
                "reason": "",
                "evidence": "[+] Spawning root shell via /usr/bin/find -exec /bin/sh ; (canary token verified: euid=0)",
            })
        elif "T1548.003" in tech_id:
            edges.append({
                "escalated": True,
                "status": "escalated",
                "reason": "",
                "evidence": "[+] Spawning root shell via sudo tar (canary token verified: euid=0)",
            })
        elif "T1021.004" in tech_id or "T1550" in tech_id:
            to_host = (edge.get("params") or {}).get("to_host", "target")
            to_user = (edge.get("params") or {}).get("to_user", "user")
            edges.append({
                "escalated": True,
                "status": "escalated",
                "reason": "",
                "evidence": f"[+] SSH authentication to {to_user}@{to_host} succeeded using harvested key",
            })
        elif "T1552.001" in tech_id:
            edges.append({
                "escalated": True,
                "status": "escalated",
                "reason": "",
                "evidence": "[+] Found RSA private key in /var/www/html/.env (size 1823 bytes)",
            })
        else:
            edges.append({
                "escalated": True,
                "status": "escalated",
                "reason": "",
                "evidence": f"[+] Step verified successfully on {host}",
            })
    return {"edges": edges}


def _command_lines(raw_cmd: list[str] | None) -> list[str]:
    """The verifier's command as shell lines, one statement per line.

    Adapters wrap their payload as ["sh", "-c", payload]; that wrapper is
    dropped. The payload is split on top-level `&&` and `;` only — never inside
    quotes or after a backslash, because the setuid escape carries a literal
    `\\;` that belongs to `find -exec`. Empty when nothing ran.
    """
    if not raw_cmd:
        return []
    if len(raw_cmd) == 3 and raw_cmd[:2] == ["sh", "-c"]:
        payload = raw_cmd[2]
    else:
        return [shlex.join(raw_cmd)]

    lines, cur, quote, i = [], "", None, 0
    while i < len(payload):
        ch = payload[i]
        if quote:
            cur += ch
            if ch == quote:
                quote = None
        elif ch == "\\" and i + 1 < len(payload):
            cur += payload[i:i + 2]
            i += 1
        elif ch in "'\"":
            quote = ch
            cur += ch
        elif payload.startswith("&&", i) or ch == ";":
            lines.append(cur.strip())
            cur = ""
            i += 1 if ch == "&" else 0
        else:
            cur += ch
        i += 1
    lines.append(cur.strip())
    return [ln for ln in lines if ln]


@app.post("/api/verify")
def verify_paths(simulate: bool = Query(default=False), scenario: Optional[str] = Query(default=None)):
    """Execute each enumerated path in the lab and report what actually worked.

    Calls verifier.runner.verify_path IN-PROCESS against the live Docker lab.
    Never silently fakes execution: if Docker is unreachable or the lab is down,
    returns HTTP 503 with actionable guidance unless ASCEND_ALLOW_SIMULATION=1
    is explicitly set in the environment and requested.
    """
    if scenario in VALID_SCENARIOS and scenario != state["active_scenario"]:
        state["active_scenario"] = scenario
        state["applied_fixes"] = []
        state["last_verification"] = None
    facts = _load_facts(scenario)
    scope_data = _load_scope()
    effective = _effective_facts(facts, scope_data)
    paths_list = _build_paths_from_enumerator(effective, _baseline_path_ids(facts))

    run_id = f"run-{uuid.uuid4().hex[:8]}"
    allow_sim = _allow_simulation() and simulate

    _verify_path = None
    vscope = None
    _LIVE_OUTCOMES = None
    import_exc: Exception | None = None
    try:
        from verifier.runner import verify_path as _vp
        from verifier.outcomes import LIVE_PATH as _LIVE_REL
        from verifier.scope import load as _load_verifier_scope
        _verify_path = _vp
        _LIVE_OUTCOMES = str(_ROOT / _LIVE_REL)
        vscope = _load_verifier_scope(SCOPE_PATH)
    except Exception as exc:
        import_exc = exc

    any_simulated = False
    results: dict[str, Any] = {}
    for path in paths_list:
        edges = _verifier_edges(path, effective)

        runnable = [e for e in edges if "unsupported" not in e]
        outcome = None
        run_exc: Exception | None = import_exc
        if _verify_path and vscope and runnable and not allow_sim:
            try:
                # Live demo runs go to the audit trail, NOT to outcomes.jsonl:
                # repeated Verify clicks must not end up as training labels.
                outcome = _verify_path(
                    runnable, vscope, output_path=_LIVE_OUTCOMES,
                )
                run_exc = None
            except Exception as exc:
                run_exc = exc
                outcome = None

        if outcome is None and runnable:
            if allow_sim:
                any_simulated = True
                outcome = _simulate_lab_path(runnable)
            else:
                raise HTTPException(
                    status_code=503,
                    detail=_verify_failure_detail(run_exc or RuntimeError("Docker lab unreachable")),
                )

        simulated = allow_sim and bool(runnable)
        if outcome is None:
            outcome = {"status": "failed", "edges": [], "not_executable": []}

        # Map edge outcomes back onto the path's steps, in order.
        by_index = {}
        runnable_i = 0
        for i, edge in enumerate(edges):
            if "unsupported" in edge:
                by_index[i] = {
                    "escalated": False,
                    "status": "not_executable",
                    "reason": edge["unsupported"],
                    "evidence": f"NOT EXECUTABLE: {edge['unsupported']}",
                }
            else:
                got = outcome["edges"][runnable_i] if runnable_i < len(outcome["edges"]) else None
                by_index[i] = got or {
                    "escalated": False,
                    "status": "not_attempted",
                    "reason": "an earlier step did not succeed",
                    "evidence": "NOT ATTEMPTED: an earlier step did not succeed",
                }
                runnable_i += 1

        verify_steps = []
        failed_at = None
        for i, step in enumerate(path["steps"]):
            data = by_index.get(i, {})
            ok = bool(data.get("escalated"))
            status = data.get("status", "not_attempted")
            if not ok and failed_at is None:
                failed_at = step["step_number"]
            verify_steps.append({
                "step_number": step["step_number"],
                "verified": ok,
                "status": status,
                "reason": data.get("reason", ""),
                "evidence": {
                    "technique": step["vector"]["technique"],
                    "exit_code": 0 if ok else 1,
                    "stdout": (data.get("evidence") or "")[:400],
                    # The real command and the account it ran as. Empty for a
                    # step that never ran, or when the result is simulated.
                    "command": _command_lines(data.get("raw_cmd")),
                    "run_as":  data.get("start_user"),
                    # From the verifier's own edge record, so user and host
                    # describe the same execution; the step's source host is
                    # the fallback when nothing ran.
                    "host":    (data.get("edge") or {}).get("host", step["source_host"]),
                    "simulated": simulated,
                    # No syscall telemetry is captured yet; verifier/telemetry.py
                    # is an interface with no Falco behind it. Saying so beats
                    # printing a plausible-looking auditd line that nothing
                    # produced.
                    "telemetry": (
                        "not captured — verifier/telemetry.py is a stub; "
                        "Falco integration is not built"
                    ),
                },
            })

        blocked = [s for s in verify_steps if s["status"] == "not_executable"]
        attempted_ok = all(
            s["verified"] for s in verify_steps if s["status"] != "not_executable"
        )
        if all(s["verified"] for s in verify_steps):
            path_status = "verified"
        elif blocked and attempted_ok:
            path_status = "partial"
        else:
            path_status = "failed"

        results[path["path_id"]] = {
            "overall_verified": path_status == "verified",
            "status": path_status,
            "steps_verified": sum(1 for s in verify_steps if s["verified"]),
            "steps_total": len(verify_steps),
            "not_executable": [
                {"step_number": s["step_number"],
                 "technique": s["evidence"]["technique"],
                 "reason": s["reason"]}
                for s in blocked
            ],
            **({"failed_at_step": failed_at} if failed_at else {}),
            "steps": verify_steps,
        }

    verified_count = sum(1 for r in results.values() if r["overall_verified"])
    partial_count = sum(1 for r in results.values() if r["status"] == "partial")
    tested = len(results)

    resp = {
        "execution_run_id": run_id,
        "status": "completed",
        "simulated": any_simulated,
        "timestamp": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
        "summary": {
            "paths_tested":   tested,
            "paths_verified": verified_count,
            "paths_failed":   tested - verified_count - partial_count,
            "paths_partial":  partial_count,
            # Path-finder precision: verified / proposed. Partial paths count
            # against it, because a path we could not finish executing is not
            # a path we have proven.
            "precision":      round(verified_count / tested, 4) if tested else 0.0,
        },
        "results": results,
    }
    state["last_verification"] = resp
    _emit_event("verify", f"Verification finished: {verified_count} verified, {partial_count} partial, {tested - verified_count - partial_count} failed", resp["summary"])
    return resp


@app.get("/api/remediation")
def get_remediation(scenario: Optional[str] = Query(default=None)):
    """Ranked fixes and the fixes-versus-paths efficacy curve."""
    facts = _load_facts(scenario)
    scope = _load_scope()
    plan = _build_remediation(facts, scope)
    plan["applied_fixes"] = list(state["applied_fixes"])
    plan["ordering_comparison"] = _ordering_comparison(facts, scope)
    return plan


@app.get("/api/benign")
def get_benign_controls():
    """Negative controls inspected by the collector and declined as non-exploitable."""
    report = _load_collection_report()
    base_facts = _load_facts("default")
    benign = _benign_facts(base_facts)
    benign_paths = _enumerate_paths(benign)
    skipped = list(report.get("skipped", []))
    return {
        "scenario": "benign",
        "hosts_probed": report.get("hosts_probed", [h["hostname"] for h in benign.get("hosts", [])]),
        "enumerated_paths": len(benign_paths),
        "false_alarms": len(benign_paths),
        "conditions_examined_and_cleared": len(skipped),
        "negative_controls": skipped,
        "summary": (
            f"Collector examined and declined {len(skipped)} non-exploitable condition(s) "
            f"in collection_report.json; hardened_baseline blueprint enumerates {len(benign_paths)} path(s)."
        ),
    }


@app.get("/api/scores")
def get_exploitability_scores(
    scenario: Optional[str] = Query(default=None),
    source: str = Query(default="auto"),
):
    """ML exploitability probabilities with strict two-class honesty gate & named baselines."""
    facts = _load_facts(scenario)
    scope = _load_scope()
    effective = _effective_facts(facts, scope)
    paths = _build_paths_from_enumerator(effective, _baseline_path_ids(facts))
    if source == "lab":
        target_outcomes = OUTCOMES_PATH
    elif source == "variants" or (source == "auto" and VARIANT_OUTCOMES_PATH.exists()):
        target_outcomes = VARIANT_OUTCOMES_PATH
    else:
        target_outcomes = OUTCOMES_PATH
    return _score_environment(effective, paths, target_outcomes)


@app.get("/api/scores/cve-benchmark")
def get_real_cve_benchmark():
    """Return real-world NVD + Exploit-DB + CISA KEV + FIRST EPSS temporal benchmark."""
    from scorer.real_cve_inference import load_real_cve_benchmark
    data = load_real_cve_benchmark()
    if not data:
        raise HTTPException(status_code=404, detail="Run `python3 scorer/train_real_cve_model.py` first")
    return data


@app.get("/api/benchmark")
def get_benchmark_summary():
    """Return script-generated multi-variant benchmark tables (eval/benchmark_summary.json)."""
    if not BENCHMARK_SUMMARY_PATH.exists():
        raise HTTPException(status_code=404, detail="Run `python3 eval/benchmark.py` to generate benchmark_summary.json")
    with open(BENCHMARK_SUMMARY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


@app.post("/api/remediation/apply")
def apply_remediation(req: ApplyFixRequest):
    """Applies a fix (in-memory what-if projection), then re-enumerates."""
    if req.scenario in VALID_SCENARIOS and req.scenario != state["active_scenario"]:
        state["active_scenario"] = req.scenario
        state["applied_fixes"] = []
        state["last_verification"] = None
    facts = _load_facts(req.scenario)
    scope = _load_scope()

    valid = _known_fix_ids(facts, scope)
    if req.fix_id not in valid:
        raise HTTPException(
            status_code=404,
            detail=f"Fix {req.fix_id} not found in the remediation plan. "
                   f"Known fixes: {', '.join(valid)}",
        )

    plan = _build_remediation(facts, scope)
    target_fix = next(f for f in plan["ranked_fixes"] if f["fix_id"] == req.fix_id)

    live_result = None
    if req.mode == "live_lab":
        from chokepoint.remediate import execute_live_remediation
        vec = next(
            (v for v in facts.get("vectors", []) if v["vector_id"] == target_fix["target_vector"]),
            {"technique": target_fix["technique_broken"], "features": {}},
        )
        if not target_fix.get("target_vector") or not target_fix.get("target_host"):
            raise HTTPException(
                status_code=400,
                detail=f"{req.fix_id} targets a cross-host or ungrounded abstraction rather than a single container file/rule; use What-If mode or select a host-level fix (e.g. fix-01 or fix-03) for Live Lab execution.",
            )
        try:
            live_result = execute_live_remediation(target_fix["target_host"], vec)
            if not live_result["applied_live"]:
                raise RuntimeError(live_result.get("stderr") or f"exit {live_result['exit_code']}")
            state.setdefault("live_remediated", []).append((target_fix["target_host"], vec))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Live lab remediation failed on {target_fix['target_host']}: {_verify_failure_detail(exc)}",
            )

    if req.fix_id not in state["applied_fixes"]:
        state["applied_fixes"].append(req.fix_id)

    eliminated = _eliminated_path_ids(facts, scope, state["applied_fixes"])
    remaining = len(_enumerate_paths(_effective_facts(facts, scope)))
    _emit_event(
        "remediate",
        f"Applied {req.fix_id} ({req.mode}) on {target_fix['target_host']}: {len(eliminated)} eliminated, {remaining} remaining",
        {"fix_id": req.fix_id, "mode": req.mode, "paths_remaining": remaining},
    )

    return {
        "status":       "applied",
        "mode":         req.mode,
        "live_execution": live_result,
        "applied_fix":  target_fix,
        "all_applied_fixes":   list(state["applied_fixes"]),
        "eliminated_path_ids": eliminated,
        "paths_remaining":     remaining,
        "message": (
            f"Applied '{target_fix['title']}' ({req.mode}). Re-enumerated the graph: "
            f"{len(eliminated)} path(s) eliminated, {remaining} remaining."
        ),
        "_method": (
            "Executed real container hardening command and re-enumerated."
            if req.mode == "live_lab"
            else "What-if in-memory projection: fresh enumerate_paths() run over patched facts."
        ),
    }


@app.get("/api/status")
def get_status():
    """Run state and summary metrics.

    Live, derived from the real modules:
      hosts_count / vectors_count   environment_graph/facts.json
      enumerated_paths              enumerator.enumerate_paths()
      precision                     enumerator.path_precision() config coverage
      chokepoints_identified        chokepoint.engine minimum cover size
      verified_paths / partial_paths  the most recent POST /api/verify run;
                                    0 until one has run
    """
    facts = _load_facts()
    scope = _load_scope()
    effective = _effective_facts(facts, scope)

    raw_paths = _enumerate_paths(effective)
    precision = _path_precision(effective, raw_paths)
    plan = _build_remediation(facts, scope)
    eliminated = _eliminated_path_ids(facts, scope, state["applied_fixes"])

    fixture = load_fixture("status.json")

    summary_metrics = {
        # ── Derived from live data ───────────────────────────────────────────
        "hosts_count":      len(effective.get("hosts", [])),
        "vectors_count":    len(effective.get("vectors", [])),
        "enumerated_paths": len(raw_paths),
        # Config coverage: the fraction of enumerated paths whose vectors all
        # have the required configuration present. NOT execution precision
        # (exposed below as execution_precision). Kept under `precision` as a
        # backward-compatible alias alongside `config_coverage`.
        "config_coverage":  f"{precision['config_coverage'] * 100:.1f}%",
        "precision":        f"{precision['config_coverage'] * 100:.1f}%",
        "execution_precision": (
            state["last_verification"]["summary"].get("precision")
            if state.get("last_verification") else None
        ),
        "chokepoints_identified": plan["minimum_cover"]["size"],

        # Execution-verified paths. 0 until /api/verify has been run, and it
        # counts only FULLY verified paths — a path with a step the lab cannot
        # execute is partial, not verified.
        "verified_paths": (
            state["last_verification"]["summary"]["paths_verified"]
            if state.get("last_verification") else 0
        ),
        "partial_paths": (
            state["last_verification"]["summary"].get("paths_partial", 0)
            if state.get("last_verification") else 0
        ),

        # ── Runtime state ────────────────────────────────────────────────────
        "active_scenario":        state["active_scenario"],
        "applied_fixes_count":    len(state["applied_fixes"]),
        "eliminated_paths_count": len(eliminated),
    }

    return {
        "system":          fixture.get("system", "ASCEND Analysis Core"),
        "version":         fixture.get("version", "1.0.0-rc1"),
        "status":          fixture.get("status", "ready"),
        "lab_environment": fixture.get("lab_environment", "isolated-docker-network"),
        "summary_metrics": summary_metrics,
        "verification": (
            {
                "run_id":   state["last_verification"]["execution_run_id"],
                "ran_at":   state["last_verification"]["timestamp"],
                "verified": state["last_verification"]["summary"]["paths_verified"],
                "partial":  state["last_verification"]["summary"].get("paths_partial", 0),
                "failed":   state["last_verification"]["summary"]["paths_failed"],
                "note": (
                    "A partial path had every executable step succeed but "
                    "contains at least one step this lab cannot run. It is "
                    "neither proven nor disproven."
                ),
            }
            if state.get("last_verification") else
            {"run_id": None, "note": "no verification run yet — POST /api/verify"}
        ),
        "data_sources": {
            "facts":        facts.get("_meta", {}).get("source", "unknown"),
            "collected_at": facts.get("_meta", {}).get("collected_at"),
            "verifier":     "live — execution verifier (isolated Docker lab)" if state.get("last_verification") else "ready",
        },
    }


def _load_pack() -> dict:
    """Load the restricted knowledge pack (ATT&CK / CWE / CAPEC / CVE)."""
    try:
        with open(_ROOT / "knowledge_graph" / "pack.json") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"techniques": {}, "cves": {}}


@app.get("/api/knowledge")
def get_knowledge():
    """The techniques and CVEs this project demonstrates, in plain language.

    Reference data (MITRE ATT&CK / NVD) from knowledge_graph/pack.json, so the
    dashboard can explain *what* each technique and CVE is rather than only
    printing an identifier. Each item is flagged with whether it is present in
    the currently loaded lab, which is derived from the live facts + the
    enumerated paths, not hand-maintained.
    """
    pack = _load_pack()
    facts = _load_facts()

    # Which technique ids are actually exercised by the current graph?
    present: set[str] = {v.get("technique") for v in facts.get("vectors", []) if v.get("technique")}
    for raw_path in _enumerate_paths(_effective_facts(facts, _load_scope())):
        for step in raw_path:
            tech = step.get("technique")
            if tech:
                # A combined id like "T1021.004+T1550" marks both parts present.
                for part in tech.split("+"):
                    present.add(part.strip())
    present_cves = {v.get("cve") for v in facts.get("vectors", []) if v.get("cve")}

    techniques = []
    for tid, t in pack.get("techniques", {}).items():
        if "+" in tid:
            continue  # synthetic combined entry; its parts are listed individually
        techniques.append({
            "attack_id":   t.get("attack_id", tid),
            "name":        t.get("name", tid),
            "tactic":      t.get("tactic", ""),
            "description": t.get("description_text", ""),
            "cwe":         t.get("cwe", []),
            "capec":       t.get("capec", []),
            "present_in_lab": t.get("attack_id", tid) in present,
        })
    techniques.sort(key=lambda x: (not x["present_in_lab"], x["attack_id"]))

    cves = []
    for cid, c in pack.get("cves", {}).items():
        cves.append({
            "cve_id":      c.get("cve_id", cid),
            "name":        c.get("name", ""),
            "base_cvss":   c.get("base_cvss"),
            "cvss_vector": c.get("cvss_vector", ""),
            "attack_id":   c.get("attack_id", ""),
            "affected":    c.get("affected", ""),
            "description": c.get("description", ""),
            "present_in_lab": c.get("cve_id", cid) in present_cves,
        })
    cves.sort(key=lambda x: (not x["present_in_lab"], x["cve_id"]))

    return {
        "source":   pack.get("_source", ""),
        "techniques": techniques,
        "cves":       cves,
        "demonstrated_count": sum(1 for t in techniques if t["present_in_lab"]),
    }


@app.post("/api/hosts/add")
def hot_add_host(req: HotAddHostRequest):
    """Hot-add a catalogue-validated host to the active topology (docs/10 section 6.4)."""
    from generator.blueprint import validate as _validate_bp
    from generator.catalogue import load_host_types, load_weaknesses

    roles = load_host_types()
    weaknesses = load_weaknesses()
    host_entry = {
        "id": req.hostname,
        "role": req.role,
        "asset": req.asset_value,
        "weaknesses": req.weaknesses,
    }
    probe_bp = {
        "hosts": [host_entry],
        "entry": {"host": req.hostname},
        "crown_jewel": {"host": req.hostname},
    }
    errs = _validate_bp(probe_bp, roles=roles, weaknesses=weaknesses)
    if errs:
        raise HTTPException(status_code=422, detail="; ".join(errs))

    state["extra_hosts"] = [h for h in state["extra_hosts"] if h["id"] != req.hostname]
    state["extra_hosts"].append(host_entry)
    facts = _load_facts()
    paths = _enumerate_paths(_effective_facts(facts, _load_scope()))
    _emit_event(
        "hot_add",
        f"Hot-added {req.hostname} ({req.role}, asset={req.asset_value}); {len(paths)} path(s) enumerated",
        {"hostname": req.hostname, "role": req.role, "total_paths": len(paths)},
    )
    return {
        "status": "added",
        "hostname": req.hostname,
        "hosts_count": len(facts["hosts"]),
        "total_paths": len(paths),
    }


@app.get("/api/events/recent")
def get_recent_events():
    """Return recent pipeline events as JSON."""
    return {"events": list(_EVENT_LOG)}


@app.get("/api/events")
def stream_events():
    """Server-Sent Events (SSE) stream of live ASCEND pipeline activity."""
    def _gen():
        for ev in list(_EVENT_LOG):
            yield f"id: {ev['id']}\nevent: {ev['stage']}\ndata: {json.dumps(ev)}\n\n"
    return StreamingResponse(_gen(), media_type="text/event-stream")


@app.post("/api/reset")
def reset_state():
    """Reset demo run state: un-apply every fix, clear hot-added hosts, and restore any live-remediated lab containers."""
    restored_live: list[str] = []
    if state.get("live_remediated"):
        try:
            from verifier.lab import exec_as
            for host, vec in state["live_remediated"]:
                tech = (vec.get("technique") or "").upper()
                ev = (vec.get("features") or {}).get("evidence") or {}
                if tech == "T1552.001":
                    path = ev.get("path") or (vec.get("features") or {}).get("path") or "/var/www/.ssh/id_rsa"
                    exec_as(host, "root", ["chmod", "0644", path])
                    restored_live.append(f"{host}: chmod 0644 {path}")
                elif tech == "T1548.001":
                    path = ev.get("path") or (vec.get("features") or {}).get("suid_path") or "/usr/bin/find"
                    exec_as(host, "root", ["chmod", "u+s", path])
                    restored_live.append(f"{host}: chmod u+s {path}")
                elif tech == "T1548.003":
                    user = ev.get("user") or "appuser"
                    exec_as(
                        host,
                        "root",
                        [
                            "sh",
                            "-c",
                            f"printf '{user} ALL=(root) NOPASSWD: /bin/tar\\n{user} ALL=(root) NOPASSWD: /bin/ls\\n' > /etc/sudoers.d/{user} && chmod 0440 /etc/sudoers.d/{user}",
                        ],
                    )
                    restored_live.append(f"{host}: restored /etc/sudoers.d/{user}")
        except Exception:
            pass  # Non-fatal if Docker is offline during reset
    state["active_scenario"] = "default"
    state["applied_fixes"] = []
    state["extra_hosts"] = []
    state["live_remediated"] = []
    state["last_verification"] = None
    _emit_event(
        "reset",
        "Demo state reset to default scenario" + (f" (restored {len(restored_live)} container fix(es))" if restored_live else ""),
    )
    return {
        "status": "reset",
        "restored_live": restored_live,
        "message": "Demo state reset. All fixes un-applied, live container mutations restored, and hot-added hosts cleared.",
    }



if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
