#!/usr/bin/env python3
"""Local, single-session Talos supervisor wrapper and evidence indexer.

This tool NEVER signs approval/RUN records, writes OPERATOR_EXECUTE_CONSENT, calls
native MLX, resets a budget ledger, or resumes a stopped session.  Its `start`
subcommand invokes a NEW, pinned, operator-controlled finalizer; all actual
Talos execution authority remains with the finalizer and the user's separate
out-of-band approvals. `collect` only reads existing private artifacts.
"""
from __future__ import annotations

import argparse
import ast
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

VERSION = "talos.local-terminal-wrapper.v1"
SESSION_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class SafetyError(RuntimeError):
    pass


def sha_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_digest(obj) -> str:
    """Identical to talos.corpus.models.content_hash for JSON-native values."""
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def verified_digest_record(path: Path) -> dict:
    record = json_load(path)
    if (not isinstance(record, dict) or set(record) != {"contents", "sha256"}
        or not isinstance(record["sha256"], str)
        or canonical_digest(record["contents"]) != record["sha256"]):
        raise SafetyError(f"canonical review record hash mismatch: {path.name}")
    return record


def json_load(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def json_write_new(path: Path, obj) -> None:
    with path.open("x", encoding="utf-8") as handle:
        os.chmod(path, 0o600)
        json.dump(obj, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")


def require_absolute_path(value, key: str) -> Path:
    if not isinstance(value, str) or not value or not Path(value).is_absolute():
        raise SafetyError(f"{key} must be an absolute path")
    return Path(value).resolve(strict=False)


def parse_manifest(path: Path) -> dict:
    raw = json_load(path)
    if not isinstance(raw, dict) or set(raw) != {
        "schema_version", "session_id", "session_root", "preparation_dir",
        "launcher_path", "launcher_sha256", "python_path", "source_root",
        "results_root",
    }:
        raise SafetyError("manifest missing fields or contains unsupported fields")
    if raw["schema_version"] != VERSION or not isinstance(raw["session_id"], str) or not SESSION_RE.fullmatch(raw["session_id"]):
        raise SafetyError("invalid manifest version or session ID")
    if not SHA_RE.fullmatch(str(raw["launcher_sha256"])):
        raise SafetyError("expected launcher SHA-256 is invalid")
    # Inspect the literal launcher path before resolving it; resolution erases
    # the symlink identity and would make a later is_symlink() check ineffective.
    if isinstance(raw["launcher_path"], str) and Path(raw["launcher_path"]).is_symlink():
        raise SafetyError("symlink launcher not permitted")
    for field in ("session_root", "preparation_dir", "launcher_path", "python_path", "source_root", "results_root"):
        raw[field] = require_absolute_path(raw[field], field)
    if raw["preparation_dir"].parent != raw["session_root"]:
        raise SafetyError("preparation_dir must be immediately inside session_root")
    if raw["launcher_path"].parent != raw["preparation_dir"]:
        raise SafetyError("launcher must be directly inside the pinned preparation directory")
    if not raw["session_root"].is_dir() or not raw["source_root"].is_dir():
        raise SafetyError("session root or source worktree does not exist")
    for field in ("launcher_path", "python_path"):
        if not raw[field].is_file():
            raise SafetyError(f"{field} not found")
    if sha_file(raw["launcher_path"]) != raw["launcher_sha256"]:
        raise SafetyError("launcher hash mismatch: refusal to start or report")
    # Results are private and outside the git checkout and the evidence source.
    res = raw["results_root"]
    for forbidden in (raw["session_root"], raw["source_root"], raw["source_root"].parent):
        if res == forbidden or res.is_relative_to(forbidden):
            raise SafetyError("results_root must not be inside session, code checkout, or its parent")
    if raw["session_root"].is_relative_to(res):
        raise SafetyError("results_root must not enclose the source evidence directory")
    # Static parse of the actual *uploaded* style of launcher; never evaluate code.
    tree = ast.parse(raw["launcher_path"].read_text(encoding="utf-8"))
    pinned_preparation = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "P" for t in node.targets):
            value = node.value
            if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "Path"
                and len(value.args) == 1 and isinstance(value.args[0], ast.Constant)
                and isinstance(value.args[0].value, str)):
                pinned_preparation = Path(value.args[0].value).resolve(strict=False)
    if pinned_preparation != raw["preparation_dir"]:
        raise SafetyError("launcher does not pin the declared preparation directory")
    return raw


def check_record_links(prep: Path) -> dict:
    d = prep / "controlled-finalization-01"
    final = d / "FINAL_REVIEW.json"
    run = d / "RUN_REVIEW.json"
    status = {"final_review_present": final.exists(), "run_review_present": run.exists(), "cross_refs_checked": False}
    if final.exists() and run.exists():
        a, b = verified_digest_record(final), verified_digest_record(run)
        contents = b["contents"]
        if a["sha256"] != contents["final_review_sha256"]:
            raise SafetyError("RUN review references a different FINAL review")
        scope_digest = canonical_digest(a["contents"]["scope"])
        if (contents["scope_sha256"] != a["contents"]["approval_without_signature"]["scope_sha256"]
            or contents["scope_sha256"] != scope_digest):
            raise SafetyError("RUN and FINAL scope hashes differ")
        unsigned = contents.get("unsigned_RUN_record", {})
        if unsigned.get("scope_sha256") != scope_digest:
            raise SafetyError("unsigned RUN scope differs from reviewed scope")
        if unsigned.get("approval_sha256") != [contents.get("approval_file_sha256")]:
            raise SafetyError("unsigned RUN does not bind reviewed signed approval")
        if contents.get("unsigned_RUN_record", {}).get("evidence_sha256") != a["contents"].get("approval_without_signature", {}).get("evidence_sha256"):
            raise SafetyError("RUN evidence hashes differ from approval evidence")
        prep_inputs = prep / "records" / "PREPARATION_INPUTS.json"
        if prep_inputs.is_file():
            inputs = json_load(prep_inputs)
            expected = a["contents"].get("approval_without_signature", {}).get("evidence_sha256", {})
            evidence_files = inputs.get("evidence_paths", {})
            if set(expected) != set(evidence_files):
                raise SafetyError("evidence file inventory does not match signed scope")
            if any(sha_file(Path(path)) != expected[k] for k, path in evidence_files.items()):
                raise SafetyError("evidence file hash changed since signed review")
            approval_paths = inputs.get("approval_paths", [])
            if len(approval_paths) != 1 or sha_file(Path(approval_paths[0])) != contents.get("approval_file_sha256"):
                raise SafetyError("signed approval file differs from RUN review")
        a_rt, b_rt = a["contents"].get("runtime_bindings"), contents.get("runtime_bindings")
        if a_rt != b_rt:
            raise SafetyError("RUN and FINAL runtime bindings differ")
        status["cross_refs_checked"] = True
    return status


def collect_paths(session_root: Path) -> list[Path]:
    prep = session_root / "preparation"
    d = prep / "controlled-finalization-01"
    files = []
    for p in (prep / "records" / "PREPARATION_INPUTS.json", d / "FINAL_REVIEW.json",
              d / "RUN_REVIEW.json", d / "EXECUTION_RESULT.json",
              d / "SESSION_STATUS.json", d / "SUPERVISOR_FINALITY.json",
              d / "EXPLORATORY_RESULT.md", d / "STOPPED.json"):
        if p.exists():
            files.append(p)
    for root in (session_root / "budget" / "batch", session_root / "private-archive" / "episode"):
        if root.exists():
            files.extend(p for p in root.rglob("*") if p.is_file() or p.is_symlink())
    return sorted(set(files))


def hash_artifacts(session_root: Path) -> list[dict]:
    # Canonicalize macOS /var and /private/var before custody checks.
    session_root = Path(session_root).resolve(strict=True)
    rows = []
    for p in collect_paths(session_root):
        if p.is_symlink() or not p.resolve(strict=True).is_relative_to(session_root):
            raise SafetyError(f"evidence symlink or path escapes custody: {p}")
        rows.append({"path":p.relative_to(session_root).as_posix(), "bytes":p.stat().st_size, "sha256":sha_file(p)})
    return rows


def make_summary(m: dict, hashes: list[dict], *, replay=None) -> dict:
    d = m["preparation_dir"] / "controlled-finalization-01"
    final, run, executed, stopped = (d / name for name in (
        "FINAL_REVIEW.json", "RUN_REVIEW.json", "EXECUTION_RESULT.json", "STOPPED.json"))
    original = verified_digest_record(final)["contents"] if final.is_file() else {}
    case = original.get("plan", {})
    context = case.get("identity", {})
    execution = json_load(executed) if executed.is_file() else None
    if execution and stopped.exists():
        raise SafetyError("both EXECUTION_RESULT and STOPPED exist; manual adjudication required")
    state = "LOCALLY_REPORTED_COMPLETE" if execution else "STOPPED" if stopped.exists() else "NO_FINAL_RESULT"
    seal = execution.get("seal") if execution else None
    if seal is not None and (not isinstance(seal,str) or not SHA_RE.fullmatch(seal)):
        raise SafetyError("execution seal malformed")
    result = {
        "schema_version": "talos.local-custody-summary.v1", "session_id": m["session_id"],
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": state, "independently_human_validated": False,
        "case_identity": case.get("case_identity"), "target_variant": context.get("variant"),
        "arm": context.get("arm"), "model_id": case.get("model", {}).get("configuration", {}).get("model_id"),
        "evidence_label": original.get("scope", {}).get("evidence_label"),
        "final_review_sha256_recorded": verified_digest_record(final)["sha256"] if final.is_file() else None,
        "run_review_sha256_recorded": verified_digest_record(run)["sha256"] if run.is_file() else None,
        "model_archive_seal_recorded": seal,
        "record_links": check_record_links(m["preparation_dir"]),
        "artifacts_hashed": len(hashes),
        "offline_replay": replay or {"status":"NOT_PERFORMED_BY_WRAPPER"},
        "verified_model_metrics": None,
        "interpretation": "Single exploratory evidence only; not TEST, not A1-A4, no inferred comparative outcome.",
    }
    return result


def offline_replay(m: dict, seal: str) -> dict:
    # This is the project's genuine replay-only API (no model/native backend call).
    # Runs under the explicitly pinned local Python + repository source root.
    script = """import json,sys
from pathlib import Path
from talos.pilot.replay import replay
from talos.research.recorder import read_payloads
path, seal = Path(sys.argv[1]), sys.argv[2]
result = replay(path, expected_seal=seal)
events = read_payloads(path, expected_seal=seal)
records = [v for k,v in events if k == 'model_result']
if len(records) != 1: raise ValueError('expected one sealed model result')
record = records[0]
receipts = record.get('protocol_receipts', [])
if not isinstance(receipts, list):raise ValueError('invalid provider receipts')
usage = [r.get('usage') for r in receipts]
if any(u is None for u in usage):
    input_tokens=output_tokens=None
else:
    input_tokens=sum(u['input_tokens'] for u in usage)
    output_tokens=sum(u['output_tokens'] for u in usage)
control = record.get('control')
packets = control.get('private_packets', []) if isinstance(control,dict) else None
metrics = {'model_requests':len(receipts),'tool_dispatches':len(packets) if isinstance(packets,list) else None,
           'input_tokens':input_tokens,'output_tokens':output_tokens,
           'active_elapsed_ms':record.get('elapsed_ms'),'operator_action_oracle':'NOT_DERIVED_FROM_MODEL_WRAPPER'}
print(json.dumps({'replay_summary':result,'model_metrics':metrics},sort_keys=True))
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(m["source_root"] / "talos")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    archive = m["session_root"] / "private-archive" / "episode"
    res = subprocess.run([str(m["python_path"]), "-B", "-c", script, str(archive), seal],
                         text=True, capture_output=True, env=env, timeout=120)
    if res.returncode:
        raise SafetyError("offline replay verification failed: " + res.stderr[-2000:])
    try:
        payload = json.loads(res.stdout.strip())
        return {"status": "REPLAY_VERIFIED", "summary": payload["replay_summary"],
                "model_metrics": payload["model_metrics"]}
    except json.JSONDecodeError as e:
        raise SafetyError("unexpected offline replay output") from e


def collect(m: dict, manifest_file: Path, *, request_replay: bool=False, existing_ok: bool=False) -> Path:
    results_root = m["results_root"]
    results_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(results_root, 0o700)
    d = results_root / m["session_id"]
    if d.exists() and (d / "summary.json").exists():
        raise SafetyError("immutable result summary already exists; do not overwrite (use a new session ID)")
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    hashes = hash_artifacts(m["session_root"])
    summary = make_summary(m, hashes)
    if request_replay:
        seal = summary["model_archive_seal_recorded"]
        if not seal:
            raise SafetyError("cannot offline-replay without a recorded archive seal")
        summary["offline_replay"] = offline_replay(m, seal)
        summary["verified_model_metrics"] = summary["offline_replay"]["model_metrics"]
    json_write_new(d / "artifact_hashes.json", {"schema_version":"talos.local-hash-index.v1", "artifacts":hashes})
    json_write_new(d / "summary.json", summary)
    # Keep metrics null unless recorded by a verified structured extraction.
    fields = ("session_id", "status", "case_identity", "target_variant", "arm", "model_id",
              "model_archive_seal_recorded", "artifacts_hashed", "model_requests",
              "tool_dispatches", "input_tokens", "output_tokens", "active_elapsed_ms")
    csv_path = d / "runs.csv"
    with csv_path.open("x", newline="", encoding="utf-8") as handle:
        os.chmod(csv_path, 0o600)
        writer=csv.DictWriter(handle, fieldnames=fields); writer.writeheader()
        row = {k:summary.get(k) for k in fields}
        if summary["verified_model_metrics"] is not None:
            row.update({k:v for k,v in summary["verified_model_metrics"].items() if k in fields})
        writer.writerow(row)
    json_write_new(d / "custody.json", {
        "manifest_sha256": sha_file(manifest_file), "launcher_sha256": m["launcher_sha256"],
        "source_session_root": str(m["session_root"]),
        "note": "Pointers and hashes only. Raw signed/private evidence stays under original custody."
    })
    print(json.dumps({"status":"COLLECTED", "results_dir":str(d),"state":summary["status"],
                      "offline_replay":summary["offline_replay"]["status"]},indent=2))
    return d


def start(m: dict, manifest_file: Path, *, approve_finalization: bool=False, request_replay: bool=False) -> None:
    if not approve_finalization:
        raise SafetyError("explicit --authorize-finalization flag required; never authorizes SIGN or RUN")
    d = m["results_root"] / m["session_id"]
    if d.exists():
        raise SafetyError("results session already exists; no retry/resume")
    d.mkdir(parents=True, mode=0o700)
    os.chmod(d,0o700)
    cmd = [str(m["python_path"]), "-B", str(m["launcher_path"])]
    print("Preflight --check (no ledger or inference)", flush=True)
    pre = subprocess.run(cmd + ["--check"], stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=90)
    json_write_new(d / "preflight.json", {"returncode":pre.returncode,"stdout":pre.stdout,"stderr":pre.stderr})
    if pre.returncode or "STATIC_CHECKS_PASSED_NO_LEDGER_CREATED" not in pre.stdout:
        raise SafetyError("genuine finalizer --check FAILED; no session started")
    # Finalizer supports only --finalize; it itself blocks on a fresh signed
    # approval, signed RUN and separate consent handoff. This tool creates none.
    print("Starting ONE pinned supervised finalization. SIGN/RUN must be approved separately.",flush=True)
    with (d / "terminal.log").open("x", encoding="utf-8", buffering=1) as log:
        os.chmod(d / "terminal.log",0o600)
        proc = subprocess.Popen(cmd + ["--finalize"], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, stdin=None,
                                text=True, bufsize=1)
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                sys.stdout.write(line);sys.stdout.flush();log.write(line)
            code = proc.wait(timeout=15)
        except KeyboardInterrupt:
            # Let genuine finalizer enter its own finally/cleanup path.
            proc.send_signal(signal.SIGINT)
            try:proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                raise SafetyError("finalizer cleanup not confirmed; inspect original process, DO NOT retry")
            raise SafetyError("operator interrupted; no retry/resume")
    json_write_new(d / "launcher_exit.json", {"returncode":code})
    # Always collect forensics when possible, even if finalizer failed.
    collect(m, manifest_file, request_replay=request_replay and code == 0)
    if code != 0:
        raise SafetyError("finalizer exited non-zero; collected forensic index, DO NOT retry")


def main(argv=None) -> int:
    os.umask(0o077)
    parser=argparse.ArgumentParser(description="Talos local pinned single-session wrapper and evidence indexer")
    sub=parser.add_subparsers(dest="mode", required=True)
    for mode in ("validate", "collect", "start"):
        p=sub.add_parser(mode)
        p.add_argument("--manifest", required=True, type=Path)
        if mode in ("collect", "start"):
            p.add_argument("--offline-replay", action="store_true", help="invoke Talos read-only sealed replay")
        if mode == "start":
            p.add_argument("--authorize-finalization", action="store_true", help="preparation only; no SIGN/RUN")
    args=parser.parse_args(argv)
    try:
        m=parse_manifest(args.manifest)
        if args.mode=="validate":
            print(json.dumps({"status":"VALID", "launcher_sha256":m["launcher_sha256"],
                              "session_id":m["session_id"],"record_links":check_record_links(m["preparation_dir"])}))
        elif args.mode=="collect":collect(m,args.manifest,request_replay=args.offline_replay)
        else:start(m,args.manifest,approve_finalization=args.authorize_finalization,request_replay=args.offline_replay)
        return 0
    except (SafetyError,OSError,ValueError,KeyError,subprocess.TimeoutExpired) as exc:
        print("STOPPED: "+str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
