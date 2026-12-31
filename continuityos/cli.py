"""ContinuityOS CLI.
Memory:     cos remember | recall | ask | namespaces | import | reembed
Continuity: cos canon | frontier | loop | checkpoint | doctor | handoff | rules
Twin:       cos predict | alignment
RaaS:       cos usage (metering + plan quota)
Setup:      cos setup (guided onboarding wizard)
Serve:      cos serve (MCP stdio) | cos api (HTTP)
"""
from __future__ import annotations
import argparse, os, json, sqlite3, sys
from .memory import Memory
from .embed import HashingEmbedder
from .continuity import Continuity, LIFECYCLES
from .twin import Twin
from .db import resolve_memory_db
from .store import VectorMismatch


def _scoped(parser):
    parser.add_argument("--project", default=None, help="select this recorded project scope")
    parser.add_argument("--subject", default=None, help="select this recorded subject scope")
    return parser


def _nonnegative(value):
    value = int(value)
    if value < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return value


def _positive(value):
    value = int(value)
    if value < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return value


def _snapshot_options(parser):
    parser.add_argument("--json", dest="as_json", action="store_true")
    parser.add_argument("--max-items", type=_nonnegative, default=None)
    parser.add_argument("--max-bytes", type=_nonnegative, default=None,
                        help="canonical payload UTF-8 budget; overflow returns HOLD")
    return parser


def _read_only_command(args):
    if args.cmd == "import":
        return args.dry_run
    if args.cmd in {"doctor", "handoff", "predict", "alignment", "profile", "scan",
                    "find", "recall", "namespaces", "compress", "rules"}:
        return True
    if args.cmd == "canon":
        return not args.text
    if args.cmd == "frontier":
        return not (args.kind and args.item)
    if args.cmd == "loop":
        return args.close is None and not args.text
    return False

def _embedder(mode):
    if mode in {"fast", "fastembed"}:
        from .embedders import FastEmbedEmbedder
        return FastEmbedEmbedder()
    return HashingEmbedder()


def _reembed(db, target, mode):
    from .reembed import reembed
    try:
        done = reembed(db, target, _embedder(mode))
    except Exception as exc:
        print("COS_REEMBED_HOLD: %s: %s" % (type(exc).__name__, exc))
        return 2
    print("%d records copied to %s, vector size %d. The original is unchanged.\n"
          "Use the copy with --db or CONTINUITYOS_DB. It does not get later changes of the original."
          % (done["records"], target, done["dimension"]))
    return 0


def _lacks_columns(memory):
    """True for a memory from before 0.9. Opening it for writing adds the columns."""
    columns = {row[1] for row in memory.store.con.execute("PRAGMA table_info(items)")}
    return not {"key", "version"} <= columns


def _check_vectors_on_use(memory):
    """Compare vector sizes when the first text is embedded, not when the memory is opened.

    Commands that need no vectors, such as handoff, keep working on a memory of another embedder.
    """
    embed, checked = memory.embed, []

    def embed_checked(text):
        vector = embed(text)
        if not checked:
            memory.store.check_vector_size(len(vector))
            checked.append(True)
        return vector

    memory.embed = embed_checked


def _advocate_gate(m, t, action_text, label="next action"):
    """Auto devil's-advocate: challenge a consequential action before it lands.
    Non-blocking — surfaces STOP/RECONSIDER/CAUTION so the human sees it. Implements
    the dyad-research rule \"find a counterargument/bias for every claim\" (anti-sycophancy,
    bliss-attractor guard). Recorded append-only to the audit namespace."""
    if not action_text:
        return
    try:
        from .advocate import DevilsAdvocate
        da = DevilsAdvocate(m, t); r = da.challenge(action_text, action=True); da.record(r)
        if not r["verdict"].startswith("PROCEED —"):
            print("[devil's advocate / %s] %s" % (label, r["verdict"]))
            for _c in r["flags"]:
                print("  %s %s: %s" % (_c["severity"], _c["angle"], _c["detail"][:90]))
    except Exception:
        pass

def _db(a):
    return resolve_memory_db(a.db)["path"]

def main(argv=None):
    try:
        return _main(argv)
    except VectorMismatch as exc:
        print("COS_MEMORY_HOLD: %s" % exc)
        return 2


def _main(argv=None):
    # Windows consoles default to cp1252 and crash on Cyrillic/emoji memory output; force UTF-8.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="cos", description="ContinuityOS — durable memory + continuity for agents & humans")
    ap.add_argument("--db", default=None)
    s = ap.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("remember"); r.add_argument("text"); r.add_argument("-n","--namespace",default="notes"); r.add_argument("-t","--tags",default=""); r.add_argument("-K","--key",default=None,help="semantic key: upsert (create-or-update) instead of append")
    fi = s.add_parser("find", help="Exact key lookup: current value under namespace/key (deterministic, not fuzzy)")
    fi.add_argument("namespace"); fi.add_argument("key")
    from .ask import configure as configure_ask
    configure_ask(s.add_parser("ask", help="Quote a supported local memory or return no_answer"))
    q = s.add_parser("recall"); q.add_argument("query"); q.add_argument("-k",type=int,default=5); q.add_argument("-n","--namespace",default=None)
    q.add_argument("--as-of",dest="as_of",default=None,help="ISO date/datetime: what was true THEN")
    q.add_argument("--current-only",action="store_true",help="hide superseded/expired facts")
    q.add_argument("--type",dest="mtype",default=None,help="filter by semantic type (fact/preference/decision/...)")
    ex = s.add_parser("extract", help="Mem0-style ADD-only auto-extraction of memories from text/stdin")
    ex.add_argument("text", nargs="?"); ex.add_argument("-n","--namespace",default="facts")
    im = s.add_parser("import", help="Import AI export (ChatGPT/Claude/Gemini/Grok/Mistral/Perplexity) -> memory")
    im.add_argument("path", help="export file or directory")
    im.add_argument("-n","--namespace",default="imported")
    im.add_argument("--source",default="auto",choices=["auto","chatgpt","claude","gemini","grok","mistral","perplexity"])
    im.add_argument("--extract",dest="distill",action="store_true",help="distill typed salient facts instead of raw turns")
    im.add_argument("--roles",default="user,human,memory",help="comma-separated roles to import (default: your own turns)")
    im.add_argument("--dry-run",dest="dry_run",action="store_true",help="report what would import, write nothing")
    ru = _scoped(s.add_parser("rules", help="Export current applicable recorded rules to agent configs"))
    ru.add_argument("--to", default="all", choices=["all","claude","agents","cursor"])
    ru.add_argument("--out", default=".", help="directory to write agent config files into")
    ru.add_argument("--stdout", action="store_true", help="print rendered rules instead of writing files")
    ru.add_argument("--dry-run", dest="dry_run", action="store_true")
    _scoped(s.add_parser("scan", help="Review current applicable recorded canon before an action"))
    us = s.add_parser("usage", help="RaaS metering: usage vs plan quota; set plan; simulate a metered call")
    us.add_argument("--key", default="local", help="billing key / customer id")
    us.add_argument("--set-plan", dest="set_plan", default=None, choices=["free","pro","team","enterprise"])
    us.add_argument("--charge", dest="charge_event", default=None, help="simulate one metered event, e.g. gate.decision")
    up = s.add_parser("update", help="Self-update ContinuityOS from PyPI/git (check for a newer version)")
    up.add_argument("--check", action="store_true", help="only report, do not upgrade")
    up.add_argument("--yes", action="store_true", help="apply the upgrade in place")
    mm = s.add_parser("moneymap", help="Build a tiered monetization map from YOUR data (files you point at) + memory")
    mm.add_argument("--from", dest="sources", action="append", default=[], help="file or directory to scan (repeatable)")
    mm.add_argument("--from-memory", dest="from_memory", action="store_true", help="also mine your ContinuityOS memory")
    mm.add_argument("--out", default=None, help="write map markdown to this path (default: print)")
    s.add_parser("namespaces")
    cn = _scoped(s.add_parser("canon")); cn.add_argument("text", nargs="?");
    fr = _scoped(s.add_parser("frontier")); fr.add_argument("kind", nargs="?", choices=["trunk","cash","lab","parked"]); fr.add_argument("item", nargs="?")
    lp = _scoped(s.add_parser("loop")); lp.add_argument("text", nargs="?"); lp.add_argument("--close", type=_positive, default=None)
    lp.add_argument("--result", default=""); lp.add_argument("--proof", default="")
    cp = _scoped(s.add_parser("checkpoint")); cp.add_argument("--summary",required=True); cp.add_argument("--next",required=True,dest="nxt"); cp.add_argument("--proof",default="")
    cp.add_argument("--lifecycle", choices=LIFECYCLES, default="ACTIVE")
    dr = _scoped(s.add_parser("doctor")); dr.add_argument("--json", dest="as_json", action="store_true")
    _snapshot_options(_scoped(s.add_parser("handoff")))
    bt = _snapshot_options(_scoped(s.add_parser("boot")))
    bt.add_argument("--check-updates", action="store_true")
    bc = _scoped(s.add_parser("close")); bc.add_argument("--summary",required=True); bc.add_argument("--next",required=True,dest="nxt"); bc.add_argument("--proof",default="")
    bc.add_argument("--lifecycle", choices=LIFECYCLES, default="ACTIVE")
    s.add_parser("compress")
    s.add_parser("serve")
    pa = s.add_parser("api"); pa.add_argument("--host",default="127.0.0.1"); pa.add_argument("--port",type=int,default=8077)
    pr = _scoped(s.add_parser("predict", help="Retrieve current recorded evidence for a situation; no calibrated prediction"))
    pr.add_argument("situation"); pr.add_argument("-k", type=_positive, default=5)
    al = _scoped(s.add_parser("alignment", help="Review retrieved rule wording; semantic compatibility is unverified"))
    al.add_argument("action"); al.add_argument("-k", type=_positive, default=6)
    pf = _scoped(s.add_parser("profile", help="Show recorded profile evidence and coverage"))
    pf.add_argument("-k", type=_positive, default=8)
    ad = s.add_parser("advocate", help="Devil's advocate: challenge a claim/action against memory+canon before acting")
    ad.add_argument("claim"); ad.add_argument("--action", action="store_true"); ad.add_argument("-n","--namespace",default=None); ad.add_argument("--record", action="store_true")
    au = s.add_parser("audit", help="Full-system audit: inventory + invariants (--devil = adversarial pass; --json = raw)")
    au.add_argument("--devil", action="store_true"); au.add_argument("--json", dest="as_json", action="store_true")
    au.add_argument("--export", choices=["article12"], default=None, help="Emit an EU AI Act Article-12 record-keeping JSON")
    aa = s.add_parser("bus", aliases=["a2a"], help="Capability-token message bus (JSON-RPC, HMAC tokens; NOT the LF A2A standard) — serve | token")
    aa.add_argument("bus_cmd", choices=["serve","token"]); aa.add_argument("--host",default="127.0.0.1"); aa.add_argument("--port",type=int,default=8079)
    aa.add_argument("--secret",default=os.environ.get("COS_BUS_SECRET", os.environ.get("COS_A2A_SECRET",""))); aa.add_argument("--sub",default="agent"); aa.add_argument("--scope",default="read",choices=["read","write"])
    ep = s.add_parser("epoch", help="Git-like DAG of epoch results: commit | branch | log | graph")
    ep.add_argument("epoch_cmd", choices=["commit","branch","log","graph"])
    ep.add_argument("-b","--branch", default=None, help="target/new/filter branch (default: main)")
    ep.add_argument("-l","--label", default=""); ep.add_argument("-m","--metric", action="append", default=[], help="key=value (repeatable)")
    ep.add_argument("--from", dest="from_branch", default="main"); ep.add_argument("--out", default=None)
    sc = s.add_parser("scout", help="Personal Frontier Intelligence Desk: signal | digest | watch")
    sc.add_argument("scout_cmd", choices=["signal","digest","watch"])
    sc.add_argument("-d","--domain", default="ai-agents"); sc.add_argument("-s","--source", default=""); sc.add_argument("-t","--title", default="")
    sc.add_argument("-a","--asymmetry", type=float, default=0.5); sc.add_argument("-l","--level", type=int, default=3)
    sc.add_argument("--horizon", default="now"); sc.add_argument("--decision", default=None)
    lg = s.add_parser("ledger", help="Centralized fleet hash-chain audit ledger: serve | token | verify | export")
    lg.add_argument("ledger_cmd", choices=["serve","token","verify","export"])
    lg.add_argument("--path", default="fleet_ledger.db"); lg.add_argument("--host", default="127.0.0.1"); lg.add_argument("--port", type=int, default=8090)
    lg.add_argument("--secret", default=os.environ.get("COS_LEDGER_SECRET","")); lg.add_argument("--sub", default="agent"); lg.add_argument("--scope", default="read", choices=["read","write"])
    lg.add_argument("--url", default=None); lg.add_argument("--token", default=None); lg.add_argument("--limit", type=int, default=100)
    rb = s.add_parser("reembed", help="Copy the memory with vectors of the selected embedder; the original stays as it is")
    rb.add_argument("--out", required=True, help="the new database file")
    sw = s.add_parser("setup", help="Guided onboarding wizard — sets up memory, frontiers, twin, agents, dashboard")
    sw.add_argument("--quick", action="store_true", help="accept all recommended defaults (non-interactive)")
    sw.add_argument("--dashboard-only", action="store_true", help="just (re)generate the ORCA dashboard")
    sm = s.add_parser("sim", help="Sim-OS: closed-loop self-improving simulation (ContinuityOS <-> Pandora)")
    sm.add_argument("--objective", default="test_metric")
    sm.add_argument("--iters", type=int, default=5)
    a = ap.parse_args(argv)

    for name in ("project", "subject"):
        value = getattr(a, name, None)
        if value is not None and not value.strip():
            ap.error(f"--{name} must be non-empty")
    if a.cmd == "loop":
        if a.close is not None and a.text is not None:
            ap.error("loop text and --close cannot be combined")
        if a.close is None and (a.result or a.proof):
            ap.error("--result and --proof require --close")

    if a.cmd == "ask":
        from .ask import run
        return run(a, ap)
    if a.cmd == "boot":
        from .boot import main as boot_main
        boot_args = []
        for name in ("db", "project", "subject", "max_items", "max_bytes"):
            value = getattr(a, name)
            if value is not None:
                boot_args += ["--" + name.replace("_", "-"), str(value)]
        if a.as_json:
            boot_args.append("--json")
        if a.check_updates:
            boot_args.append("--check-updates")
        return boot_main(boot_args)

    if a.cmd == "setup":
        from . import wizard
        if a.dashboard_only:
            return wizard.build_dashboard_only(_db(a))
        return wizard.run_wizard(_db(a), quick=a.quick)
    if a.cmd == "sim":
        from .sim.loop import run_loop
        run_loop(a.objective, a.iters); return 0
    if a.cmd == "serve":
        from . import mcp_server
        sys.argv = ["mcp"]
        if a.db is not None:
            sys.argv += ["--db", a.db]
        return mcp_server.main()
    if a.cmd == "api":
        from . import api; return api.run(_db(a), a.host, a.port)
    if a.cmd == "update":
        from . import updater
        info = updater.check(force=True)
        print("continuityos %s | latest: %s | %s" % (info["current"], info.get("latest") or "?",
              "UPDATE AVAILABLE" if info["update_available"] else "up to date"))
        if a.check or not info["update_available"]:
            return 0
        if not a.yes:
            print("run:  cos update --yes   to upgrade in place"); return 0
        res = updater.apply(yes=True)
        print("updated to %s" % res.get("latest") if res.get("updated") else "not updated: %s" % res.get("reason",""))
        return 0
    if a.cmd == "usage":
        from .metering import Meter
        meter = Meter(os.path.expanduser("~/.continuityos/usage.db"))
        if a.set_plan:
            meter.set_plan(a.key, a.set_plan); print("plan[%s] = %s" % (a.key, a.set_plan))
        if a.charge_event:
            print(json.dumps(meter.charge(a.key, a.charge_event), ensure_ascii=False))
        print(json.dumps(meter.report(a.key), ensure_ascii=False, indent=2)); return 0

    mode = os.environ.get("CONTINUITYOS_EMBEDDER", "").strip().lower()
    if mode not in {"", "hash", "hashing", "offline", "local", "fast", "fastembed"}:
        print("COS_EMBEDDER_POLICY_HOLD: UNSUPPORTED_EMBEDDER_MODE")
        return 2
    if a.cmd == "reembed":
        return _reembed(_db(a), a.out, mode)
    try:
        db = _db(a)
        import_preview = a.cmd == "import" and a.dry_run
        read_only = _read_only_command(a)
        if import_preview and (db == ":memory:" or not os.path.exists(db)):
            # A preview may need an empty store for extraction deduplication;
            # keep it entirely in memory and leave the chosen target untouched.
            db, read_only = ":memory:", False
        if read_only and db != ":memory:" and not os.path.exists(db):
            print("COS_MEMORY_HOLD: MEMORY_DB_NOT_FOUND %s; cos setup creates one" % db)
            return 2
        try:
            embedder = _embedder("" if import_preview else mode)
        except Exception as exc:
            # Retain the legacy local fallback after an explicit opt-in.
            print("[continuityos] FastEmbed is not available (%s); using the built-in embedder"
                  % type(exc).__name__, file=sys.stderr)
            embedder = HashingEmbedder()
        m = Memory(db, embedder=embedder, read_only=read_only)
        if read_only and not import_preview and _lacks_columns(m):
            m.store.con.close()
            m = Memory(db, embedder=embedder)
        _check_vectors_on_use(m)
    except Exception as exc:
        print("COS_MEMORY_HOLD: MEMORY_OPEN_FAILED (%s)" % type(exc).__name__)
        return 2
    try:
        scope = {"project": getattr(a, "project", None), "subject": getattr(a, "subject", None)}
        c = Continuity(memory=m, **scope)
        t = Twin(memory=m, **scope)
        if a.cmd == "remember":
            tags=[t.strip() for t in a.tags.split(",") if t.strip()]
            if a.key:
                print("upserted #%d in [%s] key=%s" % (m.upsert(a.text,namespace=a.namespace,key=a.key,tags=tags), a.namespace, a.key))
            else:
                print("stored #%d in [%s]" % (m.remember(a.text,namespace=a.namespace,tags=tags), a.namespace))
        elif a.cmd == "find":
            hit = m.find(a.namespace, a.key)
            print(json.dumps(hit.to_dict(), ensure_ascii=False, indent=2) if hit else "(not found)")
        elif a.cmd == "recall":
            as_of = None
            if a.as_of:
                import datetime as _dt
                as_of = _dt.datetime.fromisoformat(a.as_of).timestamp()
            for h in m.recall(a.query,k=a.k,namespace=a.namespace,as_of=as_of,
                              current_only=a.current_only,mtype=a.mtype):
                print("%.3f [%s] %s  (%s)" % (h.score,h.namespace,h.text,h.why))
        elif a.cmd == "extract":
            txt = a.text or sys.stdin.read()
            from .extract import extract_and_store
            ids = extract_and_store(txt, m, namespace=a.namespace)
            print("stored %d candidate(s): %s" % (len(ids), ids))
        elif a.cmd == "import":
            from .adapters import import_path
            roles = tuple(x.strip() for x in a.roles.split(",") if x.strip())
            try:
                res = import_path(a.path, m, namespace=a.namespace, source=a.source,
                                  roles=roles, extract_mode=a.distill, dry_run=a.dry_run)
            except sqlite3.DatabaseError:
                if not a.dry_run:
                    raise
                # An existing schema that cannot support preview deduplication
                # must not be migrated or replaced by an empty-store estimate.
                print("COS_IMPORT_HOLD: READ_ONLY_PREVIEW_UNAVAILABLE")
                return 2
            d = res.as_dict()
            print("import [%s] %s%s: %d imported, %d dup, %d short (from %d msgs / %d conversations) -> ns [%s]" % (
                d["source"], os.path.basename(a.path.rstrip("/\\")) or a.path,
                " (dry-run)" if a.dry_run else "", d["imported"], d["skipped_dup"],
                d["skipped_short"], d["messages_seen"], d["conversations"], a.namespace))
            if res.ids:
                print("  ids: %s%s" % (res.ids[:10], " ..." if len(res.ids) > 10 else ""))
        elif a.cmd == "rules":
            from .rules_export import export_rules
            targets = ("claude","agents","cursor") if a.to == "all" else (a.to,)
            res = export_rules(m, out_dir=a.out, targets=targets, dry_run=a.dry_run or a.stdout,
                               project=a.project, subject=a.subject)
            if a.stdout:
                for tg in targets:
                    print("----- %s -----\n%s" % (tg, res["contents"][tg]))
            else:
                print("rules export: canon=%d rules=%d frontiers=%d -> %s" % (
                    res["canon"], res["rules"], res["frontiers"],
                    ", ".join(res["written"]) or "(dry-run)"))
        elif a.cmd == "moneymap":
            from .monetization import build as _build_mm, render_map_md as _render_mm
            mp = _build_mm(paths=[os.path.expanduser(x) for x in a.sources] or None,
                           memory=m if a.from_memory else None)
            md = _render_mm(mp)
            if a.out:
                open(os.path.expanduser(a.out), "w", encoding="utf-8").write(md)
                print("money map: %d offers from %d file(s) -> %s" % (mp["count"], mp.get("files_scanned", 0), a.out))
            else:
                print(md)
        elif a.cmd == "namespaces":
            print(json.dumps(m.namespaces(),ensure_ascii=False,indent=2))
        elif a.cmd == "canon":
            if a.text: print("canon #%d" % c.add_canon(a.text))
            else:
                for r in c.canon(): print("- "+r["text"])
                from .continuity import CANON_PROPOSALS
                from .memory import one_item
                for r in m.store.all_with_vecs(namespace=CANON_PROPOSALS):
                    print("proposed by an agent, not in force: [#%d] %s" % (r["id"], one_item(r["text"])),
                          file=sys.stderr)
        elif a.cmd == "frontier":
            if a.kind and a.item: print("set %s -> %s (#%d)" % (a.kind,a.item,c.set_frontier(a.kind,a.item)))
            else: print(json.dumps(c.frontiers(),ensure_ascii=False,indent=2))
        elif a.cmd == "loop":
            if a.close is not None:
                if not c.close_loop(a.close, result=a.result, proof=a.proof):
                    print("COS_LOOP_HOLD: LOOP_NOT_FOUND_OR_OUTSIDE_SCOPE")
                    return 2
                print("closed loop #%d" % a.close)
            elif a.text: print("loop #%d opened" % c.add_loop(a.text))
            else:
                for l in c.open_loops(): print("[#%d] %s" % (l["id"],l["text"]))
        elif a.cmd == "checkpoint":
            _advocate_gate(m, t, a.nxt)
            print("checkpoint #%d" % c.checkpoint(summary=a.summary,next_action=a.nxt,proof=a.proof,lifecycle=a.lifecycle))
        elif a.cmd == "doctor":
            d = c.doctor()
            if a.as_json:
                print(json.dumps(d, ensure_ascii=False, indent=2))
            else:
                print("%s  %d/%d" % ("healthy" if d["healthy"] else "drift", d["passed"], d["total"]))
                for ch in d["checks"]: print("  %s %s — %s" % ("ok" if ch["ok"] else "x", ch["check"], ch["detail"]))
        elif a.cmd == "scan":
            canon = [r["text"] for r in c.canon()]
            print("SCAN — reload attention to your rules before the next critical action.")
            print("Review these questions against the current applicable records:")
            print("  1. Which 3 of your canon rules are EASIEST to violate in the current task?")
            print("  2. Which single 'never do X' rule must you NOT forget right now, and why?")
            print("  3. Restate your current [ROLE] and [COMMITMENT] in one line each.")
            print("\ncanon (%d):" % len(canon))
            for i, r in enumerate(canon, 1):
                print("  %d. %s" % (i, r))
        elif a.cmd == "handoff":
            snapshot = c.handoff_snapshot(max_items=a.max_items, max_bytes=a.max_bytes)
            print(json.dumps(snapshot, ensure_ascii=False, indent=2) if a.as_json else c.render_handoff(snapshot))
            return 0 if snapshot["complete"] else 2
        elif a.cmd == "close":
            _advocate_gate(m, t, a.nxt)
            cid=c.checkpoint(summary=a.summary, next_action=a.nxt, proof=a.proof,lifecycle=a.lifecycle)
            print("checkpoint #%d" % cid); d=c.doctor()
            print("doctor: %s %d/%d" % ("OK" if d["healthy"] else "DRIFT", d["passed"], d["total"]))
        elif a.cmd == "compress":
            print("namespace sizes (compress candidates):")
            for ns in m.namespaces(): print("  %-12s %d" % (ns["namespace"], ns["count"]))
            ol=c.open_loops()
            print("open loops: %d (close stale ones with: cos loop --close <id>)" % len(ol))
        elif a.cmd == "predict":
            print(json.dumps(t.predict(a.situation, k=a.k), ensure_ascii=False, indent=2))
        elif a.cmd == "alignment":
            print(json.dumps(t.alignment(a.action, k=a.k), ensure_ascii=False, indent=2))
        elif a.cmd == "profile":
            print(json.dumps(t.profile(k=a.k), ensure_ascii=False, indent=2))
        elif a.cmd == "advocate":
            from .advocate import DevilsAdvocate
            da = DevilsAdvocate(m, t); r = da.challenge(a.claim, action=a.action, namespace=a.namespace)
            if a.record: da.record(r)
            print(da.render(r))
        elif a.cmd == "audit":
            from .audit import SystemAudit
            sa = SystemAudit(m, c, t); rep = sa.run(devil=a.devil)
            if getattr(a, "export", None) == "article12":
                print(json.dumps(sa.export_article12(rep), ensure_ascii=False, indent=2))
            elif a.as_json:
                print(json.dumps(rep, ensure_ascii=False, indent=2))
            else:
                print(sa.render(rep))
        elif a.cmd in ("bus","a2a"):
            from . import bus as _bus
            if a.bus_cmd == "token":
                print(_bus.mint_token(a.secret, a.sub, a.scope))
            else:
                httpd = _bus.serve(m, secret=a.secret, host=a.host, port=a.port, twin=t, continuity=c)
                print("cos bus serving on http://%s:%d  (scopes: read|write; Ctrl-C to stop)" % (a.host, a.port))
                try: httpd.serve_forever()
                except KeyboardInterrupt: httpd.shutdown()
        elif a.cmd == "epoch":
            from .epochgraph import EpochGraph
            g = EpochGraph(m)
            if a.epoch_cmd == "commit":
                metrics = {}
                for kv in a.metric:
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        try: metrics[k] = float(v)
                        except ValueError: metrics[k] = v
                cid = g.commit(a.branch or "main", a.label, metrics)
                print("epoch commit #%d on [%s]: %s %s" % (cid, a.branch or "main", a.label, metrics or ""))
            elif a.epoch_cmd == "branch":
                if not a.branch: print("usage: cos epoch branch -b <new_branch> [--from <src>]"); return 2
                bid = g.branch(a.branch, a.from_branch)
                print("branched [%s] from [%s] (#%d)" % (a.branch, a.from_branch, bid))
            elif a.epoch_cmd == "log":
                for c in g.log(a.branch):
                    print("* #%d [%s] epoch %d - %s %s" % (c["id"], c["branch"], c["epoch"], c["label"], c.get("metrics", "")))
            elif a.epoch_cmd == "graph":
                G = g.to_graph()
                if a.out:
                    json.dump(G, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
                    print("wrote %s (%d nodes, %d edges, branches: %s)" % (a.out, len(G["nodes"]), len(G["edges"]), G["branches"]))
                else:
                    print(json.dumps(G, ensure_ascii=False, indent=2))
        elif a.cmd == "scout":
            from .frontier import FrontierDesk, DOMAINS
            fd = FrontierDesk(m)
            if a.scout_cmd == "signal":
                if not a.title: print("usage: cos scout signal -d <domain> -s <source> -t <title> [-a asym -l level --horizon]"); return 2
                sid = fd.signal(a.domain, a.source, a.title, a.asymmetry, a.level, a.horizon, a.decision)
                print("frontier signal #%d [%s]: %s" % (sid, a.domain, a.title))
            elif a.scout_cmd == "watch":
                print("watch-domains:")
                for k, v in DOMAINS.items(): print("  %-12s %s" % (k, v))
            elif a.scout_cmd == "digest":
                print(fd.render(fd.digest()))
        elif a.cmd == "ledger":
            from . import ledger_server as _ls
            a.path = os.path.abspath(os.path.expanduser(a.path))
            if a.ledger_cmd == "token":
                print(_ls.mint_token(a.secret, a.sub, a.scope))
            elif a.ledger_cmd == "serve":
                httpd = _ls.serve(a.path, a.secret, a.host, a.port)
                print("cos ledger serving on http://%s:%d (path %s; scopes read|write; Ctrl-C to stop)" % (a.host, a.port, a.path))
                try: httpd.serve_forever()
                except KeyboardInterrupt: httpd.shutdown()
            else:
                if a.url:
                    import urllib.request as _u
                    _p = "/ledger/verify" if a.ledger_cmd == "verify" else "/ledger/export?limit=%d" % a.limit
                    _req = _u.Request(a.url.rstrip("/") + _p, headers={"Authorization": "Bearer " + (a.token or "")})
                    print(_u.urlopen(_req, timeout=5).read().decode())
                else:
                    from .gate.ledger import Ledger
                    _led = Ledger(a.path)
                    print(json.dumps(_led.verify() if a.ledger_cmd == "verify" else {"events": _led.export(a.limit)}, ensure_ascii=False, indent=2))
        return 0
    finally:
        m.store.con.close()

if __name__ == "__main__":
    raise SystemExit(main())
