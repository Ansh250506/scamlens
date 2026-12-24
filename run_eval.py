"""Evaluate ScamLens on the labelled dataset.

Modes
  --mode rules   Offline. Rule engine only, no AWS needed.
  --mode api     Calls the deployed /analyze endpoint and reports rules-only,
                 model-only and hybrid results side by side (the API returns
                 both component scores).

Usage
  python eval/run_eval.py --mode rules --split dev
  python eval/run_eval.py --mode api --url https://xxxx.execute-api.ap-south-1.amazonaws.com --split test

Metrics: a message counts as "flagged" if the verdict is scam (strict) or
scam/suspicious (lenient). Report both. Never tune on the test split.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))
import rules  # noqa: E402

SCAM_T, SUSP_T = 65, 35


def load(split):
    rows = []
    with open(os.path.join(HERE, "dataset.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if split == "all" or r["split"] == split:
                rows.append(r)
    return rows


def verdict(score):
    return "scam" if score >= SCAM_T else "suspicious" if score >= SUSP_T else "likely_safe"


def metrics(pairs, flagged_verdicts):
    """pairs: list of (is_scam, verdict). Returns dict of precision/recall/f1/acc."""
    tp = fp = tn = fn = 0
    for truth, v in pairs:
        flagged = v in flagged_verdicts
        if truth and flagged:
            tp += 1
        elif truth and not flagged:
            fn += 1
        elif not truth and flagged:
            fp += 1
        else:
            tn += 1
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    acc = (tp + tn) / max(1, len(pairs))
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec, "f1": f1, "accuracy": acc}


def fmt(m):
    return (f"acc {m['accuracy']:.0%}  prec {m['precision']:.0%}  rec {m['recall']:.0%}  "
            f"F1 {m['f1']:.2f}  (TP {m['tp']} FP {m['fp']} TN {m['tn']} FN {m['fn']})")


def call_api(url, text, retries=3):
    body = json.dumps({"message": text}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/analyze", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise SystemExit("Rate limited (429). Raise IP_LIMIT_PER_HOUR temporarily or wait an hour.")
            if attempt == retries - 1:
                raise
        except urllib.error.URLError:
            if attempt == retries - 1:
                raise
        time.sleep(2 * (attempt + 1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["rules", "api"], default="rules")
    ap.add_argument("--split", choices=["dev", "test", "all"], default="dev")
    ap.add_argument("--url", help="API base URL for --mode api")
    ap.add_argument("--out", help="write per-message results to this JSON file")
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()

    rows = load(args.split)
    results = []
    for r in rows:
        if args.mode == "rules":
            rr = rules.analyse(r["text"])
            results.append({"id": r["id"], "truth": r["is_scam"], "rule_score": rr["rule_score"],
                            "rules_verdict": verdict(rr["rule_score"]), "signals": [s["type"] for s in rr["signals"]],
                            "text": r["text"], "category": r["category"], "lang": r["lang"]})
        else:
            if not args.url:
                raise SystemExit("--url is required for --mode api")
            out = call_api(args.url, r["text"])
            b = out["breakdown"]
            results.append({"id": r["id"], "truth": r["is_scam"], "rule_score": b["rule_score"],
                            "rules_verdict": verdict(b["rule_score"]), "model_score": b["model_score"],
                            "model_verdict": b["model_verdict"], "hybrid_score": out["risk_score"],
                            "hybrid_verdict": out["verdict"], "degraded": b["degraded"],
                            "signals": [f["flag"] for f in out["red_flags"] if f["source"] == "rules"],
                            "text": r["text"], "category": r["category"], "lang": r["lang"]})
            time.sleep(0.4)

    n_scam = sum(x["truth"] for x in results)
    print(f"Split: {args.split}  |  {len(results)} messages ({n_scam} scam, {len(results) - n_scam} legitimate)\n")

    systems = [("Rules only", "rules_verdict")]
    if args.mode == "api":
        usable = [x for x in results if x["model_verdict"] is not None]
        if len(usable) < len(results):
            print(f"WARNING: {len(results) - len(usable)} responses had no model output (degraded).\n")
        systems += [("Model only", "model_verdict"), ("Hybrid", "hybrid_verdict")]

    for name, key in systems:
        pool = [x for x in results if x.get(key) is not None]
        pairs = [(x["truth"], x[key]) for x in pool]
        print(f"{name}")
        print(f"  strict  (scam only)         : {fmt(metrics(pairs, {'scam'}))}")
        print(f"  lenient (scam + suspicious) : {fmt(metrics(pairs, {'scam', 'suspicious'}))}")

    # Misses and false alarms for the primary system
    primary = "hybrid_verdict" if args.mode == "api" else "rules_verdict"
    print(f"\nErrors ({primary}, lenient):")
    any_err = False
    for x in results:
        flagged = x[primary] in ("scam", "suspicious")
        if bool(x["truth"]) != flagged:
            any_err = True
            kind = "MISSED SCAM " if x["truth"] else "FALSE ALARM "
            print(f"  {kind}{x['id']} [{x['category']}/{x['lang']}] score={x.get('hybrid_score', x['rule_score'])} "
                  f"signals={x['signals'][:4]}\n      {x['text'][:110]}")
    if not any_err:
        print("  none")

    if args.verbose:
        print("\nAll results:")
        for x in results:
            print(f"  {x['id']} truth={x['truth']} rule={x['rule_score']:>3} signals={x['signals']}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print(f"\nPer-message results written to {args.out}")


if __name__ == "__main__":
    main()
