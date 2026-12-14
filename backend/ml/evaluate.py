"""Offline false-positive / false-negative evaluation of POST /analyze.

Usage (from repo root):
    .venv\\Scripts\\python backend\\ml\\evaluate.py [path/to/emails.jsonl]

Runs every labeled example in ml/eval/emails.jsonl through the real FastAPI
app via TestClient, with feed loading and network checks stubbed out so the
run is deterministic and offline. "Flagged" = Suspicious or Dangerous.
"""
import json
import sys
from collections import Counter
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402

DEFAULT_DATA = BACKEND / "ml" / "eval" / "emails.jsonl"
FIELDS = ("sender", "reply_to", "subject", "body_text", "urls", "spf_pass", "client_signals")


async def _no_feeds():
    return None


async def _no_signals(_email):
    return []


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def run(path=DEFAULT_DATA):
    examples = load(path)
    main.load_feeds = _no_feeds
    main.NETWORK_CHECKS = [_no_signals]
    results = []
    with TestClient(main.app) as client:
        for ex in examples:
            payload = {k: ex[k] for k in FIELDS if k in ex}
            r = client.post("/analyze", json=payload)
            r.raise_for_status()
            body = r.json()
            results.append({
                "id": ex["id"], "label": ex["label"], "score": body["score"],
                "verdict": body["verdict"],
                "flagged": body["verdict"] in ("Suspicious", "Dangerous"),
                "codes": [f'{s["code"]}({s["weight"]})' for s in body["signals"]],
            })
    return results


def report(results):
    tp = sum(r["label"] == "phish" and r["flagged"] for r in results)
    fn = sum(r["label"] == "phish" and not r["flagged"] for r in results)
    fp = sum(r["label"] == "legit" and r["flagged"] for r in results)
    tn = sum(r["label"] == "legit" and not r["flagged"] for r in results)
    div = lambda a, b: a / b if b else float("nan")  # noqa: E731

    print(f"Examples: {len(results)}  (phish={tp + fn}, legit={fp + tn})\n")
    print("Confusion matrix (flagged = Suspicious or Dangerous)")
    print(f"{'':14}{'flagged':>10}{'not flagged':>13}")
    print(f"{'actual phish':14}{tp:>10}{fn:>13}")
    print(f"{'actual legit':14}{fp:>10}{tn:>13}\n")
    print(f"Precision:           {div(tp, tp + fp):.3f}")
    print(f"Recall:              {div(tp, tp + fn):.3f}")
    print(f"False-positive rate: {div(fp, fp + tn):.3f}")
    print(f"Accuracy:            {div(tp + tn, len(results)):.3f}\n")

    verdicts = Counter((r["label"], r["verdict"]) for r in results)
    print("Verdict breakdown:", dict(sorted(verdicts.items())), "\n")

    for title, bad in (("FALSE POSITIVES (legit flagged)", lambda r: r["label"] == "legit" and r["flagged"]),
                       ("FALSE NEGATIVES (phish marked Safe)", lambda r: r["label"] == "phish" and not r["flagged"])):
        rows = [r for r in results if bad(r)]
        print(f"{title}: {len(rows)}")
        for r in sorted(rows, key=lambda r: -r["score"]):
            print(f"  {r['score']:>3} {r['verdict']:<10} {r['id']}")
            print(f"      {', '.join(r['codes']) or '(no signals)'}")
        print()

    fp_codes = Counter(c.split("(")[0] for r in results if r["label"] == "legit" and r["flagged"] for c in r["codes"])
    print("Signal codes on false positives:", fp_codes.most_common())


if __name__ == "__main__":
    report(run(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_DATA))
