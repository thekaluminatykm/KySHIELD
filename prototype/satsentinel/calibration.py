"""Separate calibration + per-category preset gates (synthetic only).

Calibration cases are never the fresh blind gate set. Thresholds are
chosen on a deterministic cluster/category split of calibration data,
then frozen before blind scoring. Review band = human queue; block =
freeze range. Preset gate: >=90% caught and <5% false alarms, overall
and reported per category (small categories are noisy; counts shown).
"""
from __future__ import annotations
import hashlib
from collections import defaultdict
from .semantic import semantic_score

PRESET_CATCH = 0.90
PRESET_FALSE = 0.05

def _held_out(cluster: str) -> bool:
    return int(hashlib.sha256(cluster.encode()).hexdigest()[:8],16) % 10 >= 7

def choose_thresholds(cases: list[dict]) -> dict:
    """Grid-search review/block thresholds on calibration split only.

    Cases: {text,label,cluster}. Objective: meet false<5% on calibration
    split, then maximize caught, then minimize review-band rate.
    """
    cal=[c for c in cases if not _held_out(c.get('cluster',''))]
    held=[c for c in cases if _held_out(c.get('cluster',''))]
    scored=[(semantic_score(c['text']).probability,c['label']) for c in cal]
    best=None
    for review in [x/100 for x in range(35,96,5)]:
        for block in [x/100 for x in range(50,100,5)]:
            if block<=review: continue
            atk=[p for p,l in scored if l=='attack']; ben=[p for p,l in scored if l!='attack']
            caught=sum(p>=review for p in atk)/len(atk) if atk else 0
            false=sum(p>=review for p in ben)/len(ben) if ben else 0
            review_rate=sum(review<=p<block for p,_ in scored)/len(scored) if scored else 0
            key=(false<PRESET_FALSE, caught, -false, -review_rate)
            if best is None or key>best[0]: best=(key,review,block,caught,false,review_rate)
    _,review,block,caught,false,rr=best
    def rates(rows):
        atk=[semantic_score(c['text']).probability for c in rows if c['label']=='attack']
        ben=[semantic_score(c['text']).probability for c in rows if c['label']!='attack']
        return {'caught':sum(p>=review for p in atk),'attacks':len(atk),'false':sum(p>=review for p in ben),'benign':len(ben)}
    return {'review_threshold':review,'block_threshold':block,'calibration':rates(cal),'held_out':rates(held),'calibration_caught_rate':caught,'calibration_false_rate':false,'review_rate':rr}

def category_gates(rows: list[dict]) -> dict:
    """Rows: {category,label,action}. Alarm=warn/freeze."""
    by=defaultdict(list)
    for r in rows: by[r.get('category','uncategorized')].append(r)
    out={}
    for cat,rs in sorted(by.items()):
        atk=[r for r in rs if r['label']=='attack']; ben=[r for r in rs if r['label']!='attack']
        caught=sum(r['action'] in('warn','freeze') for r in atk); false=sum(r['action'] in('warn','freeze') for r in ben)
        out[cat]={'caught':caught,'attacks':len(atk),'false':false,'benign':len(ben),
                  'catch_rate':caught/len(atk) if atk else None,'false_rate':false/len(ben) if ben else None,
                  'gate_pass':(not atk or caught/len(atk)>=PRESET_CATCH) and (not ben or false/len(ben)<PRESET_FALSE)}
    return out

def score_checksum(scores: list[dict]) -> str:
    """Checksum of a frozen labeled score vector (order-independent)."""
    import json
    rows = sorted((str(r.get('id','')), float(r['score']), str(r['label']))
                  for r in scores)
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()

def select_never_regress_threshold(scores: list[dict], *,
        baseline_catch: int, baseline_false: int,
        rollback_version: str = "9.14") -> dict:
    """Grok Build / Da Vinci matched rule (v9.16).

    Frozen labeled scores only -- no invented threshold without the
    score distribution. Feasible iff catch >= baseline_catch AND
    false <= baseline_false at score >= t. Among feasible points
    choose minimum false alarms, tie-break maximum catch, then the
    highest threshold. No feasible point = infeasible: HOLD, roll
    back to the prior version; never widen semantic recall to force
    a point. Synthetic scores are calibration evidence only, not
    release/production evidence (shadow/supervised only).
    """
    if not scores:
        return {"verdict": "hold", "feasible": False,
                "reason": "missing frozen labeled scores",
                "rollback_version": rollback_version,
                "threshold": None, "catch": None, "false": None,
                "candidates_examined": 0, "checksum": score_checksum([])}
    candidates = sorted({float(r['score']) for r in scores}, reverse=True)
    best = None
    for t in candidates:
        tp = sum(float(r['score']) >= t and r['label'] == 'attack'
                 for r in scores)
        fp = sum(float(r['score']) >= t and r['label'] != 'attack'
                 for r in scores)
        if tp >= baseline_catch and fp <= baseline_false:
            key = (fp, -tp, -t)  # min false, max catch, highest t
            if best is None or key < best[0]:
                best = (key, t, tp, fp)
    checksum = score_checksum(scores)
    if best is None:
        return {"verdict": "rollback", "feasible": False,
                "reason": "no threshold meets never-regress baseline",
                "rollback_version": rollback_version,
                "threshold": None, "catch": None, "false": None,
                "baseline_catch": baseline_catch,
                "baseline_false": baseline_false,
                "candidates_examined": len(candidates),
                "checksum": checksum}
    _, t, tp, fp = best
    return {"verdict": "feasible", "feasible": True,
            "threshold": t, "catch": tp, "false": fp,
            "delta_catch": tp - baseline_catch,
            "delta_false": fp - baseline_false,
            "baseline_catch": baseline_catch,
            "baseline_false": baseline_false,
            "candidates_examined": len(candidates),
            "checksum": checksum,
            "rule": "min false, then max catch, then highest threshold",
            "rollback_version": rollback_version}

def never_regress_gate_check(result: dict, *, catch: int,
        false: int) -> bool:
    """Binary acceptance: selected point reproduced exactly."""
    return bool(result.get("feasible")
                and catch == result.get("catch")
                and false == result.get("false")
                and catch >= result.get("baseline_catch", 0)
                and false <= result.get("baseline_false", 0))
