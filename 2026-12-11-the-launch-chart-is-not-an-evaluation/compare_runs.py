#!/usr/bin/env python3
"""
compare_runs.py - Compare two eval_runner.py result files (baseline vs candidate).

Use it every time a new model version, provider or prompt is proposed:
the candidate is adopted only if it does not regress on YOUR cases.

By default the gate also fails when any case that always passed on the
baseline now fails on the candidate, even if the overall pass rate stays
within --max-quality-drop. Use --no-fail-on-newly-failing to only report them.

Usage:
  python3 compare_runs.py results_baseline.json results_candidate.json \
      --max-quality-drop 0.02 --max-token-increase 0.30 \
      --max-cost-increase 0.20 --max-p95-latency-increase 0.25

Exit codes: 0 = within thresholds, 1 = regression found, 2 = input error.
"""

import argparse
import json
import sys


def load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Cannot read {path}: {exc}", file=sys.stderr)
        sys.exit(2)
    for key in ("meta", "summary", "per_case"):
        if key not in data:
            print(f"{path} is not an eval_runner.py result file (missing '{key}')", file=sys.stderr)
            sys.exit(2)
    # Without this check a missing value would end in a KeyError, whose exit code (1) means "regression".
    for key in ("pass_rate", "runs"):
        if key not in data["summary"]:
            print(f"{path}: incomplete summary (missing '{key}')", file=sys.stderr)
            sys.exit(2)
    return data


def rel_change(old, new):
    """Relative change from old to new; None when not computable."""
    if old is None or new is None or old == 0:
        return None
    return (new - old) / old


def fmt_pct(value):
    return "n/a" if value is None else f"{value * 100:+.1f}%"


def main():
    parser = argparse.ArgumentParser(description="Compare two LLM evaluation runs and flag regressions.")
    parser.add_argument("baseline")
    parser.add_argument("candidate")
    parser.add_argument("--max-quality-drop", type=float, default=0.02,
                        help="Max allowed absolute drop in pass rate (0.02 = 2 points)")
    parser.add_argument("--max-token-increase", type=float, default=0.30,
                        help="Max allowed relative increase in mean output tokens per run")
    parser.add_argument("--max-cost-increase", type=float, default=0.20,
                        help="Max allowed relative increase in cost per passed run")
    parser.add_argument("--max-p95-latency-increase", type=float, default=0.25,
                        help="Max allowed relative increase in p95 latency")
    parser.add_argument("--fail-on-newly-failing", dest="fail_on_newly_failing",
                        action="store_true", default=True,
                        help="Fail the gate if a case that always passed on baseline now fails (default)")
    parser.add_argument("--no-fail-on-newly-failing", dest="fail_on_newly_failing",
                        action="store_false",
                        help="Only report newly failing cases, do not fail the gate")
    args = parser.parse_args()

    base = load(args.baseline)
    cand = load(args.candidate)

    if base["meta"].get("cases_sha256") != cand["meta"].get("cases_sha256"):
        print("WARNING: the two runs used different case files; the comparison may be misleading.\n")

    bs, cs = base["summary"], cand["summary"]
    print(f"Baseline : {base['meta'].get('model')}  ({base['meta'].get('timestamp_utc')})")
    print(f"Candidate: {cand['meta'].get('model')}  ({cand['meta'].get('timestamp_utc')})\n")

    metrics = [
        "pass_rate",
        "output_tokens_mean_per_run",
        "latency_p50_s",
        "latency_p95_s",
        "cost_per_run_usd",
        "cost_per_passed_run_usd",
    ]
    print(f"{'metric':28} {'baseline':>14} {'candidate':>14} {'change':>10}")
    for name in metrics:
        old, new = bs.get(name), cs.get(name)
        print(f"{name:28} {str(old):>14} {str(new):>14} {fmt_pct(rel_change(old, new)):>10}")

    regressions = []

    quality_drop = bs["pass_rate"] - cs["pass_rate"]
    if quality_drop > args.max_quality_drop + 1e-9:  # 0.9 - 0.88 is slightly more than 0.02
        regressions.append(f"pass rate dropped by {quality_drop * 100:.1f} points")

    token_change = rel_change(bs.get("output_tokens_mean_per_run"), cs.get("output_tokens_mean_per_run"))
    if token_change is not None and token_change > args.max_token_increase:
        regressions.append(f"mean output tokens increased by {token_change * 100:.1f}%")

    if cs.get("cost_per_passed_run_usd") is None and cs["runs"] > 0:
        regressions.append("candidate passed no runs")
    else:
        cost_change = rel_change(bs.get("cost_per_passed_run_usd"), cs.get("cost_per_passed_run_usd"))
        if cost_change is not None and cost_change > args.max_cost_increase:
            regressions.append(f"cost per passed run increased by {cost_change * 100:.1f}%")

    p95_change = rel_change(bs.get("latency_p95_s"), cs.get("latency_p95_s"))
    if p95_change is not None and p95_change > args.max_p95_latency_increase:
        regressions.append(f"p95 latency increased by {p95_change * 100:.1f}%")

    newly_failing = []
    for case_id, b_stats in base["per_case"].items():
        c_stats = cand["per_case"].get(case_id)
        if c_stats is None:
            continue
        if b_stats["passed"] == b_stats["runs"] and c_stats["passed"] < c_stats["runs"]:
            newly_failing.append(f"{case_id} ({c_stats['passed']}/{c_stats['runs']} passed)")

    if newly_failing:
        print("\nCases that always passed on baseline but fail on candidate:")
        for item in sorted(newly_failing):
            print(f"  - {item}")
        if args.fail_on_newly_failing:
            regressions.append(f"{len(newly_failing)} case(s) regressed (always passed on baseline)")
        else:
            print("  (reported only: --no-fail-on-newly-failing is set)")

    if regressions:
        print("\nREGRESSION:")
        for item in regressions:
            print(f"  - {item}")
        sys.exit(1)

    print("\nOK: no regression beyond the configured thresholds.")
    sys.exit(0)


if __name__ == "__main__":
    main()
