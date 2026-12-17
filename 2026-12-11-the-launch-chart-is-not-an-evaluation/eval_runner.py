#!/usr/bin/env python3
"""
eval_runner.py - Minimal internal evaluation harness for LLMs.

Runs a private set of real-world test cases (JSONL) against any
OpenAI-compatible /chat/completions endpoint and records, for every run:
  - quality: pass/fail based on simple, deterministic checks
  - input/output tokens: taken from the API "usage" field
  - latency: wall-clock seconds per request
  - estimated cost: tokens x price per million tokens

Why: launch charts are chosen by vendors and public benchmarks can be
contaminated. The real cost of a task is price-per-token x tokens generated,
so a cheap-per-token but verbose model can be more expensive per task.

Usage:
  export EVAL_BASE_URL="https://api.example.com/v1"   # or http://127.0.0.1:11434/v1
  export EVAL_API_KEY="<YOUR_API_KEY>"                # optional for local servers
  python3 eval_runner.py --cases cases.example.jsonl --model my-model \
      --price-in 1.50 --price-out 4.50 --repeats 3 --temperature 0

Notes:
  - Most APIs count reasoning tokens as completion (output) tokens.
  - Use --max-tokens-field max_completion_tokens if your API requires it.
  - "temperature" is sent only when --temperature is given. Some reasoning
    models reject non-default values (HTTP 400): omit the flag for them.
  - The "regex" check must match the WHOLE (stripped) output, not just one line.
  - Raw outputs are NOT stored unless --save-outputs is given (they may
    contain sensitive data from your test cases).

Exit codes: 0 = at least one request succeeded, 1 = every request failed or
invalid input, 2 = invalid arguments. Failed checks do not change the exit code:
compare_runs.py is the gate.

Only the Python standard library is required (Python 3.8+).
"""

import argparse
import datetime
import hashlib
import http.client
import json
import math
import os
import re
import statistics
import sys
import time
import urllib.parse
import urllib.request


def load_cases(path):
    """Load test cases from a JSONL file. Blank lines and '#' lines are skipped."""
    cases = []
    seen_ids = set()
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                case = json.loads(line)
            except json.JSONDecodeError as exc:
                sys.exit(f"Invalid JSON on line {lineno}: {exc}")
            if "id" not in case or "prompt" not in case:
                sys.exit(f"Line {lineno}: each case needs 'id' and 'prompt'")
            if case["id"] in seen_ids:
                sys.exit(f"Line {lineno}: duplicate case id {case['id']!r}")
            try:
                re.compile(case.get("checks", {}).get("regex") or "")
            except re.error as exc:  # found now, not after paying for half of the runs
                sys.exit(f"Line {lineno}: invalid regex: {exc}")
            seen_ids.add(case["id"])
            cases.append(case)
    if not cases:
        sys.exit("No test cases found.")
    return cases


def sha256_of_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_messages(case):
    messages = []
    if case.get("system"):
        messages.append({"role": "system", "content": case["system"]})
    messages.append({"role": "user", "content": case["prompt"]})
    return messages


def call_model(base_url, api_key, model, messages, args):
    """Send one chat completion request. Returns (text, in_tokens, out_tokens, latency, usage_reported)."""
    url = base_url.rstrip("/") + "/chat/completions"
    body = {"model": model, "messages": messages}
    if args.temperature is not None:
        # Only sent when explicitly requested: some reasoning models accept
        # only their default temperature and return HTTP 400 otherwise.
        body["temperature"] = args.temperature
    body[args.max_tokens_field] = args.max_tokens
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    request = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST"
    )
    start = time.perf_counter()
    with urllib.request.urlopen(request, timeout=args.timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    latency = time.perf_counter() - start

    choice = payload["choices"][0]
    text = (choice.get("message") or {}).get("content") or ""
    if not isinstance(text, str):
        raise TypeError(f"unsupported content type: {type(text).__name__}")
    usage = payload.get("usage") or {}
    usage_reported = "completion_tokens" in usage
    in_tokens = int(usage.get("prompt_tokens") or 0)
    out_tokens = int(usage.get("completion_tokens") or 0)
    return text, in_tokens, out_tokens, latency, usage_reported


def strip_code_fence(text):
    """Remove a surrounding ``` or ```json fence, if present."""
    return re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", text.strip())


def run_checks(text, out_tokens, checks):
    """Return a list of failure messages (empty list = pass)."""
    failures = []
    lowered = text.lower().replace("’", "'")

    for needle in checks.get("contains", []):
        if needle.lower() not in lowered:
            failures.append(f"missing expected text: {needle!r}")

    any_of = checks.get("contains_any", [])
    if any_of and not any(n.lower() in lowered for n in any_of):
        failures.append("none of the expected phrases found: " + ", ".join(repr(n) for n in any_of))

    for needle in checks.get("not_contains", []):
        if needle.lower() in lowered:
            failures.append(f"forbidden text found: {needle!r}")

    pattern = checks.get("regex")
    # The pattern must match the whole stripped output. A verbose answer such as
    # "Analysis...\nERROR\nBecause..." does NOT pass a one-word check.
    if pattern and not re.fullmatch(pattern, text.strip()):
        failures.append(f"regex did not match the whole output: {pattern!r}")

    if checks.get("json_valid"):
        try:
            json.loads(strip_code_fence(text))
        except json.JSONDecodeError:
            failures.append("output is not valid JSON")

    limit = checks.get("max_output_tokens")
    if limit is not None and out_tokens > limit:
        failures.append(f"too verbose: {out_tokens} > {limit} output tokens")

    return failures


def percentile(values, pct):
    """Nearest-rank percentile; returns None for an empty list."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(0, math.ceil(pct / 100.0 * len(ordered)) - 1)
    return round(ordered[rank], 3)


def summarize(records):
    ok = [r for r in records if r["status"] == "ok"]
    passed = [r for r in records if r["passed"]]
    latencies = [r["latency_s"] for r in ok]
    total_cost = sum(r["cost_usd"] for r in records)

    per_case = {}
    for r in records:
        stats = per_case.setdefault(r["case_id"], {"runs": 0, "passed": 0})
        stats["runs"] += 1
        stats["passed"] += int(r["passed"])

    summary = {
        "runs": len(records),
        "errors": len(records) - len(ok),
        "pass_rate": round(len(passed) / len(records), 4) if records else 0.0,
        "input_tokens_total": sum(r["input_tokens"] for r in records),
        "output_tokens_total": sum(r["output_tokens"] for r in records),
        "output_tokens_mean_per_run": round(statistics.mean([r["output_tokens"] for r in ok]), 1) if ok else 0.0,
        "latency_p50_s": percentile(latencies, 50),
        "latency_p95_s": percentile(latencies, 95),
        "cost_total_usd": round(total_cost, 6),
        "cost_per_run_usd": round(total_cost / len(records), 6) if records else 0.0,
        "cost_per_passed_run_usd": round(total_cost / len(passed), 6) if passed else None,
        "unstable_cases": sorted(cid for cid, s in per_case.items() if 0 < s["passed"] < s["runs"]),
    }
    return summary, per_case


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run an internal LLM evaluation set and record quality, tokens, latency and cost."
    )
    parser.add_argument("--cases", required=True, help="Path to the JSONL file with test cases")
    parser.add_argument("--model", required=True, help="Exact model name or pinned snapshot to evaluate")
    parser.add_argument("--price-in", type=float, default=0.0, help="USD per 1M input tokens")
    parser.add_argument("--price-out", type=float, default=0.0, help="USD per 1M output tokens")
    parser.add_argument("--repeats", type=int, default=3, help="Runs per case, to measure variability")
    parser.add_argument("--temperature", type=float, default=None,
                        help="Sampling temperature. Sent only if given; omit it for models "
                             "that accept only their default value")
    parser.add_argument("--max-tokens", type=int, default=4096)
    parser.add_argument("--max-tokens-field", default="max_tokens",
                        help="Request field for the output limit (some APIs use max_completion_tokens)")
    parser.add_argument("--timeout", type=float, default=300.0, help="Per-request timeout in seconds")
    parser.add_argument("--out", default=None, help="Output JSON file (default: results_<model>_<timestamp>.json)")
    parser.add_argument("--save-outputs", action="store_true",
                        help="Store raw model outputs in the results file (may contain sensitive data)")
    return parser.parse_args()


def main():
    args = parse_args()
    base_url = os.environ.get("EVAL_BASE_URL")
    if not base_url:
        sys.exit("Set EVAL_BASE_URL, e.g. https://api.example.com/v1 or http://127.0.0.1:11434/v1")
    api_key = os.environ.get("EVAL_API_KEY", "")
    if args.repeats < 1:
        sys.exit("--repeats must be >= 1")

    cases = load_cases(args.cases)
    temp_label = "provider default" if args.temperature is None else args.temperature
    print(f"Loaded {len(cases)} cases, {args.repeats} run(s) each, model={args.model}, temperature={temp_label}")

    records = []
    missing_usage = 0
    for case in cases:
        checks = case.get("checks", {})
        messages = build_messages(case)
        for attempt in range(1, args.repeats + 1):
            record = {"case_id": case["id"], "attempt": attempt, "tags": case.get("tags", [])}
            try:
                text, tin, tout, latency, usage_reported = call_model(
                    base_url, api_key, args.model, messages, args
                )
            except (OSError, http.client.HTTPException, ValueError, KeyError,
                    IndexError, TypeError, AttributeError) as exc:
                record.update({
                    "status": "error", "passed": False, "failures": [],
                    "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    "input_tokens": 0, "output_tokens": 0, "latency_s": None, "cost_usd": 0.0,
                })
                records.append(record)
                print(f"[ERROR] {case['id']} #{attempt}: {record['error']}", file=sys.stderr)
                continue

            if not usage_reported:
                missing_usage += 1
            failures = run_checks(text, tout, checks)
            cost = (tin * args.price_in + tout * args.price_out) / 1_000_000
            record.update({
                "status": "ok", "passed": not failures, "failures": failures,
                "input_tokens": tin, "output_tokens": tout,
                "latency_s": round(latency, 3), "cost_usd": round(cost, 6),
            })
            if args.save_outputs:
                record["output"] = text
            records.append(record)
            label = "PASS" if not failures else "FAIL"
            print(f"[{label}] {case['id']} #{attempt} out_tokens={tout} latency={latency:.2f}s")

    if missing_usage:
        print(f"WARNING: {missing_usage} response(s) had no token usage; token and cost figures are incomplete.",
              file=sys.stderr)

    summary, per_case = summarize(records)
    all_failed = summary["errors"] == len(records)
    if all_failed:
        print("WARNING: every request failed. If the API returned HTTP 400, check --temperature "
              "and --max-tokens-field for this model.", file=sys.stderr)

    parsed = urllib.parse.urlparse(base_url)
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    result = {
        "meta": {
            "model": args.model,
            "endpoint_host": f"{parsed.scheme}://{parsed.netloc}",
            "cases_file": os.path.basename(args.cases),
            "cases_sha256": sha256_of_file(args.cases),
            "repeats": args.repeats,
            "temperature": args.temperature,
            "price_in_per_million_usd": args.price_in,
            "price_out_per_million_usd": args.price_out,
            "timestamp_utc": timestamp,
        },
        "summary": summary,
        "per_case": per_case,
        "records": records,
    }

    out_path = args.out or "results_{}_{}.json".format(re.sub(r"[^A-Za-z0-9._-]", "_", args.model), timestamp)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)

    print("\n=== Summary ===")
    for key, value in summary.items():
        print(f"{key:28} {value}")
    print(f"\nResults written to {out_path}")
    sys.exit(1 if all_failed else 0)


if __name__ == "__main__":
    main()
