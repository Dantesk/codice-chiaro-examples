# The Launch Chart Is Not an Evaluation

Track: **AI & security** · 2026-12-11 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/il-grafico-di-lancio-non-e-una-valutazione/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7538528933277790208/)

## Internal evaluation runner: quality, tokens, latency and cost per task

Runs a set of real-world cases (JSONL) against any OpenAI-compatible endpoint, including cloud APIs, Ollama and vLLM. For every case it records the check results, token counts, latency and estimated cost, using only the Python standard library. The regex check must match the whole response, not just a single line. The temperature is sent only when you pass --temperature, because some reasoning models accept only their default value and return HTTP 400 for anything else. To try it, set EVAL_BASE_URL (and EVAL_API_KEY if needed) and run `python3 eval_runner.py --cases cases.example.jsonl --model <model> --price-in 1.50 --price-out 4.50 --repeats 3 --temperature 0`.

File: [`eval_runner.py`](./eval_runner.py)

## Sample test case set (JSONL format)

Five sample cases that illustrate the format: classification, JSON extraction, code generation, a security code review, and a case where the correct answer is "I don't know". Replace them with 50–200 real, anonymized cases taken from your own work, and keep the set private. The available checks are contains, contains_any, not_contains, regex (which must match the whole response), json_valid and max_output_tokens. For code generation, add unit tests or a human review alongside these checks.

File: [`cases.example.jsonl`](./cases.example.jsonl)

## Comparing two runs to block regressions in CI

Compares the reference (baseline) result with a run of a new model, model version or prompt. It flags drops in quality and increases in output tokens, cost per passed run and p95 latency. By default it also fails when a case that always passed on the baseline now fails, even if the overall pass rate stays within the threshold. With --no-fail-on-newly-failing, those cases are only reported. It exits with code 1 when any threshold is exceeded, so you can use it as a gate in a pipeline. To try it, run `python3 compare_runs.py results_baseline.json results_candidate.json`.

File: [`compare_runs.py`](./compare_runs.py)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
