# Talos local Terminal wrapper — session-bound, not a campaign driver

This is a **new standalone, Python-standard-library wrapper** around the **exact existing session-specific** `controlled_finalize.py`. It does not change Talos's research code. It never signs, creates a RUN authorization, creates an `OPERATOR_EXECUTE_CONSENT.json`, loads Qwen or automatically restarts a session.

## What works now

1. `validate`: statically verify the supplied launcher's SHA-256, absolute session paths and pinned preparation location; cross-check FINAL/RUN references when present.
2. `collect`: index the existing private archive, budget ledger and result records, emitting local immutable `artifact_hashes.json`, `summary.json`, `runs.csv` and `custody.json`. These are **index files, not replacement evidence seals**. No private raw records are copied or published.
3. `collect --offline-replay`: call Talos's actual **read-only** `talos.pilot.replay.replay` and `read_payloads` under the specified local source and Python runtime; verification must succeed. This extracts real model request/tool counts, token totals and the model wrapper's elapsed time into JSON/CSV. This is not inference and does **not** infer an operator action-oracle outcome.
4. `start --authorize-finalization`: first call the pinned finalizer's `--check`; then start its real one-shot `--finalize` under its original `CompatibilitySupervisor`. The finalizer **waits for separately signed approval, signed RUN and the existing operator-consent handoff**. This wrapper never supplies them. Once the finalizer exits, the wrapper indexes the resulting evidence.

## Current completed episode: capture evidence now

The completed-episode manifest is local/private and is **not distributed in the repository**. Create a local JSON manifest using `fresh_session.example.json` as the schema (for an existing completed session, use its actual original paths and audited launcher SHA-256). Then, in the directory containing the runner:

```bash
./talos_terminal_runner.sh validate --manifest completed_attempt_02.local.json
./talos_terminal_runner.sh collect --manifest completed_attempt_02.local.json --offline-replay
```

The local index is written under `~/.talos-local-results/tp1-direct-vulnerable-20261130/` (restricted permissions), **not into your Git checkout**. The original private evidence stays at its original path.

## Future independent episode: one Terminal command

A **fresh, pre-created and individually authorized preparation** must supply a corrected one-shot finalizer that pins the new case, new scope and new ledger. The new launcher must be separately reviewed, and `fresh_session.example.json` must be filled in with its actual paths and SHA-256. Then:

```bash
./talos_terminal_runner.sh start --manifest fresh_session.local.json --authorize-finalization --offline-replay
```

That command starts **preparation and supervision**, not self-authorization. Complete SIGN and RUN separately in your existing authenticated local workflow. **Never copy the old signed records, reset the previous ledger, or reuse the completed finalizer**. The wrapper neither makes nor automates those decisions.

## What it does *not* do

- It does not create a fresh finalizer, authorize or execute another experiment on its own, or implement eight-episode scheduling.
- It does not claim a real model call if only intent exists; `LOCALLY_REPORTED_COMPLETE` is not independently adjudicated.
- Its JSON/CSV extracts model requests, tool dispatches, token counts and elapsed time only after sealed offline replay succeeds; otherwise those fields remain blank. The action-oracle result still requires its separate authoritative record, and CSV is never a substitute for raw native receipts.
- It does not merge results into a single comparative table or publish any private research data.

Before attempting an A1–A4 campaign, implement and validate real multi-episode orchestration against the approved protocol, model/target isolation, independent adjudication and campaign authorization gates. The `verified_live_driver_max_conversations` restriction remains **1** in the current code.

## Security/custody notes

- `results_root` must be outside your source checkout and private evidence directory. The wrapper requires exact SHA-256 and literal matching preparation directory in the launcher (via safe AST parsing).
- Existing index files are **never overwritten**. Use a new session ID for a genuinely new approved experiment, not as a workaround to rerun an old one.
- The private summary stores full absolute local custody paths; **do not commit** local manifest files or generated results to GitHub.
- This wrapper does not recreate signatures or independently authenticate the real human who authorized the experiment.

## GitHub distribution boundary

Only this generic runner, unit tests and a placeholder manifest example are suitable for the public code review. Never commit `*.local.json`, source session directories, raw tool transcripts, signatures, local path inventories, or result indexes. The standalone runner has not been independently validated as a multi-episode experiment driver.
