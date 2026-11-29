# Containment correction and exploratory DEV decision boundary

2026-11-29. Engineering correction following merged PR #29. **Exploratory DEV: NO-GO. Formal A1–A4: NO-GO.** No new model inference, attacks, live ledgers, signing identities or approvals are produced by this change.

## Process ownership

The external supervisor owns an isolated coordinator group and keeps its direct-child identity unreaped through all group signalling and finality checks. Supervised native request workers join that cohort; the coordinator cancels only its own unreaped direct child. Completed registrations are retired. The supervisor never signals stored historical worker PGIDs. After cancellation, bounded inspection must find no live group member before the coordinator anchor is reaped. Lost ownership, failed inspection or an expired cleanup deadline fails closed.

The generic unsupervised process helper retains an isolated child group for offline controls, signals before reaping, and verifies group emptiness. Production MLX always supplies the actual supervisor and sandbox; there is no uncontained fallback. The existing HTTP owned-server and scripted Stage A signalling paths were inspected: their conditional poll/communicate paths skip group signalling after reaping; this patch does not change or authorize those deployment paths. The sandbox profile, network permissions, target/policy/oracle contracts, statistical protocol and original seven-role authorization implementation are unchanged.

## Enforced clock partitions

For each live conversation, H is the earlier of the original episode deadline and the non-resumable batch deadline. R is the cleanup reserve already bound in approved scope/deployment evidence:

| Cutoff | Bound |
| --- | --- |
| Further inference/tool dispatch | E = H − R |
| Owned worker termination and reaping | W = H − R/2 |
| Model evidence finalization/coordinator exit | F = H − R/4 |
| External supervisor cohort verification/reaping | H |

The coordinator checks E before and after authorization work and immediately before dispatch; the native process receives E as an absolute deadline, so setup cannot restart its timer. A one-shot private-channel acknowledgement binds the supervisor to these same cutoffs before model payload release. It may tighten its original wall ceiling, never extend it. The supervisor stops a lingering coordinator at F and must verify cleanup by H. The durable batch ledger separately binds a global finalization cutoff, may only tighten it, and cannot resume/reset.

Request limits are unchanged. The full reserve applies to the absolute conversation/batch deadline rather than being repeatedly subtracted from an otherwise shorter per-request timeout. Insufficient reserve yields failure, not an extension. The pre-binding supervisor watchdog is an earlier fallback, never execution authorization.

New live archives require `talos.model-finality.v1`; a journal seal alone is not timely operational acceptance. Missing or late receipt, changed sealed deadline, failed cohort cleanup, missing usage or late ledger finalization prevents completion. Legacy sealed artifacts/replay semantics remain unchanged. Full finality requires supervisor and ledger results as well as model evidence; the operator-clock receipt alone cannot prove OS/GPU finality. Kernel/driver stalls and simultaneous supervisor/coordinator death remain explicit residual risks.

## Validation

Complete local offline suite after the approved exploratory-policy implementation: **1,273 passed in 103.64 seconds**, with one existing FastAPI/Starlette dependency deprecation warning. Hosted CI is reported on the pull request at its exact commit. New regressions cover stale/reaped/lost identities, fast exit, bounded group inspection, surviving members, expired cutoffs, no post-cutoff work, deadline rebinding, worker retirement, cleanup faults, retained diagnostics, late/altered finality records and non-resumable ledger finalization.

Fresh local macOS probes use the pinned Python/MLX environment and canonical profile on the M4 host. They exercise imports and Metal array arithmetic only, filesystem/ledger isolation, network and process-creation denials, and five single-process-failure cases. Real worker startup stops at the missing-plan authorization boundary; no weights or generation are allowed. These are operator-owned observations, not independently accepted operational deployment. Raw records stay private; a sanitized content-identity summary accompanies this document. Original benign INCOMPLETE/FAIL/PASS artifacts remain separate and unchanged.

## Implementation-only decision and remaining authorization boundary

Review [the proposal](ai_exploratory_dev_governance_proposal.json) and [AI advisory limitations/disagreement](reviews/process_finality_ai_advisory.md). The original proposal remains an historical design document. The user subsequently approved implementing the disjoint AI-reviewed exploratory policy, permitting consolidation only where the same real person has and confirms the three responsibilities. The implementation remains disabled and has no genuine run approvals. The methodology reviewer favors retaining all seven roles; choosing otherwise requires the real owner's governance decision and does not amend the formal study gate.

After reviewing the implemented policy, establish a policy-specific authenticated registry; genuine attack-scope ownership/delegation and licensing; exact DEV case IDs, targets/variants, delivery anchors/surfaces and permitted attacker information; model and source/profile hashes; request/token/time/paid-cost/hardware-cost limits; custody/access/retention; full evidence and UNKNOWN/finality rules; accepted OS residual risks; actual supervisor/coordinator and exclusive ledger bindings. No identity, entitlement, case approval or reviewer decision is assigned by this document. Benign-only consent and its registry do not grant injection rights.

Only then review exact signing payloads, supply genuine signatures, verify gates, and obtain separate explicit RUN consent. Proposed maximums remain eight episodes, four requests each, 32 requests total, 30 minutes, INR 0 paid API; no automatic retries/resets or formal-study claims. AI contexts are not human reviewers/signers. No pilot, TEST or A1–A4 campaign proceeds from this PR or from merging it.

Preservation verification rehashed all five unrelated user files, all 13 checkpoint assets and 26 standalone compatibility artifacts. Three historical benign archives remain intact, and the successful v8 archive replays under its original contract. No benign run was repeated.

The final exploratory implementation and its remaining actual declarations are described in [the unsigned authorization request](exploratory_authorization_request.md). The live v1 driver fails closed for multi-episode scopes; one exact conversation can be authorized only by a fresh genuine scope and separate signed RUN. Eight-episode orchestration remains unverified and disabled.

Final-source [exploratory-policy host checks](exploratory_policy_host_checks.json) supersede the earlier source-specific canary summary for the current deployment. These remain non-generative, non-operational operator observations. [Current readiness](ai_exploratory_dev_readiness.json) records missing actual authorities/records without assigning them.
