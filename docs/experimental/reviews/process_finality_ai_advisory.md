# Process and deadline correction — AI advisory record

Review date: 2026-11-29 (Asia/Kolkata). Scope: fixes following merged PR #29. No Qwen loading, inference, signing or execution approval was performed for this review.

Two separate conversation contexts reviewed the working source: `/root/corrected_process_review` and `/root/corrected_deadline_review`. They inherited conversation history (`fork_turns=all`), including prior findings and known outcomes, and shared the filesystem/provider. They were not blinded, separate providers, human reviewers, adjudicators or authorized signers. Instructions identify the model family as GPT-6; exact serving model and revision were unavailable. Context separation supplies advisory checks, not research independence. This is the coordinator's record of their supplied findings and final responses, not fabricated signed review records.

## Findings and disposition

| Finding from fresh review | Correction / verification |
| --- | --- |
| Darwin fast-exit child can make `getpgid` fail during lease construction. | Lease derives group ownership from the trusted isolated spawn contract and observes direct-child exit without reaping. Actual fast-exit regression. |
| Killing/reaping only the group leader does not verify worker finality. | Bounded process inspection verifies no live cohort members before the unreaped anchor is released. Surviving-member fault regression and actual supervisor-failure probes. |
| Fixed inspection/join waits can consume the approved reserve. | Remaining absolute deadline bounds inspection, worker reaping, monitor joining and external supervisor cleanup. |
| Cleanup exceptions could discard retained streams/diagnostics. | Nested `finally` preserves available stream diagnostics and closes descriptors; cleanup fault injection. |
| Payload setup could start a new relative worker timer after execution cutoff. | Absolute execution cutoff forwarded; checked before spawn, registration/input release and stream draining. |
| Deadline rebinding could extend intermediate cutoffs. | Both supervisor and client reject a second binding. Actual handshake/retirement regression. |
| A seal alone could be mistaken for timely successful finalization. | New live archives declare a finality contract; replay requires a receipt bound to the sealed deadline. Late/missing/altered evidence fails. Historic archives retain their original contract. |
| Receipt deadline was editable outside the journal. | Validator derives the deadline from the sealed `model_finality` event, not an optional caller hint or the sidecar. |
| Timeout exception could claim reaping before it occurred. | Exception's `reaped` flag becomes true only after successful actual reaping. |

Both contexts re-read the corrections and reported no additional concrete blocker in the inspected trusted-coordinator paths. Their reports are advisory assessments, not deployment acceptance. After their last source review, a narrow additional check prevents explicit zero deadlines from being treated as unspecified defaults; regressions cover both execution and cleanup cases.

## Unresolved limits and acceptance rule

Accept operational completion only when model-evidence finalization, supervisor-owned cohort cleanup **and** durable-ledger finalization all pass within their bounds. A model archive/replay result alone never proves whole-run process finality. The sidecar timestamp is operator-clock data, not independently authenticated time; it is outside the journal seal, and must be included in the operator's retained integrity manifest. Hashes establish content identity, not clock truth or human approval.

Application checks and a runnable supervisor cannot guarantee progress through an uninterruptible filesystem/kernel/GPU operation. Simultaneous supervisor/coordinator loss, hostile administrator access, escaped malicious native code and hard host resource quotas remain outside the demonstrated guarantees. The reviewed worker is trusted pinned source; sandbox canaries do not prove arbitrary native-code isolation. A stopped or incomplete finalization is not a successful run and requires preserved incomplete evidence and review, never automatic retries.

The earlier methodology review's preference for retaining all seven genuine roles remains a real disagreement. Neither these contexts nor an AI majority resolve it. The separate exploratory governance proposal remains unapproved and inactive; formal study requirements remain unchanged.


## Subsequent implementation-only governance decision and review

The user explicitly approved exploratory-policy implementation only after PR #30 opened. No authority assignment, signature or RUN approval followed. Both same AI contexts reviewed the disjoint new policy and found missing continuation fences, custody acceptance consistency, result provenance and finalization-error accounting. Corrections halt on unsafe reset, missing/contradictory audit or UNKNOWN evidence; preserve private partial evidence; require approval by the named custodian; propagate labels through manifest/control/result/summary/replay; halt the entire batch after cleanup/recording/sealing errors; and record the post-halt budget state.

The methodology/deadline context found the existing live driver cannot establish safe multi-episode supervisor/ledger choreography. The final gate therefore rejects live scopes with multiple episodes or more than four total requests. The generic aggregate ledger remains offline-tested, not proof of an eight-episode executable pilot. Both contexts re-read these corrections and reported no further concrete bypass in the inspected source. Actual registry authentication, entitlement, deployment acceptance, signatures and RUN remain missing.

The final security context separately verified the last CLI change exports schemas only, retains commands `readiness` and `schema`, and adds no run/signing/inference command. It recomputed final adapter-source SHA-256 `bcc3db91faf646efc0ee3023421d10291de00ecac8ce27f032c8c4f7d0b6c2f8`. Exact model/revision remained unavailable. These are advisory assessments, not human review or authorization. Distinct report hashes alone cannot verify distinct contexts or actual review scope; retain the real conversation/material provenance.
