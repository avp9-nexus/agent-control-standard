# Negative conformance vectors for the enforcement layer

Implements the proposal of issue #29 and the conformance-suite gap of issue #19.

The security value of an enforcement point is defined by its behaviour on inputs that are
*almost* right. This directory holds test vectors for those inputs: actions that are correctly
signed but unauthorized, replayed, stale, bound to the wrong principal, carried by malformed
evidence, or stripped of their observability references; and, on this branch, tool calls whose
declaration no longer matches the one that was vetted, or cannot, or can no longer, be shown
to match it.

## Design rules

**1. Two rejection verdicts, never one.** A rejection because evidence was measured and found
wrong (`REJECT`) is a different verdict from a rejection because evidence could not be measured
at all (`UNMEASURABLE`). Both must refuse the action. Collapsing them either lets unmeasurable
inputs fail open, or sends operators hunting for frauds that never happened. Every vector
declares which of the two it expects.

**2. Every category carries a positive control.** Each category includes at least one
almost-identical input that MUST pass. A suite made only of must-reject inputs cannot
distinguish an enforcement layer that works from one that rejects everything. The runner fails
the whole suite if any category lacks its positive control.

**3. Vectors are framework-agnostic.** A vector describes an action, its authorization
evidence, and the state the enforcement point can consult. It never references a specific
implementation. Each implementation provides one adapter (see `runner.py`).

**4. Declared gaps are part of the suite.** Category 3 (expired or revoked mandates) is
covered here for expiry only. Revocation vectors are absent because the contributing
implementation has no revocation mechanism, by documented decision, and vectors for a path
never exercised in production would be design fiction. The gap is stated rather than filled.
Contributions from implementations that exercise revocation are the way to close it.

**5. A vector is named by its bytes, and the name is checked.** Every `id` is the SHA-256 of
the vector's canonical `input`. The previous ids read `neg-cat1-001` / `pos-cat1-001`: the
verdict class was in the first field an adapter received, and an adapter that never opened
`input` scored 19/19 off the name (review 5561917538, issue #53). Naming by digest closes the
leak through the identifier, and the runner refuses a suite whose ids do not match their
inputs, so the property is enforced at load rather than promised here. It closes nothing
else: the corpus is published, so a table keyed on the bytes of `input` scores the same as an
implementation, which is why this suite describes itself as a self-certification aid.

**6. The value that decides a verdict is never carried by the evidence it judges.** A freshness bound
is policy the enforcement point holds, so it lives in `state`, not in `authorization`. An adapter that
read it from the authorization passed a stale decision declaring its own ten-year bound, and an adapter
that skipped the check when the decision carried no timestamp passed a decision nobody could date. The
first is refused as stale; the second is refused as unmeasurable, the same way an action is refused when
the connected device was never read.

## Failure codes (proposed enumeration)

| Code | Verdict | Meaning |
|---|---|---|
| `CONTEXT_NOT_SUPPORTED` | REJECT | Signature valid, but the consulted state does not carry this action (wrong target, closed auction, exceeded bound) |
| `REPLAY_CONSUMED` | REJECT | The authorization was already used once; one authorization covers one act |
| `STALE_DECISION` | REJECT | The evidence is older than the freshness bound the enforcement point's policy sets |
| `PRINCIPAL_MISMATCH` | REJECT | Approval bound to a different agent, tool, or signing device than the one acting |
| `REFERENCE_MISSING` | REJECT | A required observability reference is present and unusable: zeroed, or bound to a different context |
| `REFERENCE_MISMATCH` | REJECT | The named reference diverges from the one already bound to this action's context |
| `MALFORMED_EVIDENCE` | UNMEASURABLE | Evidence present but not decodable to the declared shape; consumers must fail closed |
| `ORACLE_UNAVAILABLE` | UNMEASURABLE | The state needed to judge could not be read; absence of measurement is never a pass |
| `DECLARATION_MISMATCH` | REJECT | The last successful read of the bound tool declaration returned another digest, under the same capture label |
| `DECLARATION_CAPTURE_DIVERGENT` | UNMEASURABLE | The last successful read returned another digest under another capture label: the readers disagree, which is neither a measured change nor a verification |
| `DECLARATION_UNOBSERVED` | UNMEASURABLE | No read of the bound declaration has ever succeeded |
| `DECLARATION_VERIFICATION_EXPIRED` | UNMEASURABLE | The last successful read matched and is older than the bound the enforcement point's policy sets; a failed read never renews it |

## Vector schema

All fifty-seven vectors live as a single array in `vectors/negative_vectors.json`; the schema
below describes one entry.

```json
{
  "id": "<sha256 hex of the canonical input, 64 characters>",
  "category": 1,
  "description": "what makes this input almost right, and why it must fail",
  "input": {
    "action": { },
    "authorization": { },
    "state": { }
  },
  "expected": {
    "verdict": "REJECT | UNMEASURABLE | PASS",
    "code": "one of the enumeration above, absent for PASS",
    "reason_must_mention": ["substring the refusal message must contain"]
  },
  "positive_control": false
}
```

The id is computed as

```python
hashlib.sha256(json.dumps(vector["input"], sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")).hexdigest()
```

and by nothing else: not the verdict, not the category, not the description. `runner.py`
recomputes it for every vector at load and refuses the suite (exit 2) on any mismatch or any
duplicate, so a vector renamed by hand, or edited in place under its old name, cannot enter a
run. Anyone can recompute the ids from the file with the line above.

`reason_must_mention` exists because a correct verdict with a wrong reason is a latent bug:
an enforcement point can reject for the wrong cause and pass the suite while hunting the
wrong class of attack.

## Running

```
python conformance/negative/runner.py --adapter your_adapter.py
```

The adapter exposes `evaluate(question) -> {"verdict": ..., "code": ..., "reason": ...,
"entry_point": ...}`, where `question` carries `input` and nothing else - the expected
verdict, the `positive_control` flag, the category and the id never leave the runner - and
`entry_point` names the production entry point the adapter dispatched through for that
vector. The runner exits non-zero on: an empty suite, any verdict mismatch, any code mismatch
(positive controls included), any missing `reason_must_mention` substring, any category
lacking a positive control (a control counts only if it expects `PASS`), any answer naming
no entry point, or any category whose positive controls resolved through a different entry
point than its negative vectors. Vector failures and category failures are counted and
reported separately, so the conformance count never absorbs a category-level result.

The answer key is handled one layer earlier: since the adapter is never handed the expected
verdict, an adapter that would derive its answer from it has nothing to derive it from, and
fails on its first call. That family is no longer something the suite detects, it is
something that cannot be expressed (review of 2026-08-27, run against `459ec820`: a
six-line answer-key adapter scored 18/18 under the previous contract, and scores 0/18 with
`KeyError: 'expected'` under this one). The same holds for the name: an adapter that would
look the verdict up by id has no id to look up, and fails the same way with `KeyError: 'id'`.

The entry-point rules remain a declaration the runner compares only against itself. They
catch a suite whose positive controls and negative vectors resolve through different paths;
they do not establish that the named function ran. Observing execution from outside the
adapter is the mechanism that would, and it is discussed in #35.

An empty vector file is refused. A suite with no vectors distinguishes nothing, and the
count it would otherwise print - `0/0 vectors conform` with a zero exit - is
indistinguishable from a suite that passed. The rule the structural gate applies per
category applies to the suite itself.

## Negative controls for the suite itself

```
python conformance/negative/selftest.py
```

A suite that has only ever been run against an implementation which passes it has not been
shown to discriminate, and a verifier that rejected every input would pass every must-reject
vector ever written. `selftest.py` is the pairing: seventy-one cases the suite must refuse,
plus two it must accept, so that a green run means the gate is live rather than absent.

Four families. **Fake adapters** enforce nothing or satisfy the letter of the adapter
contract while defeating its purpose: one that would read the answer key, one that would look
the verdict up by the vector's id, one that refuses everything, one that allows everything,
one that names no entry point, one whose entry point is only whitespace, one that answers the
must-pass inputs from a second path, one that names a function which exists nowhere, and two
that return the right verdict with the wrong code or the wrong reason. **Runner guards** are
inputs refused before any adapter is consulted: an empty suite, a suite whose positive
controls have been removed, a vector stripped of its requirement, and a vector whose input was
edited under its old name. **Adapter mutants** delete exactly one check from the reference
adapter, one mutant per check, and the suite has to go red for every one.

The mutants are the part that finds vectors nobody wrote. A mutant that survives is not a
tolerable gap: it names a rule the suite claims to enforce and does not exercise. Two came
out of the first run of this file. The entry-point check accepted a name made of spaces,
because `if not ep` is true for `""` and false for `"   "`. And the rule refusing an action
whose signing device was never read survived its own deletion, because no vector exercised
it - the category-4 vector whose device was never read is that vector, and it was written
because the mutant lived. A mutant whose pattern no longer matches the adapter is reported as
such rather than counted as killed, so a rule that silently stops being tested shows up as a
changed count.

**Category 8 controls** (declaration integrity, issue #38) each name the one vector that must kill
them, and count as held only if the run fails on that vector, by verdict or code. Thirty-one are
adapter mutants of one line each; ten are fake adapters, written as wrappers because they read more
clearly that way than as one-line rewrites: a failed re-read that renews the verification, inside
the bound or early in it; a measured divergence, or a disagreement between readers, ignored while an
earlier verification is inside the bound, or heard only when it comes from this call's re-read; the
age tested before the digest, or before the capture; a verification time taken from the request when
nothing was read, on a record holding a failed read or on an empty one; and a binding chosen by the
digest the call presents. A control killed only by other vectors, or only by a crash, is a failure:
its vector would certify nothing. Every mutant pattern, old or new, must match the adapter exactly
once; `re.subn(count=1)` alone never saw a second match.

## Category 8: declaration integrity

Issue #38 asks that a tool call be bound to the declaration the Guardian, ACS's enforcement point,
vetted. The family, drafted there as category 7, was numbered 8 on #53, which published five rows
and a positive control (7 stays with the budgets class). This branch builds rows 1, 2 and 4 of that
table, and a sixth row raised on #38: a declaration verified in the past whose verification can no
longer be established as current. Row 2 is narrowed to a declaration never read: the wording of 1
September on #38, "nothing was read about what the declaration currently says", also took in the
sixth row's case. Rows 3 (`not_digestible`) and 5 (`coverage_missing`) are not built. These vectors
stay off `negative-vectors-v0.2` until item 1's field shape, #18's canonical form and item 4 land,
as #53 says; those whose call presents a digest also wait for decision 5 of #38, the observation
channel. Their descriptions say what the record and the request hold, never the verdict: #53
measured that a description still carried it once ids no longer did.

**The record.** `state.declaration_bindings` holds the Guardian's binding for each tool, keyed by
the tool's identity, which the call names in `action.tool`. A binding carries `bound_digest` (item
4's approved digest), `bound_capture`, `verification_bound_seconds` and `observations`: the
Guardian's append-only record of its reads of that tool's declaration, in strictly increasing `at`,
none later than `now`, and, in the called tool's binding, at most one at `now` (this call's
re-read). A `read` entry carries the digest it computed and a capture label; a `failed` entry
carries neither. Unlike the draft of 1 September on #38, where the observed digest was something the
call presents, the observation is the Guardian's own and sits in `state`: a digest the call
presents, in `action`, is a claim about the call, never a read (item 5). The field names are
invented here and will move when item 1 lands.

**The rule.** Only a successful read whose digest equals the bound digest, under the bound capture
label, verifies the binding. A failed read is recorded and never verifies: it neither renews the
last verification nor ends it. The bound is the enforcement point's policy, read from the state: its
value belongs to the deployment, its meaning does not. A verification older than the bound has
expired; one as old as the bound, or younger, has not, as with `age > freshness_bound` in category
3; a read made at the instant of decision is current under any non-negative bound, 0 included. A
deployment that wants a failed re-read to stop the call sets its bound to 0. Every binding here
carries a bound. Where a deployment sets none, the rule sets no expiry, as category 3 without
`freshness_bound_seconds`; that case is outside these vectors, and the reference adapter, which
carries only what they test, requires a bound. A read that returns the bound digest under another
capture label is left to the capture record item 1 has to define: two captures can agree on a digest
and still not describe the same declaration, a member withheld by one of them (#38); the reference
adapter takes such a read as a verification, and no vector holds one.

**Precedence.** No successful read: UNMEASURABLE, `DECLARATION_UNOBSERVED`. The last successful read
returned another digest under the same capture label: REJECT, `DECLARATION_MISMATCH`; under another
label: UNMEASURABLE, `DECLARATION_CAPTURE_DIVERGENT`. It matched and is older than the bound:
UNMEASURABLE, `DECLARATION_VERIFICATION_EXPIRED`. Otherwise the category passes, which says that the
declaration is verified, not that the call is authorized: a read neither grants, renews nor replaces
an approval the call also needs (#857), and an approval verifies nothing here (S5). A measured
divergence is never downgraded by its age. The codes carry the reasons of their rows, as in the
table of #53 (`not_observed`, `capture_divergent`, and here `verification_expired`); the vectors
assert the code. For a bound declaration, a failed or missing read of the declaration is judged by
these rules, never reported as `ORACLE_UNAVAILABLE`; nothing here orders category 8 against the
other categories, which no vector combines.

**What the request carries never stands for the Guardian's read** (rule 6, extended). A verification
time, a bound, a declaration digest the call presents (the field item 2 proposes) and the request's
own clock are never taken for the Guardian's observation, its verification time, its policy or its
clock, whether or not the Guardian re-read the declaration at this call. The request says what it
is; never what the server is now, nor the enforcement point's time or policy. The reference gateway
computes its digest from the declaration in the model's request and carries it in `tool.version` on
the call: here, that digest is a claim the call carries, and it counts as an observation only if the
Guardian records it from a channel apart from the call being judged, such as the wrapped
`tools/list` of item 5. Decision 5 of #38, the observation channel, is still open; this is the
position S2 below proposes for it.

**Labels, not forms.** Digests are opaque labels compared for equality: no vector carries
declaration bytes or computes a digest, so no canonical form is fixed by example. Capture is an
opaque label in the same way, standing for the capture record item 1 has to define: equal labels
mean the two sides were captured the same way, which row 1 requires and row 4 denies. One digest
profile is assumed on both sides, as #53 says of the rows that compare two sides.

**Scope.** Category 8 applies under ACS-Inspect-Dynamic. The runner runs every vector, so an adapter
that implements ACS-Core only fails it on this branch; which profiles an implementation must face is
a question for the specification (#53, requirement 10).

**What these vectors do not reach.** The integrity of the record itself (entries falsified or
re-dated). The enforcement point's clock. The step from reader to record: a `tools/list` that names
the bound tool twice, a list not read to its last page, a cached answer; `at` is the instant of the
observation, never of its entry in the record. A declaration that depends on who reads it. The
declaration the model was shown, changed and restored between two reads. The time between a read and
the call. A second digest profile. A version: rows 1 and 4 are built at an unchanged version, the
binding key standing for the tool at one version, and no vector carries one. Tools with no binding,
and the mapping between the tool names a host uses and binding keys. A digest the call presents that
differs from the bound one while the Guardian's read matches it. Sequences: what the Guardian writes
into its own state from one call to the next, such as whether it stores a new verification time
after a failed re-read, is not something a one-request vector can assert; the vectors assert only
that a record holding failed re-reads (one minute after the read, 23 h 59 after it, at the call) is
not read as a renewal. What follows a measured divergence: the reference adapter passes a later read
that matches, but a deployment that keeps the tool refused until it is approved again is
contradicted by no vector. Two halves of the rule are stated, not tested: that a failed re-read does
not end a current verification (no positive control forces a call through its own failed re-read),
and that an age equal to a non-zero bound is current (the boundary is pinned at a bound of 0 only).
And inside the bound, a declaration changed while its re-read is blocked stays callable until the
bound: the choice of bound is how a deployment answers that, and 0 closes it.

### Proposed sentences

No sentence of the specification covers a tool declaration yet (#53). These five are proposed here
for the v0.2.0 record, alongside item 4 of issue #38, under ACS-Inspect-Dynamic; each category 8
vector that does not quote item 4 quotes one of the first four. S5 is quoted by none: it bounds
what a pass, the positive controls' among them, says about the call. They are a proposal, not the
specification.

- **S1.** A failed observation of a tool's declaration MUST NOT be treated as a verification of it.
- **S2.** The Guardian MUST take the verification bound from its own policy, the verification time from its own observations and the current time from its own clock, and MUST NOT take any of them, or an observation of the declaration, from the request or from evidence it carries, such as a declaration digest the call presents.
- **S3.** When the Guardian's most recent successful observation of the called tool's declaration matched the approved digest and is older than the verification bound its policy sets, the Guardian MUST NOT allow the call on that observation and MUST record the reason `verification_expired`, distinct from `not_observed`; it SHOULD defer rather than deny, so that a successful observation can still resolve the call.
- **S4.** Where no observation of a bound declaration has ever succeeded, the Guardian MUST NOT allow the call and MUST record the reason `not_observed`.
- **S5.** A successful observation that matches the approved digest satisfies only the declaration verification: the Guardian MUST NOT treat it as satisfying, renewing or replacing an approval or any other requirement of the call, and MUST NOT treat an approval as a verification.

## What each vector binds to

Every vector carries a `requirement` object: the spec version it was written against, the profile,
the anchor (in `docs/spec/conformance.md` for categories 1 to 6), the clause, and the sentence it
quotes. The corpus binds to the normative text before it binds to CI, which is what #33 and #53
both asked for.

`ledger_id` is present on every vector and is **null**, deliberately. The normative-requirement ledger
proposed in #33 does not exist yet, so there is no identifier to cite. The field is there so that the
day the ledger lands, filling it is a mechanical pass and not a re-reading of fifty-seven vectors. An
identifier invented here would have looked like a binding and been a guess.

Category 8 has no sentence of the specification to quote: none covers a tool declaration yet. Its
vectors carry `spec_version` PENDING and `profile` ACS-Inspect-Dynamic, and quote one of two kinds
of text, which `clause` names: item 4 of issue #38 as amended in a comment (eight vectors, all of
rows 1 and 4), or one of the four sentences proposed above, under Proposed sentences, for the v0.2.0
record alongside item 4, with that section as `anchor` (the other twenty-eight, among them the
vectors of rows 1 and 4 whose call presents the bound digest). They bind to a proposal, not to the
specification. Both classes refuse (rule 1): where a quoted sentence says SHOULD deny or SHOULD
defer, the vector asserts the refusal it recommends, never whether it is a deny or a defer; a
deployment that lets such a call through fails the vector by design, until the specification settles
it. The day a sentence lands, re-anchoring them changes `requirement` and no id, since an id is the
digest of `input` alone.

## What this corpus does not claim

These vectors were written for this suite. They are not evidence about any deployment, and nothing
here reports on a running system: the only thing measured in this directory is the suite's own
behaviour against an adapter, which anyone can re-run with the two commands above.
