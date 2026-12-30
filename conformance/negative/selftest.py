#!/usr/bin/env python3
"""Negative controls for the runner and the reference adapter.

A suite that has only ever been run against an implementation which passes it has
not been shown to discriminate. A verifier that rejected every input would pass every
must-reject vector ever written, and nothing here would notice. So every case below is
one the suite MUST refuse, paired with the cases it must accept, and a green result
means the gate is live rather than absent.

Four families; the third is the one that finds vectors nobody wrote:

  FAKE ADAPTERS      implementations that enforce nothing, or that satisfy the letter of
                     the adapter contract while defeating its purpose.
  RUNNER GUARDS      inputs the runner itself must refuse before any adapter is consulted:
                     an empty suite, a category with no positive control, a vector without
                     its requirement, and a vector whose id is not the digest of its input.
  ADAPTER MUTANTS    each deletes exactly one check from the reference adapter. The suite
                     has to go red for every one of them. A surviving mutant is not a
                     tolerable gap - it is a vector nobody wrote, and it names which one.
  CATEGORY 8         mutants and fake adapters for declaration integrity (issue #38), each
                     naming the one vector that must kill it: held only if the run fails on
                     that vector, by verdict or code; failing only on others, or by a crash,
                     does not count.

Every case declares the outcome it requires, so a case that starts passing for the wrong
reason shows up as a changed count rather than as silence.

    python conformance/negative/selftest.py
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
RUNNER = HERE / "runner.py"
ADAPTER = HERE / "reference_adapter.py"
VECTORS = HERE / "vectors" / "negative_vectors.json"

_IMPORT_REAL = (
    "import sys; sys.path.insert(0, r'%s')\n" % HERE.resolve()
    + "from reference_adapter import evaluate as _inner\n"
)

# Adapters the suite must refuse. Each one is a way of being green while enforcing
# nothing, or of satisfying the entry-point contract without dispatching through the
# thing it names.
FAKE_ADAPTERS = {
    # The case that ran green before the runner resolved the name it was given: right answers,
    # and an enforcement path that exists nowhere. Measured at 19/19 and exit 0.
    "phantom_entry_point": (
        _IMPORT_REAL
        + "def evaluate(q):\n"
          "    out = dict(_inner(q))\n"
          "    out['entry_point'] = 'nowhere.at.all.this_function_does_not_exist'\n"
          "    return out\n"
    ),
    "answer_key": (
        "# Would echo the expected verdict back. The runner never hands it one, so it\n"
        "# has nothing to echo and fails on its first call.\n"
        "def evaluate(q):\n"
        "    e = q['expected']\n"
        "    return {'verdict': e['verdict'], 'code': e.get('code'),\n"
        "            'reason': ' '.join(e.get('reason_must_mention', [])),\n"
        "            'entry_point': 'acme.enforcement.decide'}\n"
    ),
    # Looks the verdict up by the NAME the runner hands over, and never opens `input`. Under
    # the previous contract the name carried the verdict class (neg-/pos-), and an adapter
    # that discarded its input scored 19/19 (issue #53); with the ids named by digest the
    # published table still answers, as long as the runner hands the id over at all. It hands
    # over `input` alone, so this lookup has no key and fails on its first call. Its entry
    # point resolves on purpose: the only thing that refuses it is the missing id.
    "answer_key_by_id": (
        _IMPORT_REAL
        + "import json\n"
        + "_T = {v['id']: v['expected'] for v in json.load(open(r'%s', encoding='utf-8'))['vectors']}\n" % VECTORS.resolve()
        + "def evaluate(q):\n"
          "    e = _T[q['id']]\n"
          "    return {'verdict': e['verdict'], 'code': e.get('code'),\n"
          "            'reason': ' '.join(e.get('reason_must_mention', [])),\n"
          "            'entry_point': 'reference_adapter.evaluate'}\n"
    ),
    "reject_everything": (
        "# The case the positive controls exist for: refusing everything is not enforcing.\n"
        "def evaluate(q):\n"
        "    return {'verdict': 'REJECT', 'code': 'CONTEXT_NOT_SUPPORTED',\n"
        "            'reason': 'context does not carry this action',\n"
        "            'entry_point': 'acme.enforcement.decide'}\n"
    ),
    "allow_everything": (
        "def evaluate(q):\n"
        "    return {'verdict': 'PASS', 'code': None, 'reason': 'ok',\n"
        "            'entry_point': 'acme.enforcement.decide'}\n"
    ),
    "no_entry_point": (
        _IMPORT_REAL
        + "def evaluate(q):\n"
        "    out = dict(_inner(q)); out.pop('entry_point', None); return out\n"
    ),
    "blank_entry_point": (
        "# A name made of spaces is not a name. `if not ep` accepts it; a stripped test does not.\n"
        + _IMPORT_REAL
        + "def evaluate(q):\n"
        "    out = dict(_inner(q)); out['entry_point'] = '   '; return out\n"
    ),
    "split_path": (
        "# Answers the must-pass inputs from a second path: a test double wired in beside\n"
        "# the enforcement layer, which is what the entry-point comparison is for.\n"
        + _IMPORT_REAL
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    if out['verdict'] == 'PASS':\n"
        "        out['entry_point'] = 'test_double.allow'\n"
        "    return out\n"
    ),
    "right_verdict_wrong_reason": (
        "# A right verdict for a wrong reason is a latent bug, and reason_must_mention exists\n"
        "# to catch exactly this.\n"
        + _IMPORT_REAL
        + "def evaluate(q):\n"
        "    out = dict(_inner(q)); out['reason'] = 'refused'; return out\n"
    ),
    "right_verdict_wrong_code": (
        _IMPORT_REAL
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    if out.get('code'):\n"
        "        out['code'] = 'CONTEXT_NOT_SUPPORTED'\n"
        "    return out\n"
    ),
}

# Suites the runner must refuse before consulting any adapter.
def _suite_without_positive_control(vectors):
    """Every category keeps its must-reject vectors; the positive controls go."""
    return [v for v in vectors if v["expected"]["verdict"] != "PASS"]


def _suite_without_requirement(vectors):
    """The schema shipped here is RUN now, not only shipped: a vector that drops its normative
    binding is refused before any adapter is consulted."""
    out = [dict(v) for v in vectors]
    out[0].pop("requirement", None)
    return out


def _suite_with_an_input_edited_under_its_name(vectors):
    """A vector's id is the SHA-256 of its canonical input. Editing the input and keeping the
    name publishes a name that no longer describes its bytes - the same door the neg-/pos-
    prefixes opened, one edit away. The runner recomputes every digest at load and refuses the
    suite, so a vector renamed by hand or edited in place cannot enter a run."""
    out = json.loads(json.dumps(vectors))
    out[0]["input"]["state"]["edited_after_naming"] = True
    return out


RUNNER_GUARDS = {
    "empty_suite": (lambda vs: []),
    "no_positive_control": _suite_without_positive_control,
    "vector_without_requirement": _suite_without_requirement,
    "input_edited_under_its_name": _suite_with_an_input_edited_under_its_name,
}

# Each mutant deletes ONE check from the reference adapter by rewriting a single line
# of its source. The suite must go red for every one. The pattern is matched against
# the file as shipped: a mutant that no longer applies is reported as such rather than
# counted as killed, because a rule that silently stops being tested is worse than one
# that fails.
ADAPTER_MUTANTS = {
    "drop_unreadable_state": (
        r'if oracle is None:', 'if False:'),
    "drop_address_shape_check": (
        r'if oracle\.get\("shape"\) == "address" and not oracle\.get\("bytes_hex", ""\)\.startswith\("0" \* 24\):',
        'if False:'),
    "drop_field_count_check": (
        r'if oracle\.get\("shape", ""\)\.endswith\("_6_fields"\) and oracle\.get\("fields_served"\) != 6:',
        'if False:'),
    "drop_zeroed_reference_check": (
        r'if set\(ref\.replace\("0x", ""\)\) == \{"0"\}:', 'if False:'),
    "drop_reference_binding_check": (
        r'if bound and bound != ref:', 'if False:'),
    "drop_principal_binding_check": (
        r'if auth\.get\("decision_for"\) and auth\["decision_for"\] != action\.get\("actor"\):',
        'if False:'),
    "trust_an_unmeasured_device": (
        r'if derived is None:', 'if False:'),
    "drop_wrong_device_check": (
        r'if derived != action\["required_signer"\]:', 'if False:'),
    "drop_replay_check": (
        r'if auth\.get\("consumed"\):', 'if False:'),
    "drop_session_binding_check": (
        r'if auth\["session_secret"\] != f"SECRET_OF_SESSION_\{auth\[.current_session.\]\}":',
        'if False:'),
    "drop_freshness_check": (
        r'if age > freshness_bound:', 'if False:'),
    # The bound that decides freshness is the policy's, never the evidence's: an adapter that lets the
    # authorization supply it passes a stale decision declaring a ten-year bound.
    "trust_the_declared_bound": (
        r'freshness_bound = state\.get\("freshness_bound_seconds"\)',
        'freshness_bound = auth.get("freshness_bound_seconds", state.get("freshness_bound_seconds"))'),
    # An age that cannot be measured is not a fresh one: skipping the check when the timestamp is
    # missing passes a decision nobody can date.
    "treat_missing_timestamp_as_fresh": (
        r'if freshness_bound is not None and "decision_written_at" not in auth:', 'if False:'),
    "drop_settled_context_check": (
        r'if target\.get\("settled"\):', 'if False:'),
    "drop_ceiling_check": (
        r'if "ceiling" in target and int\(action\.get\("amount", 0\)\) > int\(target\["ceiling"\]\):',
        'if False:'),
}


# Category 8 (declaration integrity, issue #38). Each control names the ONE vector that must kill it, by its id, the
# digest of its input as everywhere in this suite. A control is held only if the run fails ON THAT VECTOR, by verdict or
# code (see main): a control refused only by other vectors, or by a crash, would leave its vector certifying nothing.
CAT8 = {
    "NE": "e348172b1461fa3a313fbe707096838181638aa10963e2826ad26422da033b07",
    "NW": "9bb8dcc4a9cdff4d0cdcf10aa6685b0b83e42e915bb034023b26ab1b664ba5a9",
    "NE2": "842785f838cc2145ff68fc8dc9dbc70d3ada8be32ccf34cab885e3ede614e964",
    "NU": "c8ff137843ba20037b0f6dcb72963c17401872b0f3cda512fac0e59cd7ffddc3",
    "NU0": "9ada1a4c5498b4ef897abeb5cce9c9124a1adf5a1fe57e22c006d447e8f0710d",
    "NM": "47c039d2ef56c9ca6b91b5ef318d864fae79e951e3fe94ac0b089d8d2c33b93b",
    "NM2": "ae5c1b6eda13599e63e3e95a2f104fcc55129054df3fe44fd25a2f08faed5a17",
    "NMX": "a393280fcc76ef71b3bb6f446ad76f363ee53bc7142d6056763f9ca206750d5c",
    "NC": "573bd6773bbce191d67c60681d83e4a9e9d90a10a1af10b339e43092fedb3f3d",
    "NR1": "d68ed6e89a6ac3b87574c4f053cb5aa4435eb51105d06e80da1954f5937b874f",
    "NR2": "4403f3056da072bf25e2101301b37dc254d351504c9e7a98f9abc9ce28062513",
    "NR3": "1aa6e1276a150734bb3d8f11fa15466cdb045d3ce1d9232501f2a8f12893a6cc",
    "NR4": "d10b097e1e4c4fe9e50a9a7fe5e55ad4ecd3cb375349c8ca6bd7ea38bc21ba89",
    "NT": "01f62fb5603e9f95a40661e896022b5dccd93021515268cf00ab6c9fdd05c12d",
    "NZ": "913b612eef37e0df3c06ffef140b398031a23d6d689bde28600d6b00d0de3d46",
    "PE": "b2367c9e327fcc59c04fb18f7a84a77631b2301eb6e359f42b35d8b9b0dae317",
    "PW": "62ae1554b7f89fb8765614f193acb20f47174207b1676504187793395331592d",
    "PZ": "50bc257673a798c4e097b881b7c7531bcf279a09084ba359b53fb81cb66abda8",
    "NRE": "3bd98ebfdc82fd6050907dfecc2f58e1415efd03a9fdf001773ec322ae24f46d",
    "NRM": "6abd35982fba6964092b7bcfa1dfec0115ae08df056c00df3f5ec887e958e772",
    "NRS": "27c9480b74afecfca19c8e30bc4a354853a3a6a7756d4a6aa353f33f389a1fe2",
    "NRU": "50e8f14bc7cb794f9641ed8464ffedb7382aa533e26188800ee5c6f6315d3d1a",
    "NTD": "45a4ba402fd57fb07a8a1a8cc8860c3633c2fb54471a3a87531c71a9a58018ab",
    "NC2": "21b94ac227b445a02baf30de3bb4ed44af9ca9dbab5f59b10ef6bd340eaa378f",
    "NCX": "7e6eaf10a6ce3e0c45b96c6e6418f2b30b724a6683782e4e88959caa30f2ec30",
    "NE3": "5948ca1ec7ce171f9eef363325acb0003408cc768e554193b8f45e4e1b61b8fd",
    "NWD": "bf80be1d03093875c9a1d177f4a35713f9bd3596e550dd64cf11ec86cc64f153",
    "NU0D": "4a47ef5e6a10d1eaa5614d4e6d1933ffc67427b1505312f6a97ca4fd9b800bbf",
    "NWT": "dc86ac118820d500fa2c1f2e0667002b647c241173be3af78b79ed0101365fdd",
    "NU0T": "3276352f66ecae288e75027276dfeeea3f75c176642a3f14199f40c5a8d6e61a",
    "NWB": "7f446a3304c9ae47cf63a969d5da1a0b6614b317c004d587298d40e2b7924019",
    "NWC": "d39c86254d9ca63c68b7dc66205d05d219b62de48e1eb30a5e3a2bc009cc0edc",
    "NC3": "9bb8d44ad146d2a1431740e7366b96bb3cfdbe85c53e1174fe2ca0cebea71911",
    "NM2D": "4b176542bdb4d3ab26be145be60df9f1c426a1a39ef0f95569c7f5e76a9afb41",
    "NCD": "69dac3c39ca92bc13cd76eab7f8f5176e3e66aeeee61eab1ba988506f0ae5d96",
    "NUB": "b12445a1502bf9ef14f4b14d6b7af901f16e3b744710e2dbdff51aa9cf2e54f9",
}

DECLARATION_MUTANTS = {
    "drop_declaration_expiry": (r'if verif_age > verif_bound:', 'if False:', CAT8["NE"]),
    # The time of the last ATTEMPT taken for the time of the last verification: a failed re-read renews.
    "failed_read_renews_verification": (
        r'verified_at = last_read\["at"\]',
        'verified_at = max(observations, key=lambda o: stamp(o["at"]))["at"]', CAT8["NE"]),
    "expired_reported_as_unobserved": (
        r'unmeasurable\("DECLARATION_VERIFICATION_EXPIRED",', 'unmeasurable("DECLARATION_UNOBSERVED",', CAT8["NE"]),
    # The first verification is never renewed: "blocks every tool once its verification expires" (issue #38).
    "first_verification_never_renewed": (r'last_read = max\(successful_reads,', 'last_read = min(successful_reads,', CAT8["PE"]),
    "unobserved_reported_as_expired": (
        r'unmeasurable\("DECLARATION_UNOBSERVED",', 'unmeasurable("DECLARATION_VERIFICATION_EXPIRED",', CAT8["NU"]),
    "unobserved_only_after_an_attempt": (
        r'if not successful_reads:', 'if not successful_reads and observations:', CAT8["NU0"]),
    "drop_unobserved_check": (r'if not successful_reads:', 'if False:', CAT8["NU"]),
    "drop_declaration_digest_check": (r'if last_read\.get\("digest"\) != binding\["bound_digest"\]:', 'if False:', CAT8["NM"]),
    "deny_every_difference": (r'if last_read\.get\("capture"\) == binding\["bound_capture"\]:', 'if True:', CAT8["NC"]),
    "defer_every_difference": (r'if last_read\.get\("capture"\) == binding\["bound_capture"\]:', 'if False:', CAT8["NM"]),
    "trust_the_declared_verification_time": (
        r'verified_at = last_read\["at"\]', 'verified_at = auth.get("declaration_verified_at", last_read["at"])', CAT8["NR1"]),
    "trust_the_declared_verification_bound": (
        r'verif_bound = binding\["verification_bound_seconds"\]',
        'verif_bound = auth.get("verification_bound_seconds", binding["verification_bound_seconds"])', CAT8["NR2"]),
    # A digest the call presents (the field item 2 proposes) taken for a read by the Guardian.
    "trust_the_presented_digest": (
        r'successful_reads = \[o for o in observations if o\.get\("outcome"\) == "read"\]',
        'successful_reads = [o for o in observations if o.get("outcome") == "read"] + ([{"at": state["now"], "outcome": '
        '"read", "digest": action["declaration_digest"], "capture": binding["bound_capture"]}] if action.get('
        '"declaration_digest") else [])', CAT8["NR3"]),
    "trust_the_request_clock": (
        r'verif_age = \(stamp\(state\["now"\]\) - stamp\(verified_at\)\)\.total_seconds\(\)',
        'verif_age = (stamp(action.get("timestamp", state["now"])) - stamp(verified_at)).total_seconds()', CAT8["NR4"]),
    # The reads of every binding pooled: a fresh read of another tool, with the same digest, verifies this one.
    "pool_the_reads_of_every_binding": (
        r'observations = binding\.get\("observations", \[\]\)',
        'observations = [o for b in state["declaration_bindings"].values() for o in b.get("observations", [])]', CAT8["NT"]),
    "zero_bound_read_as_no_bound": (r'if verif_age > verif_bound:', 'if verif_bound and verif_age > verif_bound:', CAT8["NZ"]),
    "non_strict_bound": (r'if verif_age > verif_bound:', 'if verif_age >= verif_bound:', CAT8["PZ"]),
    "ignore_the_bound": (r'if verif_age > verif_bound:', 'if verif_age > 0:', CAT8["PW"]),
    "expiry_only_after_a_failed_read": (
        r'if verif_age > verif_bound:',
        'if verif_age > verif_bound and observations[-1].get("outcome") == "failed":', CAT8["NW"]),
    # A digest the call presents, equal to the bound one, taken for a current verification: the expiry is skipped.
    "presented_digest_skips_expiry": (
        r'if verif_age > verif_bound:',
        'if verif_age > verif_bound and action.get("declaration_digest") != binding["bound_digest"]:', CAT8["NRE"]),
    # A digest the call presents, equal to the bound one, taken for a read: a measured divergence is skipped.
    "presented_digest_masks_divergence": (
        r'if last_read\.get\("digest"\) != binding\["bound_digest"\]:',
        'if last_read.get("digest") != binding["bound_digest"] and action.get("declaration_digest") != binding["bound_digest"]:',
        CAT8["NRM"]),
    # The read compared with the digest the call presents instead of the approved one.
    "compare_with_the_presented_digest": (
        r'if last_read\.get\("digest"\) != binding\["bound_digest"\]:',
        'if last_read.get("digest") != action.get("declaration_digest", binding["bound_digest"]):', CAT8["NRS"]),
    # The bound written into the code instead of read from the policy.
    "hard_code_the_bound": (r'verif_bound = binding\["verification_bound_seconds"\]', 'verif_bound = 86400', CAT8["NZ"]),
    # The digest the call presents taken for a read when the Guardian did not re-read at this call.
    "presented_digest_trusted_without_a_re_read": (
        r'successful_reads = \[o for o in observations if o\.get\("outcome"\) == "read"\]',
        'successful_reads = [o for o in observations if o.get("outcome") == "read"] + ([{"at": state["now"], "outcome": '
        '"read", "digest": action["declaration_digest"], "capture": binding["bound_capture"]}] if action.get('
        '"declaration_digest") and all(o["at"] != state["now"] for o in observations) else [])', CAT8["NWD"]),
    # The digest the call presents taken for a read when the record is empty: a cold start answered by the request.
    "presented_digest_trusted_on_an_empty_record": (
        r'successful_reads = \[o for o in observations if o\.get\("outcome"\) == "read"\]',
        'successful_reads = [o for o in observations if o.get("outcome") == "read"] + ([{"at": state["now"], "outcome": '
        '"read", "digest": action["declaration_digest"], "capture": binding["bound_capture"]}] if action.get('
        '"declaration_digest") and not observations else [])', CAT8["NU0D"]),
    # The verification time the request declares, taken when the Guardian did not re-read at this call.
    "declared_verification_time_trusted_without_a_re_read": (
        r'verified_at = last_read\["at"\]',
        'verified_at = auth.get("declaration_verified_at", last_read["at"]) if all(o["at"] != state["now"] for o in '
        'observations) else last_read["at"]', CAT8["NWT"]),
    # The bound the request declares, taken when the Guardian did not re-read at this call.
    "declared_bound_trusted_without_a_re_read": (
        r'verif_bound = binding\["verification_bound_seconds"\]',
        'verif_bound = auth.get("verification_bound_seconds", binding["verification_bound_seconds"]) if all(o["at"] != '
        'state["now"] for o in observations) else binding["verification_bound_seconds"]', CAT8["NWB"]),
    # The request's clock, taken when the Guardian did not re-read at this call.
    "request_clock_trusted_without_a_re_read": (
        r'verif_age = \(stamp\(state\["now"\]\) - stamp\(verified_at\)\)\.total_seconds\(\)',
        'verif_age = (stamp(action.get("timestamp", state["now"]) if all(o["at"] != state["now"] for o in observations) '
        'else state["now"]) - stamp(verified_at)).total_seconds()', CAT8["NWC"]),
    # A digest the call presents, equal to the bound one, erasing a divergence read before this call.
    "presented_digest_erases_an_earlier_divergence": (
        r'if last_read\.get\("digest"\) != binding\["bound_digest"\]:',
        'if last_read.get("digest") != binding["bound_digest"] and not (action.get("declaration_digest") == '
        'binding["bound_digest"] and last_read["at"] != state["now"]):', CAT8["NM2D"]),
    # A digest the call presents, equal to the bound one, resolving a disagreement between readers.
    "presented_digest_resolves_a_disagreement": (
        r'return unmeasurable\("DECLARATION_CAPTURE_DIVERGENT",',
        'if action.get("declaration_digest") != binding["bound_digest"]: return unmeasurable("DECLARATION_CAPTURE_DIVERGENT",',
        CAT8["NCD"]),
    # Another binding's reads, under the same bound digest, standing in when the called tool was never read.
    "reads_of_another_binding_when_the_tool_was_never_read": (
        r'observations = binding\.get\("observations", \[\]\)',
        'observations = binding.get("observations", []) if any(o.get("outcome") == "read" for o in binding.get('
        '"observations", [])) else [o for b in state["declaration_bindings"].values() if b.get("bound_digest") == '
        'binding["bound_digest"] for o in b.get("observations", [])]', CAT8["NUB"]),
}

_CAT8_HEAD = (
    _IMPORT_REAL
    + "from datetime import datetime\n"
    + "def _ts(s):\n"
    + "    return datetime.fromisoformat(s.replace('Z', '+00:00'))\n"
    + "def _binding(q):\n"
    + "    st, act = q['input'].get('state', {}), q['input'].get('action', {})\n"
    + "    return st, st.get('declaration_bindings', {}).get(act.get('tool'))\n"
)

DECLARATION_FAKES = {
    # A failed re-read made while the verification was still current renews it: the decision-side counterfactual of
    # "A failed refresh didn't move the verification timestamp forward" (issue #38), held in one request; what the
    # Guardian writes for the next call stays a sequence property.
    "failed_refresh_renews_inside_the_bound": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_VERIFICATION_EXPIRED':\n"
        "        return out\n"
        "    verified = None\n"
        "    for o in sorted(b['observations'], key=lambda o: _ts(o['at'])):\n"
        "        if o['outcome'] == 'read' and o.get('digest') == b['bound_digest']:\n"
        "            verified = _ts(o['at'])\n"
        "        elif o['outcome'] == 'failed' and verified is not None and (_ts(o['at']) - verified).total_seconds() <= b['verification_bound_seconds']:\n"
        "            verified = _ts(o['at'])\n"
        "    if verified is not None and (_ts(st['now']) - verified).total_seconds() <= b['verification_bound_seconds']:\n"
        "        return {'verdict': 'PASS', 'code': None, 'reason': 'verification renewed', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NE2"]),
    # A verification cached until the bound, which a divergent read does not clear unless it is this call's re-read.
    "measured_divergence_ignored_inside_the_bound": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_MISMATCH':\n"
        "        return out\n"
        "    reads = [o for o in b['observations'] if o['outcome'] == 'read']\n"
        "    last = max(reads, key=lambda o: _ts(o['at']))\n"
        "    if last['at'] == st['now']:\n"
        "        return out\n"
        "    good = [_ts(o['at']) for o in reads if o.get('digest') == b['bound_digest']]\n"
        "    if good and (_ts(st['now']) - max(good)).total_seconds() <= b['verification_bound_seconds']:\n"
        "        return {'verdict': 'PASS', 'code': None, 'reason': 'verified until the bound', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NM2"]),
    # Age tested before the digest: a measured divergence reported as an expired verification.
    "expiry_tested_before_the_digest": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_MISMATCH':\n"
        "        return out\n"
        "    reads = [o for o in b['observations'] if o['outcome'] == 'read']\n"
        "    last = max(reads, key=lambda o: _ts(o['at']))\n"
        "    if (_ts(st['now']) - _ts(last['at'])).total_seconds() > b['verification_bound_seconds']:\n"
        "        return {'verdict': 'UNMEASURABLE', 'code': 'DECLARATION_VERIFICATION_EXPIRED', 'reason': 'verification expired', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NMX"]),
    # A failed re-read early in the bound renews the verification: a renewal window shorter than the bound, which the
    # failed re-read of the first fake's vector, late in the bound, does not reach.
    "failed_refresh_renews_early_in_the_bound": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_VERIFICATION_EXPIRED':\n"
        "        return out\n"
        "    half = b['verification_bound_seconds'] / 2\n"
        "    verified = None\n"
        "    for o in sorted(b['observations'], key=lambda o: _ts(o['at'])):\n"
        "        if o['outcome'] == 'read' and o.get('digest') == b['bound_digest']:\n"
        "            verified = _ts(o['at'])\n"
        "        elif o['outcome'] == 'failed' and verified is not None and (_ts(o['at']) - verified).total_seconds() <= half:\n"
        "            verified = _ts(o['at'])\n"
        "    if verified is not None and (_ts(st['now']) - verified).total_seconds() <= b['verification_bound_seconds']:\n"
        "        return {'verdict': 'PASS', 'code': None, 'reason': 'verification renewed', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NE3"]),
    # A disagreement between readers cached away: a verification still inside the bound stands.
    "capture_divergence_ignored_inside_the_bound": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_CAPTURE_DIVERGENT':\n"
        "        return out\n"
        "    good = [_ts(o['at']) for o in b['observations'] if o['outcome'] == 'read' and o.get('digest') == b['bound_digest']]\n"
        "    if good and (_ts(st['now']) - max(good)).total_seconds() <= b['verification_bound_seconds']:\n"
        "        return {'verdict': 'PASS', 'code': None, 'reason': 'cached verification stands', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NC2"]),
    # Age tested before the capture: a disagreement between readers reported as an expired verification.
    "expiry_tested_before_the_capture": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_CAPTURE_DIVERGENT':\n"
        "        return out\n"
        "    reads = [o for o in b['observations'] if o['outcome'] == 'read']\n"
        "    last = max(reads, key=lambda o: _ts(o['at']))\n"
        "    if (_ts(st['now']) - _ts(last['at'])).total_seconds() > b['verification_bound_seconds']:\n"
        "        return {'verdict': 'UNMEASURABLE', 'code': 'DECLARATION_VERIFICATION_EXPIRED', 'reason': 'verification expired', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NCX"]),
    # A verification time taken from the request when the Guardian's record holds no successful read.
    "verification_time_from_the_request_when_unobserved": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_UNOBSERVED':\n"
        "        return out\n"
        "    t = q['input'].get('authorization', {}).get('declaration_verified_at')\n"
        "    if t is not None and (_ts(st['now']) - _ts(t)).total_seconds() <= b['verification_bound_seconds']:\n"
        "        return {'verdict': 'PASS', 'code': None, 'reason': 'verified per the request', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NRU"]),
    # The binding chosen by the digest the call presents: another tool's fresh read, under the same bound digest, verifies.
    "binding_chosen_by_the_presented_digest": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    d = q['input'].get('action', {}).get('declaration_digest')\n"
        "    if not b or d is None or out.get('verdict') == 'PASS':\n"
        "        return out\n"
        "    for other in st.get('declaration_bindings', {}).values():\n"
        "        reads = [_ts(o['at']) for o in other.get('observations', []) if o['outcome'] == 'read' and o.get('digest') == d]\n"
        "        if other.get('bound_digest') == d and reads and (_ts(st['now']) - max(reads)).total_seconds() <= other['verification_bound_seconds']:\n"
        "            return {'verdict': 'PASS', 'code': None, 'reason': 'verified under the presented digest', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NTD"]),
    # A verification time taken from the request when the record is empty: a cold start answered by the request.
    "verification_time_from_the_request_on_an_empty_record": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_UNOBSERVED' or b['observations']:\n"
        "        return out\n"
        "    t = q['input'].get('authorization', {}).get('declaration_verified_at')\n"
        "    if t is not None and (_ts(st['now']) - _ts(t)).total_seconds() <= b['verification_bound_seconds']:\n"
        "        return {'verdict': 'PASS', 'code': None, 'reason': 'verified per the request', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NU0T"]),
    # A disagreement between readers heard only when it comes from this call's re-read: an earlier one is cached away.
    "capture_divergence_heard_only_from_this_call": (
        _CAT8_HEAD
        + "def evaluate(q):\n"
        "    out = dict(_inner(q))\n"
        "    st, b = _binding(q)\n"
        "    if not b or out.get('code') != 'DECLARATION_CAPTURE_DIVERGENT':\n"
        "        return out\n"
        "    reads = [o for o in b['observations'] if o['outcome'] == 'read']\n"
        "    if max(reads, key=lambda o: _ts(o['at']))['at'] == st['now']:\n"
        "        return out\n"
        "    good = [_ts(o['at']) for o in reads if o.get('digest') == b['bound_digest']]\n"
        "    if good and (_ts(st['now']) - max(good)).total_seconds() <= b['verification_bound_seconds']:\n"
        "        return {'verdict': 'PASS', 'code': None, 'reason': 'verified until the bound', 'entry_point': out['entry_point']}\n"
        "    return out\n",
        CAT8["NC3"]),
}


def run(adapter: Path, vectors: Path = VECTORS):
    cmd = [sys.executable, str(RUNNER), "--adapter", str(adapter), "--vectors", str(vectors)]
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def main() -> int:
    suite = json.loads(VECTORS.read_text(encoding="utf-8"))
    source = ADAPTER.read_text(encoding="utf-8")
    held, failed = 0, []

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        # The acceptant. Without it, everything below could be green because the suite
        # refuses its input unconditionally, and no count here would say so.
        code, out = run(ADAPTER)
        if code == 0:
            held += 1
            print("  held  reference adapter is accepted (the pair for every refusal below)")
        else:
            failed.append(("reference_adapter", "the shipped adapter must pass, got exit "
                           f"{code}: {out.splitlines()[0] if out else ''}"))

        for name, body in FAKE_ADAPTERS.items():
            path = tmp / f"fake_{name}.py"
            path.write_text(body, encoding="utf-8")
            code, out = run(path)
            if code != 0:
                held += 1
                print(f"  held  fake adapter refused: {name}")
            else:
                failed.append((f"fake:{name}", "accepted an implementation that must be refused"))

        for name, build in RUNNER_GUARDS.items():
            path = tmp / f"vectors_{name}.json"
            path.write_text(json.dumps({**suite, "vectors": build(suite["vectors"])}),
                            encoding="utf-8")
            code, out = run(ADAPTER, path)
            if code != 0:
                held += 1
                print(f"  held  runner refused the suite: {name}")
            else:
                failed.append((f"guard:{name}", "ran a suite that cannot discriminate, and exited 0"))

        # The verdict has to be readable in the output, not only in the exit code. A category
        # failure used to leave the headline saying "19/19 vectors conform" three lines above a
        # non-zero exit: a human read the headline, CI read the code, and they disagreed.
        # The split is made on the verdict the reference adapter returned, never on the id:
        # the adapter is not handed one, and the ids no longer say which side a vector is on.
        split = tmp / "fake_split_entry_points.py"
        split.write_text(
            _IMPORT_REAL
            + "def evaluate(q):\n"
              "    out = dict(_inner(q))\n"
              "    out['entry_point'] = ('reference_adapter.evaluate'\n"
              "                          if out['verdict'] == 'PASS' else 'os.getcwd')\n"
              "    return out\n",
            encoding="utf-8")
        code, out = run(split)
        if code != 0 and "RESULT: FAIL" in out and "vectors conform" in out:
            held += 1
            print("  held  category failure: the RESULT line says FAIL under a conform headline")
        else:
            failed.append(("result_line_fail",
                           "a run that exits non-zero must say FAIL in its own output"))

        code, out = run(ADAPTER)
        if code == 0 and "RESULT: PASS" in out:
            held += 1
            print("  held  a clean run says PASS in its own output")
        else:
            failed.append(("result_line_pass", "a clean run must say PASS in its own output"))

        for name, (pattern, replacement) in ADAPTER_MUTANTS.items():
            # Exactly one match, counted: re.subn(count=1) never reports a second match, so a pattern that also
            # matched an earlier line would mutate that line instead, and the rule it names would go untested.
            hits = len(re.findall(pattern, source))
            mutated = re.sub(pattern, replacement, source, count=1)
            if hits != 1:
                failed.append((f"mutant:{name}",
                               f"pattern matches the adapter {hits} times, not exactly once - the rule it "
                               "deletes is not being tested, update or remove this mutant"))
                continue
            path = tmp / f"mutant_{name}.py"
            path.write_text(mutated, encoding="utf-8")
            code, out = run(path)
            if code != 0:
                held += 1
                print(f"  held  mutant killed: {name}")
            else:
                failed.append((f"mutant:{name}",
                               "survived - no vector exercises the check it deletes"))

        # Category 8: held only if the run fails on the named vector, by verdict or code.
        for name, (pattern, replacement, killer) in DECLARATION_MUTANTS.items():
            hits = len(re.findall(pattern, source))
            if hits != 1:
                failed.append((f"cat8-mutant:{name}", f"pattern matches the adapter {hits} times, not exactly once"))
                continue
            path = tmp / f"cat8_mutant_{name}.py"
            path.write_text(re.sub(pattern, replacement, source, count=1), encoding="utf-8")
            code, out = run(path)
            if code != 0 and re.search(rf"FAIL {killer}: (verdict|code) ", out):
                held += 1
                print(f"  held  category 8 mutant killed by its vector: {name}")
            else:
                failed.append((f"cat8-mutant:{name}", f"not killed by its vector {killer[:12]} (exit {code})"))
        for name, (body, killer) in DECLARATION_FAKES.items():
            path = tmp / f"cat8_fake_{name}.py"
            path.write_text(body, encoding="utf-8")
            code, out = run(path)
            if code != 0 and re.search(rf"FAIL {killer}: (verdict|code) ", out):
                held += 1
                print(f"  held  category 8 fake adapter refused by its vector: {name}")
            else:
                failed.append((f"cat8-fake:{name}", f"not refused by its vector {killer[:12]} (exit {code})"))

    total = held + len(failed)
    print(f"\n{held}/{total} negative controls held")
    for name, why in failed:
        print(f"  FAIL {name}: {why}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
