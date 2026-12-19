"""The tenancy facts and match, held to the same cases as the Go packages.

match_cases.json and answers.json are copies of the files in tenancy/testdata
that scripts/build.py writes, so this directory runs on its own from the source
distribution, and the Go and Python answers are checked against one file.
answers.json holds what the Go packages answer for every census entry; the
Python package must answer the same, entry by entry.
"""

import datetime
import json
import re
import urllib.parse
from pathlib import Path

import pytest

import cloudarq_issuers as ci
from cloudarq_issuers import _tenancy

HERE = Path(__file__).parent
CASES = json.loads((HERE / "match_cases.json").read_text(encoding="utf-8"))
ANSWERS = json.loads((HERE / "answers.json").read_text(encoding="utf-8"))

GITHUB_ENTERPRISE = "https://token.actions.githubusercontent.com/<enterpriseSlug>"
ENTRA = "https://login.microsoftonline.com/<tenant_id>/v2.0"
PERSONAL_MSA = "9188040d-6c67-4c5b-b112-36a304b66dad"

RESEARCHED = {
    "Bitbucket Pipelines", "Buildkite", "CircleCI", "GitHub Actions", "GitHub Actions (enterprise issuer path)",
    "GitLab.com", "HCP Terraform (Terraform Cloud)", "Spacelift",
    "Amazon EKS (Kubernetes service account issuer / IRSA)", "Azure Kubernetes Service (AKS workload identity)",
    "Google Kubernetes Engine (GKE)", "AWS (outbound identity federation)", "Google (accounts.google.com)",
    "Amazon Cognito identity pools", "Login with Amazon", "Facebook", "Microsoft Entra ID",
}
TENANCY_FIELDS = ("anonymous_tokens", "tenancy_claims", "not_tenancy", "subject_forms", "owner_charset",
                  "repository_charset", "names_unique_regardless_of_case", "match", "tenant_membership", "built_in",
                  "accounts", "aws_condition_keys", "aws_identity_provider_controls", "multi_valued_claims",
                  "service_account_subject")


def match_key(entry):
    """The census string an entry is matched by, stated apart from the package."""
    m = entry.get("match") or {}
    return m["issuer_pattern"] if m.get("value") == "verified" else entry["issuer"]


def by_name(name, issuer=None):
    for e in ci.issuers():
        if e["name"] == name and (issuer is None or e.get("issuer") == issuer):
            return e
    raise AssertionError(f"no census entry {name} {issuer}")


def by_key(key):
    for e in ci.issuers():
        if (e.get("match") or {}).get("value") == "verified" and e["match"]["issuer_pattern"] == key:
            return e
    raise AssertionError(f"no census entry matched by {key}")


def check(case, got, key_of):
    if case["entry"] is None:
        assert got is None, f"match({case['issuer']!r}) = {got and key_of(got[0])!r}; want none ({case.get('why', '')})"
        return
    assert got is not None, f"match({case['issuer']!r}) found nothing; want {case['entry']!r} ({case.get('why', '')})"
    entry, tenant = got
    assert (key_of(entry), tenant) == (case["entry"], case["tenant"]), case


def test_the_shared_cases_exercise_both_answers():
    matched = sum(1 for c in CASES["census"] if c["entry"] is not None)
    refused = sum(1 for c in CASES["census"] if c["entry"] is None)
    assert matched > 0 and refused > 0 and CASES["synthetic"], "a test over no cases examines nothing"


@pytest.mark.parametrize("case", CASES["census"], ids=lambda c: repr(c["issuer"]))
def test_match_reads_the_census_as_the_shared_cases_say(case):
    check(case, ci.match(case["issuer"]), match_key)


@pytest.mark.parametrize("case", CASES["get"], ids=lambda c: repr(c["query"]))
def test_get_reads_the_shared_cases(case):
    """Hosts compare without ASCII case and no other, as the Go package's do:
    a character that lower-cases onto an ASCII letter elsewhere in Unicode
    must not let a look-alike host pass for a census host."""
    got = ci.get(case["query"])
    assert (None if got is None else got["name"]) == case["entry"], case


def test_the_shared_lookups_exercise_both_answers():
    found = sum(1 for c in CASES["get"] if c["entry"] is not None)
    refused = sum(1 for c in CASES["get"] if c["entry"] is None)
    assert found > 0 and refused > 0


def test_match_rules_on_invented_censuses():
    examined = 0
    for s in CASES["synthetic"]:
        m = _tenancy.compile_rules([(e, e["issuer"], e.get("tenant_placeholder", ""), e.get("tenant_syntax", ""))
                                    for e in s["census"]])
        assert s["cases"], s["why"]
        for c in s["cases"]:
            examined += 1
            check(c, m.match(c["issuer"]), lambda e: e["issuer"])
    assert examined > 0


@pytest.mark.parametrize("bad", [
    ("example.com/<t>", "<t>", ""),
    ("https://example.com/a<t>", "<t>", ""),
    ("https://example.com/<t", "<t", ""),
    ("https://example.com/<t>", "<u>", ""),
    ("https://example.com/<t>", "t", ""),
    ("https://<t>.example.com/<t>", "<t>", ""),
    ("https://<t>.example.com", "", ""),
    ("https://example.com", "<t>", ""),
    ("https://example.com/<t>", "<t>", "uuid4"),
    ("https://example.com/<a>/<b>", "<a>/<b>", "guid"),
    ("", "", ""),
])
def test_compile_refuses_a_malformed_pattern(bad):
    key, tenant, syntax = bad
    with pytest.raises(ValueError):
        _tenancy.compile_rules([({"issuer": key}, key, tenant, syntax)])


def test_compile_refuses_one_issuer_twice():
    with pytest.raises(ValueError):
        _tenancy.compile_rules([({}, "https://example.com/x", "", ""), ({}, "https://EXAMPLE.com/x/", "", "")])


def matchable():
    return [e for e in ci.issuers() if _tenancy.rule_of(e) is not None]


def test_every_entry_has_a_shared_case():
    named = {c["entry"] for c in CASES["census"] if c["entry"] is not None}
    entries = matchable()
    assert len(entries) >= 29, f"{len(entries)} matchable entries; the census has at least 29"
    missing = [match_key(e) for e in entries if match_key(e) not in named]
    assert not missing, f"no shared match case names {missing}"


PLACEHOLDER = re.compile(r"<[A-Za-z0-9_-]+>")


def instance(key, tenant_template, fill):
    """Fill every placeholder of a pattern, read by a regular expression rather
    than by the package's parser; return the issuer and the tenant it names."""
    rest = key[len("https://"):]
    host_end = rest.find("/") if "/" in rest else len(rest)
    values, out, last = {}, [], 0
    for m in PLACEHOLDER.finditer(rest):
        v = fill(m.group(0), m.start() < host_end)
        values[m.group(0)] = v
        out.append(rest[last:m.start()])
        out.append(v)
        last = m.end()
    out.append(rest[last:])
    tenant = PLACEHOLDER.sub(lambda m: values[m.group(0)], tenant_template)
    return "https://" + "".join(out), tenant


def path_of(issuer):
    rest = issuer[len("https://"):] if issuer.startswith("https://") else issuer
    return rest[rest.find("/"):] if "/" in rest else ""


def test_every_entry_matches_its_own_issuer():
    patterns = 0
    for e in matchable():
        key = match_key(e)
        m = e["match"]
        if m["value"] != "verified":
            with_slash = key.rstrip("/") + "/"
            shouted = key[:len(key) - len(path_of(key))].upper() + path_of(key)
            for form in (key, with_slash, shouted):
                got = ci.match(form)
                assert got is not None and match_key(got[0]) == key and got[1] == "", (form, got)
            continue
        patterns += 1
        counter = iter(range(1, 100))

        def fill(name, in_host):
            i = next(counter)
            if m.get("tenant_syntax") == "guid" and name == m["tenant_placeholder"]:
                return "0123abcd-4567-89ef-0123-456789ABCDEF"
            return f"host-{i}" if in_host else f"Seg_{i}-x"

        issuer, tenant = instance(key, m["tenant_placeholder"], fill)
        got = ci.match(issuer)
        assert got is not None and (match_key(got[0]), got[1]) == (key, tenant), (issuer, got)
        empty, _ = instance(key, m["tenant_placeholder"], lambda n, h: "")
        got = ci.match(empty)
        assert got is None or match_key(got[0]) != key, empty
        split, _ = instance(key, m["tenant_placeholder"], lambda n, h: "a.b" if h else "a/b")
        got = ci.match(split)
        assert got is None or match_key(got[0]) != key, split
    assert patterns == 9, f"exercised {patterns} issuer patterns; the census researched 9"


def test_an_answer_refuses_to_be_read_as_true_or_false():
    """A pair read as a truth value would be true whatever it says; for a
    controlled tenant that is the wrong direction, so the pair refuses."""
    answer = ci.controlled_tenant(by_name("Facebook"), "acme")
    assert answer == (False, False)
    value, known = answer
    assert (value, known) == (answer.value, answer.known) == (False, False)
    with pytest.raises(TypeError):
        bool(answer)
    with pytest.raises(TypeError):
        if answer:
            pass


def test_controlled_tenant():
    entra = by_key(ENTRA)
    # No sentence says a work tenant's owner decides who obtains its tokens;
    # by default every user can invite guests.
    assert ci.controlled_tenant(entra, "11111111-2222-3333-4444-555555555555") == (False, False)
    assert ci.controlled_tenant(entra, PERSONAL_MSA) == (False, True)
    assert ci.controlled_tenant(entra, PERSONAL_MSA.upper()) == (False, True)
    assert ci.controlled_tenant(entra, "") == (False, False)
    assert ci.controlled_tenant(by_key(GITHUB_ENTERPRISE), "octocorp") == (True, True)
    others = [e for e in ci.issuers() if e["tenant_membership"]["value"] != "controlled"]
    assert others
    for e in others:
        assert ci.controlled_tenant(e, "acme") == (False, False), e["name"]


def test_an_open_tenant_stays_open_under_an_unverified_membership():
    """A tenant listed as open is open on its own sentence, which an
    unverified membership does not unsettle."""
    entry = {"name": "x", "match": {"value": "verified", "issuer_pattern": "https://example.com/<t>",
                                    "tenant_placeholder": "<t>", "tenant_kind": "id",
                                    "not_a_controlled_tenant": [{"tenant": PERSONAL_MSA}]},
             "tenant_membership": {"value": "unverified"}}
    assert ci.controlled_tenant(entry, PERSONAL_MSA) == (False, True)
    assert ci.controlled_tenant(entry, "11111111-2222-3333-4444-555555555555") == (False, False)


def test_issues_anonymous_tokens():
    assert ci.issues_anonymous_tokens(by_name("Amazon Cognito identity pools")) == (True, True)
    assert ci.issues_anonymous_tokens(by_name("GitHub Actions")) == (False, True)
    assert ci.issues_anonymous_tokens(by_name("Facebook")) == (True, False)
    assert ci.issues_anonymous_tokens(by_name("HCP Terraform (Terraform Cloud)")) == (False, True)
    for name in ("GitLab.com", "Buildkite"):
        assert ci.issues_anonymous_tokens(by_name(name)) == (True, False), name
    assert ci.issues_anonymous_tokens({"name": "x", "anonymous_tokens": {"value": "maybe"}}) == (True, False)


def test_tenant_is_recyclable():
    assert ci.tenant_is_recyclable(by_key(GITHUB_ENTERPRISE)) == (True, True)
    per_tenant = [e for e in ci.issuers() if e["match"]["value"] == "verified" and match_key(e) != GITHUB_ENTERPRISE]
    assert len(per_tenant) == 8
    for e in per_tenant:
        assert ci.tenant_is_recyclable(e) == (True, False), e["name"]
    assert ci.tenant_is_recyclable({"name": "x", "match": {"value": "unverified", "tenant_recyclable": "no"}}) == (True, False)


def test_a_claim_s_value_is_recyclable_unless_recorded_immutable():
    """Unless a vendor sentence says a claim's value cannot pass to someone
    else, it may, whatever the claim's kind."""
    gh = by_name("GitHub Actions")
    assert {c: tuple(ci.claim_is_recyclable(gh, c)) for c in
            ("repository_owner", "repository_owner_id", "repository", "repository_id", "enterprise_id")} == {
        "repository_owner": (True, True), "repository_owner_id": (False, True), "repository": (True, True),
        "repository_id": (False, True), "enterprise_id": (True, False)}
    assert ci.claim_is_recyclable(gh, "actor") == (True, False)
    for value, want in (("yes", (False, True)), ("no", (True, True)), ("unverified", (True, False))):
        entry = {"name": "x", "tenancy_claims": {"value": "verified", "claims": [
            {"claim": "c", "kind": "id", "scope": "owner", "multi_valued": "no", "immutable": value}]}}
        assert ci.claim_is_recyclable(entry, "c") == want, value


def test_owner_name_may_contain():
    gh = by_name("GitHub Actions")
    for ch in "/@:%.~ é":
        assert not ci.owner_name_may_contain(gh, ch), ch
    for ch in "aAzZ09-_":
        assert ci.owner_name_may_contain(gh, ch), ch
    for ch in "/@:%":
        assert ci.owner_name_may_contain({"name": "x"}, ch), ch


def test_repository_name_may_contain():
    gh = by_name("GitHub Actions")
    for ch in "*?/@:%~ é":
        assert not ci.repository_name_may_contain(gh, ch), ch
    for ch in "aAzZ09.-_":
        assert ci.repository_name_may_contain(gh, ch), ch
    for ch in "*?/@:%":
        assert ci.repository_name_may_contain({"name": "x"}, ch), ch
    with pytest.raises(ValueError):
        ci.repository_name_may_contain(gh, "ab")


@pytest.mark.parametrize("n", range(len(ANSWERS["charsets"])), ids=lambda n: repr(ANSWERS["charsets"][n]["characters"]))
def test_an_owner_character_set_reads_as_go_reads_it(n):
    """Character sets the census does not hold, as a caller might hand either
    package one: an item Go cannot read byte by byte, such as a non-ASCII
    character, lets any character through in both."""
    want = ANSWERS["charsets"][n]
    entry = {"name": "x", "owner_charset": {"value": "verified", "characters": want["characters"]}}
    got = "".join("1" if ci.owner_name_may_contain(entry, c) else "0" for c in ANSWERS["probes"]["characters"])
    assert got == want["owner_name_may_contain"], want["characters"]


@pytest.mark.parametrize("n", range(len(ANSWERS["charsets"])), ids=lambda n: repr(ANSWERS["charsets"][n]["characters"]))
def test_a_repository_character_set_reads_as_go_reads_it(n):
    """The same sets, held as an issuer's repository characters, read as the
    same set held as its owner characters, in both packages."""
    want = ANSWERS["charsets"][n]
    entry = {"name": "x", "repository_charset": {"value": "verified", "characters": want["characters"]}}
    got = "".join("1" if ci.repository_name_may_contain(entry, c) else "0" for c in ANSWERS["probes"]["characters"])
    assert got == want["repository_name_may_contain"] == want["owner_name_may_contain"], want["characters"]


def test_the_character_set_probes_exercise_both_readings():
    """Some probed sets must read as unreadable, letting every character
    through, and some must let only some through, or the test above could pass
    on sets that never tell the two packages apart."""
    answers = [c["owner_name_may_contain"] for c in ANSWERS["charsets"]]
    assert any(set(a) == {"1"} for a in answers) and any("0" in a for a in answers), answers


def test_an_empty_character_set_is_left_out_as_go_leaves_it():
    entry = {"name": "x", "owner_charset": {"value": "verified", "characters": []}}
    assert "owner_name_characters" not in ci.tenancy(entry)
    entry = {"name": "x", "repository_charset": {"value": "verified", "characters": []}}
    assert "repository_name_characters" not in ci.tenancy(entry)


def test_names_compare_without_case():
    assert ci.names_compare_without_case(by_name("GitHub Actions")) == (False, False)
    for value, want in (("yes", (True, True)), ("no", (False, True)), ("unverified", (False, False))):
        entry = {"name": "x", "names_unique_regardless_of_case": {"value": value}}
        assert ci.names_compare_without_case(entry) == want, value


def test_the_researched_facts_are_the_census_s():
    gh = by_name("GitHub Actions")
    assert gh["anonymous_tokens"]["value"] == "no" and gh["anonymous_tokens"]["basis"] == "chain"
    assert gh["names_unique_regardless_of_case"]["value"] == "unverified"
    forms = [f["leading_literal"] + "".join(" owner " + p["kind"] + p["delimiter_after"] for p in f.get("owner_parts", []))
             + "".join(" repository " + p["kind"] + p["delimiter_after"] for p in f.get("repository_parts", []))
             for f in gh["subject_forms"]["forms"]]
    assert forms == ["repo: owner name/", "repo: owner name@ owner id/", "repository_owner: owner name:",
                     "repository_owner_id: owner id:", "repository_id: repository id:"]
    claims = [(c["claim"], c["kind"], c["scope"], c["multi_valued"], c["immutable"]) for c in gh["tenancy_claims"]["claims"]]
    assert claims == [
        ("repository_owner", "name", "owner", "no", "no"),
        ("repository_owner_id", "id", "owner", "no", "yes"),
        ("repository", "name", "repository", "no", "no"),
        ("repository_id", "id", "repository", "no", "yes"),
        ("enterprise_id", "id", "enterprise", "no", "unverified"),
    ]
    assert gh["owner_charset"]["characters"] == ["A-Z", "a-z", "0-9", "-", "_"]
    assert gh["repository_charset"]["characters"] == ["A-Z", "a-z", "0-9", ".", "-", "_"]
    assert ci.tenancy(gh)["repository_name_characters"] == ["A-Z", "a-z", "0-9", ".", "-", "_"]
    assert "job_workflow_ref:" in [n["leading_literal"] for n in gh["subject_forms"]["never_pin"]]
    not_tenancy = {c["claim"] for c in gh["not_tenancy"]["claims"]}
    assert {"actor", "actor_id", "job_workflow_ref", "job_workflow_sha", "environment", "ref", "event_name",
            "runner_environment", "repository_visibility", "workflow_ref", "enterprise"} <= not_tenancy

    assert by_name("Amazon Cognito identity pools")["anonymous_tokens"]["value"] == "yes"
    assert by_name("Login with Amazon")["anonymous_tokens"]["value"] == "no"
    assert by_name("Facebook")["anonymous_tokens"]["value"] == "unverified"
    google = by_name("Google (accounts.google.com)")["anonymous_tokens"]
    assert (google["value"], google["basis"]) == ("no", "chain")
    cognito = by_name("Amazon Cognito identity pools")
    assert cognito["tenancy_claims"] == {"value": "unverified"}

    # GitLab.com: the default subject leads with project_path: and the path,
    # whose owner ends at the first /; a project may lead it with project_id:.
    # namespace_path is not a tenancy claim: a subgroup's holds a /.
    gitlab = by_name("GitLab.com")
    forms = [f["leading_literal"] + "".join(" owner " + p["kind"] + p["delimiter_after"] for p in f.get("owner_parts", []))
             + "".join(" repository " + p["kind"] + p["delimiter_after"] for p in f.get("repository_parts", []))
             for f in gitlab["subject_forms"]["forms"]]
    assert forms == ["project_path: owner name/", "project_id: repository id:"]
    claims = [(c["claim"], c["kind"], c["scope"], c["multi_valued"], c["immutable"])
              for c in gitlab["tenancy_claims"]["claims"]]
    assert claims == [
        ("namespace_id", "id", "owner", "no", "yes"),
        ("project_path", "name", "repository", "no", "no"),
        ("project_id", "id", "repository", "no", "yes"),
    ]
    assert gitlab["owner_charset"]["characters"] == ["A-Z", "a-z", "0-9", "_", ".", "-"]
    assert not ci.owner_name_may_contain(gitlab, "/")
    assert gitlab["anonymous_tokens"]["value"] == "unverified"
    assert "the namespace path of the source project" in gitlab["research"]["namespace_path"]["claim"]["quote"]
    assert "aud" in {c["claim"] for c in cognito["not_tenancy"]["claims"]}

    per_tenant = {
        GITHUB_ENTERPRISE: ("<enterpriseSlug>", "name", "yes"),
        "https://oidc.eks.<region>.amazonaws.com/id/<cluster_oidc_id>": ("<cluster_oidc_id>", "id", "unverified"),
        "https://<region>.oic.prod-aks.azure.com/<tenant_id>/<cluster_uuid>/":
            ("<region>/<tenant_id>/<cluster_uuid>", "id", "unverified"),
        "https://container.googleapis.com/v1/projects/<project>/locations/<location>/clusters/<cluster>":
            ("<project>/<location>/<cluster>", "name", "unverified"),
        ENTRA: ("<tenant_id>", "id", "unverified"),
        "https://<account>.app.spacelift.io": ("<account>", "name", "unverified"),
        "https://oidc.circleci.com/org/<organization_id>": ("<organization_id>", "id", "unverified"),
        "https://api.bitbucket.org/2.0/workspaces/<workspace>/pipelines-config/identity/oidc":
            ("<workspace>", "name", "unverified"),
        "https://<tenant_uuid>.tokens.sts.global.api.aws": ("<tenant_uuid>", "id", "unverified"),
    }
    # No sentence in this release says who can cause a Spacelift run or a
    # Bitbucket pipeline, or that a work tenant's owner decides who is in it.
    uncontrolled = {"Spacelift", "Bitbucket Pipelines", "Microsoft Entra ID"}
    for key, (tenant, kind, recyclable) in per_tenant.items():
        e = by_key(key)
        m = e["match"]
        assert (m["tenant_placeholder"], m["tenant_kind"], m["tenant_recyclable"]) == (tenant, kind, recyclable), e["name"]
        membership = "unverified" if e["name"] in uncontrolled else "controlled"
        assert e["tenant_membership"]["value"] == membership, e["name"]
        assert (e["anonymous_tokens"]["value"], e["anonymous_tokens"]["basis"]) == ("no", "chain"), e["name"]
    assert len([e for e in ci.issuers() if e["match"]["value"] == "verified"]) == len(per_tenant)
    entra = by_key(ENTRA)["match"]
    assert entra["tenant_syntax"] == "guid"
    assert [x["tenant"] for x in entra["not_a_controlled_tenant"]] == [PERSONAL_MSA]


def test_aws_condition_keys_are_recorded_per_issuer():
    """The census records the condition keys AWS documents per issuer. A key
    it does not record for a recorded issuer is known unmapped, since AWS does
    not document what a condition on it tests, and an issuer with no recorded
    keys is not known."""
    gh = by_name("GitHub Actions")
    assert [k["key"] for k in ci.tenancy(gh)["aws_condition_keys"]] == [
        "amr", "aud", "email", "oaud", "sub", "actor", "actor_id", "job_workflow_ref", "repository", "repository_id",
        "repository_owner_id", "workflow", "ref", "environment", "enterprise_id"]
    for name, keys in {
        "GitHub Actions": {"sub": (True, True), "repository_owner_id": (True, True), "repository_owner": (False, True),
                           "enterprise": (False, True), "workflow_ref": (False, True)},
        "Amazon Cognito identity pools": {"amr": (True, True), "email": (False, True)},
        "Facebook": {"id": (True, True), "sub": (False, True)},
        "CircleCI": {"oidc.circleci.com/project-id": (True, True), "aud": (False, True), "sub": (False, True)},
        "GitLab.com": {"sub": (True, True), "namespace_id": (True, True), "runner_environment": (True, True),
                       "aud": (False, True), "namespace_path": (False, True)},
    }.items():
        for key, want in keys.items():
            assert ci.aws_maps_condition_key(by_name(name), key) == want, (name, key)
    assert ci.aws_maps_condition_key({"name": "x"}, "sub") == (False, False)
    # AWS reads context key names without regard to case; only ASCII folds.
    assert ci.aws_maps_condition_key(gh, "Repository_Owner_ID") == (True, True)
    assert ci.aws_maps_condition_key(gh, "SUB") == (True, True)
    assert ci.aws_maps_condition_key(gh, "\u017fub") == (False, True)
    # A tenancy claim is carried under its own name, or a pin would read
    # another claim's value.
    for c in gh["aws_condition_keys"]["keys"]:
        if c["key"] in {t["claim"] for t in gh["tenancy_claims"]["claims"]} | {"sub"}:
            assert c["claim"] == c["key"], c


def test_aws_checks_github_s_trust_policies_only_when_saved():
    """AWS refuses to create or update a trust policy that trusts GitHub's
    issuer unless it tests one of the keys its pages name, and does not
    evaluate trust policies that existed before. Its page on creating a role
    for an OIDC provider names ``sub`` alone, with a value that is not solely a
    wildcard character or null; its table of shared providers names ``sub`` or
    ``job_workflow_ref``. The census verifies both keys for GitHub Actions
    alone, the table among the evidence and the sentence naming ``sub`` alone
    as the discrepancy, and the tenancy projection carries them as Go carries
    them."""
    gh = by_name("GitHub Actions")
    c = gh["aws_identity_provider_controls"]
    assert "key" not in c
    assert (c["value"], c["keys"], c["existing_trust_policies"]) == (
        "verified", ["sub", "job_workflow_ref"], "not_evaluated")
    assert {f["source"].rsplit("/", 1)[1] for f in c["evidence"]} == {
        "id_roles_create_for-idp_oidc.html", "id_roles_providers_oidc_secure-by-default.html",
        "id_roles_providers_oidc_secure-by-default.md"}
    assert any("token.actions.githubusercontent.com:job_workflow_ref" in f["quote"] for f in c["evidence"])
    assert [f["source"].rsplit("/", 1)[1] for f in c["discrepancy"]] == ["id_roles_create_for-idp_oidc.html"]
    assert "token.actions.githubusercontent.com:sub" in c["discrepancy"][0]["quote"]
    assert "job_workflow_ref" not in c["discrepancy"][0]["quote"]
    assert ci.tenancy(gh)["aws_identity_provider_control_keys"] == ["sub", "job_workflow_ref"]
    carried = [e["name"] for e in ci.issuers() if "aws_identity_provider_control_keys" in ci.tenancy(e)]
    assert carried == ["GitHub Actions"]
    assert not [e["name"] for e in ci.issuers() if "aws_required_condition_key" in ci.tenancy(e)]
    entry = {"name": "x", "aws_identity_provider_controls": {"value": "unverified"}}
    assert "aws_identity_provider_control_keys" not in ci.tenancy(entry)


def test_every_condition_key_carries_its_claim():
    """The sub-package carries each condition key with the claim AWS reads it
    from, so a classifier never takes a key's name for its claim, or, where no
    sentence says a token carries that claim as AWS's table spells it, with
    the spelling alone, which names no claim to look up. Never both, never
    neither."""
    keys = [(e["name"], k) for e in ci.issuers() for k in ci.tenancy(e).get("aws_condition_keys", [])]
    for name, k in keys:
        assert isinstance(k, dict) and k.get("key") and bool(k.get("claim")) != bool(k.get("table_claim")), (name, k)
    assert len(keys) == 81, f"examined {len(keys)} condition keys; the census records 81"


def test_aws_reads_each_condition_key_from_its_claim():
    """AWS's tables say which claim each condition key reads, and it is not
    always the claim of the key's own name. On the Default tab, which GitHub
    and Google read by, oaud reads aud, and aud reads azp, or aud when the
    token sets no azp."""
    default_aud = {"key": "aud", "claim": "azp", "fallback_claim": "aud"}
    oaud = {"key": "oaud", "claim": "aud"}
    for name, keys in {
        "GitHub Actions": {"oaud": oaud, "OAUD": oaud, "aud": default_aud, "sub": {"key": "sub", "claim": "sub"},
                           "repository_owner_id": {"key": "repository_owner_id", "claim": "repository_owner_id"}},
        "Google (accounts.google.com)": {"aud": default_aud, "google/organization_number": {
            "key": "google/organization_number", "table_claim": "google:organization_number"}},
        "Microsoft Entra ID": {"aud": default_aud, "oaud": oaud},
        "Amazon Cognito identity pools": {"aud": {"key": "aud", "claim": "aud"}, "oaud": oaud},
        "Login with Amazon": {"sub": {"key": "sub", "claim": "User ID"}},
        "GitLab.com": {"sub": {"key": "sub", "claim": "sub"}, "project_id": {"key": "project_id", "claim": "project_id"}},
    }.items():
        for key, want in keys.items():
            assert ci.aws_condition_key(by_name(name), key) == want, (name, key)
    # A key AWS does not document for the issuer, a key AWS shows in an
    # example but maps to no claim in a table, and any key of an issuer whose
    # keys are not recorded read no claim at all.
    for name, key in (("GitHub Actions", "repository_owner"), ("CircleCI", "aud"),
                      ("GitHub Actions (enterprise issuer path)", "oaud"), ("GitLab.com", "aud")):
        assert ci.aws_condition_key(by_name(name), key) is None, (name, key)
    assert ci.aws_condition_key({"name": "x"}, "sub") is None


# AWS's sentence for amr, which its reference for OIDC condition keys prints on
# the Default tab and again on Amazon Cognito's, and the example that tells the
# two tabs apart.
AMR_IS_MULTIVALUED = ("amr Works with string operators. The key is multivalued, meaning that you test it in a policy "
                      "using condition set operators.")
DEFAULT_TAB_EXAMPLE = "Example: token.actions.githubusercontent.com:amr"
COGNITO_TAB_EXAMPLE = "Example – cognito-identity.amazonaws.com:amr"
AWS_KEYS_PAGE = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html"
# Every researched issuer whose AWS keys include amr: those that read by the
# Default tab, and Amazon Cognito by its own.
AMR_ISSUERS = {
    "Bitbucket Pipelines", "GitHub Actions", "Spacelift", "Amazon EKS (Kubernetes service account issuer / IRSA)",
    "Azure Kubernetes Service (AKS workload identity)", "Google Kubernetes Engine (GKE)",
    "AWS (outbound identity federation)", "Google (accounts.google.com)", "Amazon Cognito identity pools",
    "Microsoft Entra ID", "HCP Terraform (Terraform Cloud)",
}


def test_aws_documents_amr_as_multivalued():
    """AWS says of amr, on its Default tab and on Amazon Cognito's, "The key is
    multivalued, meaning that you test it in a policy using condition set
    operators.", and that an authenticated user's amr holds authenticated and
    the provider the user signed in with. What a condition on it without a set
    operator compares, AWS does not document. Every issuer whose keys include
    amr carries it as multivalued. AWS's reference for these keys says it of
    no other key, and says of none that it holds one value: each other key
    reads not known, and the cautious answer beside it is that it may hold
    several values."""
    carrying, examined = set(), 0
    for e in ci.issuers():
        for k in ci.tenancy(e).get("aws_condition_keys", []):
            examined += 1
            answer = ci.aws_condition_key_is_multivalued(e, k["key"])
            if k["key"] == "amr":
                carrying.add(e["name"])
                assert k.get("multivalued") == "yes" and answer == (True, True), (e["name"], k, answer)
                assert ci.aws_condition_key_is_multivalued(e, "AMR") == (True, True), e["name"]
            else:
                assert "multivalued" not in k and answer == (True, False), (e["name"], k, answer)
    assert carrying == AMR_ISSUERS, carrying ^ AMR_ISSUERS
    assert examined == 81, f"examined {examined} condition keys; the census records 81"
    # A key AWS does not document for the issuer, and any key of an issuer
    # whose keys are not recorded, is not known either.
    for name, key in (("GitHub Actions", "repository_owner"), ("GitLab.com", "amr"),
                      ("GitHub Actions (enterprise issuer path)", "amr")):
        assert ci.aws_condition_key_is_multivalued(by_name(name), key) == (True, False), (name, key)
    assert ci.aws_condition_key_is_multivalued({"name": "x"}, "amr") == (True, False)


# The issuers whose tokens a vendor sentence says may carry several audiences:
# Kubernetes lets a service account token be requested for several, and AWS's
# outbound tokens and Bitbucket's are issued for a list of them.
SEVERAL_AUDIENCES = {
    "Amazon EKS (Kubernetes service account issuer / IRSA)", "Azure Kubernetes Service (AKS workload identity)",
    "Google Kubernetes Engine (GKE)", "AWS (outbound identity federation)", "Bitbucket Pipelines",
}


# The token Amazon Cognito's identity pools issue, whose amr Cognito's guide
# calls "the multi-value amr claim", and the page that says so.
COGNITO = "Amazon Cognito identity pools"
COGNITO_ROLES_PAGE = "https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html"
MULTI_VALUE_AMR = ("Finally, the policy specifies that one of the array members of the multi-value amr claim of the "
                   "token issued by the Amazon Cognito GetOpenIdToken API operation has the value unauthenticated.")


def test_the_tokens_that_may_carry_several_values_in_a_claim():
    """RFC 7519 says that in the general case aud is an array. Kubernetes says
    of a service account token's audience "May be repeated to request a token
    valid for multiple audiences.", AWS that the audience of its outbound
    token populates the aud claim and is an array of up to ten, and Atlassian
    that a pipeline declares its audiences as a list, "Maximum of 10 audiences
    allowed." Those five issuers record aud as multi-valued, each on its
    sentences. Amazon Cognito's guide calls an identity pool token's amr "the
    multi-value amr claim", and Cognito's issuer records amr on that sentence.
    No other issuer records a claim so, and no issuer another claim: a claim
    not recorded reads not known, with the cautious answer beside it that it
    may carry several values."""
    carried = {name: ["aud"] for name in SEVERAL_AUDIENCES} | {COGNITO: ["amr"]}
    carrying = set()
    for e in ci.issuers():
        want = carried.get(e["name"], [])
        claims = ci.tenancy(e).get("multi_valued_claims", [])
        assert claims == want, (e["name"], claims)
        if claims:
            carrying.add(e["name"])
            blocks = e["multi_valued_claims"]["claims"]
            assert [b["claim"] for b in blocks] == want and all(b["evidence"] for b in blocks), e["name"]
        else:
            assert e["multi_valued_claims"] == {"value": "unverified"}, e["name"]
        # claim names are compared as written: a JWT's claim names are
        # case-sensitive
        for claim in ("aud", "sub", "Aud", "amr", "AMR", ""):
            assert ci.claim_is_multi_valued(e, claim) == (True, claim in want), (e["name"], claim)
    assert carrying == set(carried), carrying ^ set(carried)
    assert ci.claim_is_multi_valued({"name": "x"}, "aud") == (True, False)


def test_cognito_s_amr_rests_on_cognito_s_own_sentence():
    """The claim is Cognito's: its guide says a trust policy tests "one of the
    array members of the multi-value amr claim of the token issued by the
    Amazon Cognito GetOpenIdToken API operation", and that a signed-in user's
    token names the providers beside authenticated. AWS's sentence that the
    condition key is multivalued is about the key, and stays with the keys."""
    block = by_name(COGNITO)["multi_valued_claims"]
    assert block["value"] == "verified" and [c["claim"] for c in block["claims"]] == ["amr"]
    said = [f for f in block["claims"][0]["evidence"] if f["quote"] == MULTI_VALUE_AMR]
    assert len(said) == 1 and said[0]["source"] == COGNITO_ROLES_PAGE, said
    assert not any(f["source"] == AWS_KEYS_PAGE for f in block["claims"][0]["evidence"])


def test_each_multivalued_key_rests_on_its_tab_s_sentence():
    """The census keeps AWS's sentence behind each multivalued key, from the
    tab the issuer reads by: Amazon Cognito's for Cognito, the Default tab's for
    every other. Each key it records says yes or unverified, and Cognito's own
    guide, which calls amr "the multi-value amr claim", stays beside it."""
    for e in ci.issuers():
        block = e["aws_condition_keys"]
        for k in block.get("keys", []):
            assert k["multivalued"] == ("yes" if k["key"] == "amr" else "unverified"), (e["name"], k)
        if e["name"] not in AMR_ISSUERS:
            continue
        example = COGNITO_TAB_EXAMPLE if e["name"] == "Amazon Cognito identity pools" else DEFAULT_TAB_EXAMPLE
        said = [f for f in block["evidence"] if f["quote"].startswith(f"{AMR_IS_MULTIVALUED} {example} ")]
        assert len(said) == 1 and said[0]["source"] == AWS_KEYS_PAGE, (e["name"], said)
    context = "\n".join(f["quote"] for f in by_name("Amazon Cognito identity pools")["aws_condition_keys"]["context"])
    assert "one of the array members of the multi-value amr claim of the token issued by the Amazon Cognito " \
           "GetOpenIdToken API operation" in context
    assert "If amr is authenticated, the token includes any providers used during authentication." in context


def test_a_claim_no_token_is_known_to_carry_is_not_handed_out():
    """AWS's Google tab writes the claim behind google/organization_number as
    google:organization_number, and Google's own reference says the token
    carries a google.organization_number claim and prints it inside a google
    object. No page says which of the two AWS reads, so no claim is handed out
    for the key: a reader given AWS's spelling as a claim name would look for
    a claim no Google token carries. The key stays documented, and AWS's
    spelling stays beside it."""
    google = by_name("Google (accounts.google.com)")
    key, spelling = "google/organization_number", "google:organization_number"
    assert ci.aws_maps_condition_key(google, key) == (True, True)
    assert ci.aws_condition_key(google, key) == {"key": key, "table_claim": spelling}
    recorded = [k for k in google["aws_condition_keys"]["keys"] if k["key"] == key]
    assert len(recorded) == 1, recorded
    assert (recorded[0]["claim"], recorded[0]["table_claim"]) == ("unverified", spelling), recorded
    read = "\n".join(f["quote"] for f in google["aws_condition_keys"].get("context", []))
    assert "If set to `true`, the token will contain a `google.organization_number` claim." in read
    assert '"google": { "organization_number": 123456 }' in read


def test_no_aws_sentence_names_the_enterprise_paths_keys():
    """AWS names a condition key by the provider, and its GitHub tab, like
    every example it gives, uses token.actions.githubusercontent.com. No AWS
    sentence names a provider at an enterprise's path, so a condition on any
    key of that issuer reads as unread; what was read stays beside it."""
    ent = by_key(GITHUB_ENTERPRISE)
    keys = ent["aws_condition_keys"]
    assert keys["value"] == "unverified"
    assert not {"basis", "keys", "evidence", "chain"} & keys.keys(), keys.keys()
    assert "aws_condition_keys" not in ci.tenancy(ent)
    for key in ("sub", "aud", "oaud", "repository_owner_id", "enterprise_id"):
        assert ci.aws_maps_condition_key(ent, key) == (False, False), key
    read = "\n".join(f["quote"] for f in keys["context"])
    assert "After this setting is applied, the JWT will contain the updated `iss` value." in read
    assert ("Define condition keys using the name of the OIDC provider (token.actions.githubusercontent.com) "
            "followed by a claim (:aud): token.actions.githubusercontent.com:aud.") in read


def test_the_platform_and_the_declaration_namespace_are_data():
    """Where an issuer's tenants hold their accounts, and where a consumer
    declares its owners, are census facts: GitHub's owners are declared by
    name under github, and HCP Terraform's organizations under terraform."""
    want = {"GitHub Actions": ("GitHub", "github"), "GitHub Actions (enterprise issuer path)": ("GitHub", None),
            "Bitbucket Pipelines": ("Bitbucket", None), "CircleCI": ("CircleCI", None),
            "Google (accounts.google.com)": ("Google", None),
            "HCP Terraform (Terraform Cloud)": ("HCP Terraform", "terraform")}
    for e in ci.issuers():
        t = ci.tenancy(e)
        assert (t.get("platform"), t.get("declaration_namespace")) == want.get(e["name"], (None, None)), e["name"]
        if e["name"] in want:
            assert e["accounts"]["value"] == "verified" and e["accounts"]["evidence"], e["name"]


def test_what_never_pins_reaches_the_classifier():
    """The classifier reads the census's guards, not only its tests do."""
    gh = ci.tenancy(by_name("GitHub Actions"))
    assert gh["never_pin"] == ["job_workflow_ref:", "repo_property_"]
    assert {"actor", "actor_id", "job_workflow_ref", "enterprise", "workflow_ref", "repo_property_*", "aud",
            "issuer_scope"} <= set(gh["not_tenancy"])
    assert ci.tenancy(by_name("Amazon Cognito identity pools"))["not_tenancy"] == ["amr", "aud"]


def test_a_chain_to_no_ends_on_the_tenant_being_an_account():
    """A token is minted for a tenant, never for whoever caused the run, so a
    no rests on the tenant being an account, in the vendor's own words."""
    for name, (docs, says) in {
        "Bitbucket Pipelines": ("https://support.atlassian.com/bitbucket-cloud/",
                                "To join or create a workspace, you need an individual Bitbucket account."),
        "CircleCI": ("https://circleci.com/docs/", "An organization in CircleCI is a top-level account"),
    }.items():
        last = by_name(name)["anonymous_tokens"]["chain"][-1]
        assert last["source"].startswith(docs) and says in last["quote"], (name, last)


def test_the_eks_pattern_is_shown_by_aws_s_example():
    """EKS's pattern is the provider AWS prints in its own trust-policy
    example; a sentence that each cluster has an issuer URL says nothing of
    its shape."""
    eks = by_name("Amazon EKS (Kubernetes service account issuer / IRSA)")
    shown = []
    for f in eks["match"]["evidence"]:
        if "oidc-provider/" in f["quote"] and f["source"].startswith("https://docs.aws.amazon.com/eks/"):
            got = ci.match(f["quote"].split("oidc-provider/", 1)[1].split('"', 1)[0])
            shown.append(got is not None and (got[0]["name"], got[1]) == (eks["name"], "EXAMPLED539D4633E53DE1B71EXAMPLE"))
    assert any(shown), eks["match"]["evidence"]


def test_the_id_led_forms_rest_on_a_chain():
    """GitHub prints no subject led by repository_owner_id or repository_id:
    it instructs relying parties to require one, prints other customised
    subjects as key, colon and value in the template's order, and encodes a
    colon inside a value. Every other form rests on a printed subject."""
    chained = 0
    for f in by_name("GitHub Actions")["subject_forms"]["forms"]:
        key = f["leading_literal"].removesuffix(":")
        if key not in ("repository_owner_id", "repository_id"):
            assert "basis" not in f and f["evidence"]["quote"], f["form"]
            continue
        chained += 1
        assert f.get("basis") == "chain" and "evidence" not in f and "prints no literal" in f["note"], f["form"]
        assert any(f"configure the `sub` condition to require a `{key}` claim" in l["quote"] and "instruction" in l["role"]
                   for l in f["chain"]), f["form"]
        assert any('"sub": "repository_owner:monalisa' in l["quote"] for l in f["chain"]), f["form"]
        assert any("will be replaced with `%3A`" in l["quote"] for l in f["chain"]), f["form"]
    assert chained == 2


def test_a_cluster_is_controlled_on_a_chain():
    """A cluster issues a service account's token to whoever its authorization
    lets create one, or lets create a workload that runs as the account, and
    each platform's own sentence says the cluster's owner administers that
    authorization. No single sentence says the owner decides, so the value
    rests on the chain, marked as one."""
    kubernetes = ("Users with create rights on serviceaccounts/token can create TokenRequests to issue tokens "
                  "for existing service accounts.",
                  "granting permission to create workloads also implicitly grants the API access levels of any "
                  "service account in that namespace.")
    owners = {
        "Amazon EKS (Kubernetes service account issuer / IRSA)":
            ("https://docs.aws.amazon.com/eks/", "you can manage users with the same tools that you created the cluster with"),
        "Azure Kubernetes Service (AKS workload identity)":
            ("https://learn.microsoft.com/en-us/azure/aks/", "to manage access to namespaces and cluster resources"),
        "Google Kubernetes Engine (GKE)":
            ("https://docs.cloud.google.com/kubernetes-engine/", "to control access to your GKE cluster"),
    }
    for name, (docs, says) in owners.items():
        m = by_name(name)["tenant_membership"]
        assert (m["value"], m.get("basis"), m.get("evidence")) == ("controlled", "chain", None), name
        chain = "\n".join(f["quote"] for f in m["chain"])
        for s in kubernetes:
            assert s in chain, (name, s)
        assert any(f["source"].startswith(docs) and says in f["quote"] for f in m["chain"]), name


def test_aks_s_chain_reaches_its_local_accounts():
    """An AKS cluster at its defaults keeps local accounts, a cluster admin
    certificate that bypasses Entra ID. Microsoft's sentence that Azure RBAC
    limits who can get the kubeconfig file reaches that way in too, so it is a
    link of AKS's chain, and the local-accounts sentences stay beside it."""
    m = by_name("Azure Kubernetes Service (AKS workload identity)")["tenant_membership"]
    assert {"source": "https://learn.microsoft.com/en-us/azure/aks/control-kubeconfig-access",
            "quote": "You can use Azure role-based access control (Azure RBAC) to limit who can get access to the "
                     "kubeconfig file and the permissions they have."} in [
        {"source": f["source"], "quote": f["quote"]} for f in m["chain"]]
    beside = "\n".join(f["quote"] for f in m["context"])
    assert "When you deploy an AKS cluster, local accounts are enabled by default." in beside
    assert "Local accounts: A built-in cluster admin certificate that bypasses Entra ID." in beside


def test_every_entry_says_whether_it_was_researched():
    """Every entry carries researched and every tenancy field, and an entry
    this release did not research holds only unverified."""
    in_release = set()
    unresearched = 0
    for e in ci.issuers():
        missing = [k for k in TENANCY_FIELDS if k not in e]
        assert not missing, f"{e['name']} does not write out {missing}"
        assert e["researched"] in ("in_release", "not_in_this_release"), e["name"]
        if e["researched"] == "in_release":
            in_release.add(e["name"])
            continue
        unresearched += 1
        for k in TENANCY_FIELDS:
            assert e[k] == {"value": "unverified"}, f"{e['name']} was not researched, yet its {k} is {e[k]}"
        assert "research" not in e, e["name"]
    assert in_release == RESEARCHED
    assert unresearched >= 27, f"examined {unresearched} entries this release did not research; the census has 27"


FACT_KEYS = {"source", "quote", "verified_at", "role", "observed", "method", "at", "result"}
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MOMENT = re.compile(r"^(\d{4}-\d{2}-\d{2})(T([01]\d|2[0-3]):[0-5]\d(:[0-5]\d)?Z)?$")
# Where an observation may stand: beside a value rather than behind it, in
# research, or behind a claim or a leading literal that never pins. Anywhere
# else a fact settles a value, and only the vendor's sentence settles one.
MAY_STAND = re.compile(r"^research|^not_tenancy\.|\.never_pin\[|(^|\.)context(\[|\.|$)"
                       r"|^evidence\.(control_test|control_test_result|discovery_status|jwks_status|known_defect"
                       r"|claims_advertised|claims_advertised_fetched_at)\[")


def facts_in(value, where, out):
    """Every mapping under an entry's tenancy fields that carries any key a
    fact or an observation has, which is what a fact is in this census, so one
    written under other names is caught rather than walked past. A key named
    observed whose value is a mapping or a list names a group."""
    if isinstance(value, dict):
        if any(k in FACT_KEYS and not isinstance(v, (dict, list)) for k, v in value.items()):
            out.append((where, value))
            return
        for k, v in value.items():
            facts_in(v, f"{where}.{k}", out)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            facts_in(v, f"{where}[{i}]", out)


def is_day(value):
    try:
        return bool(DATE.match(value)) and datetime.date.fromisoformat(value) is not None
    except ValueError:
        return False


def is_page(value):
    host = urllib.parse.urlsplit(value).hostname or ""
    return value.startswith("https://") and not any(c.isspace() for c in value) and "." in host.strip(".")


def test_every_fact_has_a_source_a_quote_and_a_date():
    found = []
    for e in ci.issuers():
        for k in TENANCY_FIELDS + ("research", "evidence"):
            if k in e:
                in_entry = []
                facts_in(e[k], k, in_entry)
                found += [(e["name"], where, f) for where, f in in_entry]
    observations = [where for _, where, f in found if "observed" in f]
    assert len(found) >= 150 and observations, (
        f"examined {len(found)} facts, {len(observations)} observations; the research recorded more than 150, and observations")
    for name, where, f in found:
        assert set(f) <= FACT_KEYS, (name, where, f)
        if "observed" in f:
            assert all(f.get(k) for k in ("observed", "method", "at", "result")) and "quote" not in f, (name, where, f)
            m = MOMENT.match(f["at"])
            assert m and is_day(m.group(1)), (name, where, f)
            assert MAY_STAND.search(where), f"{name} {where}: an observation settles no value; it needs the vendor's sentence"
        else:
            assert is_page(f.get("source", "")) and f.get("quote", "").strip(), (name, where, f)
            assert is_day(f.get("verified_at", "")), (name, where, f)


def test_the_corrections_the_vendors_force():
    azure = by_name("Microsoft (Azure DevOps)")
    assert azure["issuer"] == "unverified" and azure["tenancy_model"] == "unverified"
    assert "nothing to scope on" not in azure.get("notes", "")
    env0 = by_name("env0").get("notes", "")
    assert "WRONG" not in env0 and "not a deployment-token issuer" not in env0
    assert by_name("Codeberg (Forgejo)")["issuer"] == "unverified"
    assert "exploitable" not in by_name("Cursor", "https://api2.cursor.sh/cloud-agent/identity").get("notes", "")
    assert by_name("GitLab.com")["aud_default"] == "unverified"
    assert by_name("GitLab self-managed")["aud_default"] == "unverified"
    bb = by_name("Bitbucket Pipelines")
    assert bb["aud_controlled_by"] == "workload" and "To customize your audiences" in bb["aud_evidence"]
    assert "workspace-pinned anyway" not in bb.get("vendor_example_note", "")
    assert by_name("Chainguard")["tenancy_claim"] == "unverified"
    assert azure["subject_format"] == "unverified"
    assert "name-recyclable" not in bb["notes"]


def test_get_resolves_a_shared_host_to_the_host_s_own_issuer():
    assert ci.get("token.actions.githubusercontent.com")["name"] == "GitHub Actions"
    assert ci.get("https://token.actions.githubusercontent.com/octocorp")["name"] == "GitHub Actions"


def test_a_census_note_is_not_a_host():
    for q in ("unverified", "not an OIDC issuer", "https://unverified"):
        assert ci.get(q) is None, q
    for h in ci.multi_tenant_hosts():
        assert "." in h and " " not in h, h


def test_the_version_is_the_release():
    pyproject = (HERE.parent / "pyproject.toml").read_text(encoding="utf-8")
    declared = re.search(r'^version = "([^"]+)"$', pyproject, re.M).group(1)
    assert declared == ci.__version__ == "0.3.1"


def entries_in_census_order():
    entries = list(ci.issuers())
    assert len(entries) == len(ANSWERS["entries"]), (
        f"answers.json holds {len(ANSWERS['entries'])} entries; the census has {len(entries)}")
    return zip(entries, ANSWERS["entries"])


@pytest.mark.parametrize("n", range(len(ANSWERS["entries"])), ids=lambda n: ANSWERS["entries"][n]["name"])
def test_go_and_python_agree(n):
    """What the Go packages answer about this entry, the Python package
    answers too."""
    entry = ci.issuers()[n]
    want = ANSWERS["entries"][n]
    assert (entry["name"], entry.get("issuer", "")) == (want["name"], want["issuer"])
    got = ci.match(want["instance"])
    assert (None if got is None else {"entry": got[0]["name"], "tenant": got[1]}) == want["match"]
    assert list(ci.issues_anonymous_tokens(entry)) == want["anonymous_tokens"]
    assert list(ci.names_compare_without_case(entry)) == want["names_compare_without_case"]
    assert list(ci.tenant_is_recyclable(entry)) == want["tenant_is_recyclable"]
    assert {t: list(ci.controlled_tenant(entry, t)) for t in want["controlled_tenant"]} == want["controlled_tenant"]
    assert {c["claim"]: list(ci.claim_is_recyclable(entry, c["claim"]))
            for c in ci.tenancy(entry).get("tenancy_claims", [])} == want["claim_is_recyclable"]
    assert {k: list(ci.aws_maps_condition_key(entry, k)) for k in ANSWERS["probes"]["condition_keys"]} == \
        want["aws_maps_condition_key"]
    assert {k: ci.aws_condition_key(entry, k) for k in ANSWERS["probes"]["condition_keys"]} == \
        want["aws_condition_key"]
    assert {k: list(ci.aws_condition_key_is_multivalued(entry, k)) for k in ANSWERS["probes"]["condition_keys"]} == \
        want["aws_condition_key_is_multivalued"]
    assert {c: list(ci.claim_is_multi_valued(entry, c)) for c in ANSWERS["probes"]["claims"]} == \
        want["claim_is_multi_valued"]
    chars = "".join("1" if ci.owner_name_may_contain(entry, c) else "0" for c in ANSWERS["probes"]["characters"])
    assert chars == want["owner_name_may_contain"]
    chars = "".join("1" if ci.repository_name_may_contain(entry, c) else "0" for c in ANSWERS["probes"]["characters"])
    assert chars == want["repository_name_may_contain"]
    assert ci.tenancy(entry) == want["tenancy"]


def test_the_shared_answers_cover_the_census():
    matched = sum(1 for _, want in entries_in_census_order() if want["match"] is not None)
    assert matched >= 29, f"{matched} entries' own issuers matched; the census has at least 29 an issuer can match"
    # The multivalued answers are held on both spellings of amr, and on the
    # issuers whose amr is known multivalued as well as on those whose is not.
    for probe in ("amr", "AMR"):
        known = [w["name"] for _, w in entries_in_census_order()
                 if w["aws_condition_key_is_multivalued"][probe] == [True, True]]
        assert set(known) == AMR_ISSUERS, (probe, known)
    # The multi-valued claims are held on aud, known where the census records
    # it, and on a spelling of it no token's claim has.
    known = [w["name"] for _, w in entries_in_census_order() if w["claim_is_multi_valued"]["aud"] == [True, True]]
    assert set(known) == SEVERAL_AUDIENCES, known
    known = [w["name"] for _, w in entries_in_census_order() if w["claim_is_multi_valued"]["amr"] == [True, True]]
    assert known == [COGNITO], known
    assert all(w["claim_is_multi_valued"]["Aud"] == [True, False] for _, w in entries_in_census_order())


NINE = {("Depot", "https://identity.depot.dev"), ("Harness", "https://app.harness.io/ng/api/oidc/account/<ACCOUNT_ID>"),
        ("Namespace", "https://federation.namespaceapis.com"), ("Modal", "https://oidc.modal.com"),
        ("Cognition", "https://app.devin.ai"), ("Cursor", "https://api.cursor.com"),
        ("Cursor", "https://api2.cursor.sh/cloud-agent/identity"), ("Warp", "https://app.warp.dev"),
        ("Chainguard", "https://issuer.enforce.dev")}


def test_the_entries_once_sourced_to_a_survey_rest_on_pages():
    """Nine entries named a survey as their only source. Each now names none
    and carries the vendor's sentences behind the values it states."""
    examined = 0
    for e in ci.issuers():
        assert "ai-agent" not in e.get("source", ""), (e["name"], e.get("source"))
        key = (e["name"], e.get("issuer") or e.get("issuer_pattern"))
        if key not in NINE:
            continue
        examined += 1
        identity = "issuer" if "issuer" in e else "issuer_pattern"
        assert "source" not in e and e["evidence"][identity] and e["evidence"]["tenancy_model"], key
        assert e["verified_at"] == "2026-09-27", key
    assert examined == len(NINE), f"examined {examined} of the {len(NINE)} entries"


EKS = "Amazon EKS (Kubernetes service account issuer / IRSA)"
EKS_SUBJECT = {
    "leading_literal": "system:serviceaccount:",
    "parts": [
        {"kind": "namespace", "delimiter_after": ":", "characters": ["a-z", "0-9", "-"],
         "first_characters": ["a-z", "0-9"], "last_characters": ["a-z", "0-9"], "max_length": 63},
        {"kind": "service_account", "characters": ["a-z", "0-9", "-", "."], "first_characters": ["a-z", "0-9"],
         "last_characters": ["a-z", "0-9"], "max_length": 253},
    ],
}


def test_eks_names_its_service_account_in_sub():
    """AWS's trust policy spells an EKS token's sub system:serviceaccount:, the
    namespace, a colon and the account's name; Kubernetes says what each name
    can hold. The census records it for EKS alone, on those sentences, and the
    package's tenancy answer carries it as the Go sub-package does."""
    eks = by_name(EKS)
    s = eks["service_account_subject"]
    assert s["value"] == "verified" and s["leading_literal"] == "system:serviceaccount:"
    assert [(p["kind"], p.get("delimiter_after")) for p in s["parts"]] == [("namespace", ":"), ("service_account", None)]
    assert {f["quote"] for f in s["evidence"]} == {
        '"$oidc_provider:sub": "system:serviceaccount:$namespace:$service_account"',
        "If you want to allow all service accounts within a namespace to use the role, then copy the following "
        "contents to your device. Replace StringEquals with StringLike and replace $service_account with *.",
    }
    ns, sa = (p["rule"] for p in s["parts"])
    assert (ns["max_length"], sa["max_length"]) == (63, 253)
    assert ns["first_characters"] == sa["first_characters"] == ["a-z", "0-9"]
    assert [f["quote"] for f in ns["discrepancy"]] == [
        "start with an alphabetic character",
        "While RFC 1123 technically allows labels to start with digits, the current Kubernetes implementation "
        "requires both RFC 1035 and RFC 1123 labels to start with an alphabetic character."]
    assert "The name of a ServiceAccount object must be a valid DNS subdomain name." in [f["quote"] for f in sa["evidence"]]
    # The names page's line under its RFC 1123 Label Names heading was read
    # again on 24 November; every other sentence on 23 November.
    for f in s["evidence"] + ns["evidence"] + ns["discrepancy"] + sa["evidence"]:
        read = "2026-11-24" if f["quote"] == "start with an alphabetic character" else "2026-11-23"
        assert f["verified_at"] == read and f["source"].startswith("https://") and f["role"], f
    assert ci.tenancy(eks)["service_account_subject"] == EKS_SUBJECT
    for e in ci.issuers():
        if e["name"] != EKS:
            assert e["service_account_subject"] == {"value": "unverified"}, e["name"]
            assert "service_account_subject" not in ci.tenancy(e), e["name"]


def test_an_unverified_name_rule_reaches_the_tenancy_answer_as_its_part_alone():
    """A part whose rule no sentence settles keeps its kind and delimiter and
    nothing else, so a reader lets any name through it."""
    entry = {"name": "x", "service_account_subject": {
        "value": "verified", "leading_literal": "system:serviceaccount:",
        "parts": [{"kind": "namespace", "delimiter_after": ":", "rule": {"value": "unverified"}},
                  {"kind": "service_account", "rule": {"value": "unverified"}}]}}
    assert ci.tenancy(entry)["service_account_subject"] == {
        "leading_literal": "system:serviceaccount:",
        "parts": [{"kind": "namespace", "delimiter_after": ":"}, {"kind": "service_account"}]}
    entry["service_account_subject"] = {"value": "unverified"}
    assert "service_account_subject" not in ci.tenancy(entry)
