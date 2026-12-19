package issuers

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CloudArq-net/issuers/tenancy"
)

func TestCensusParsesAndIsNotEmpty(t *testing.T) {
	all := All()
	if len(all) < 40 {
		t.Fatalf("census has %d entries, expected at least 40 -- the embedded file is wrong", len(all))
	}
	if CensusDate() == "" {
		t.Fatal("census date is empty")
	}
}

func TestEveryEntryCarriesTheFourFields(t *testing.T) {
	ok := map[string]bool{
		"scoped": true, "admits_whole_org": true, "admits_any_repo": true,
		"admits_any_principal": true, "no_subject_constraint": true, "unverified": true,
	}
	aud := map[string]bool{"relying_party": true, "issuer": true, "workload": true, "unverified": true}
	ten := map[string]bool{"shared": true, "per_tenant_host": true, "per_tenant_path": true, "unverified": true}
	for _, e := range All() {
		if !aud[e.AudControlledBy] {
			t.Errorf("%s: aud_controlled_by %q not in the controlled vocabulary", e.Name, e.AudControlledBy)
		}
		if !ok[e.VendorExampleVerdict] {
			t.Errorf("%s: vendor_example_verdict %q not in the controlled vocabulary", e.Name, e.VendorExampleVerdict)
		}
		if !ten[e.TenancyModel] {
			t.Errorf("%s: tenancy_model %q not in the controlled vocabulary", e.Name, e.TenancyModel)
		}
		if e.Issuer == "" && e.IssuerPattern == "" {
			t.Errorf("%s: neither issuer nor issuer_pattern", e.Name)
		}
	}
}

// The v0.1.0 fields whose vocabulary the census documents keep it, and
// unverified is spelled one way everywhere. A reader that compares a value
// with "unverified" does not recognise "UNVERIFIED", so it would read a
// settled answer into it; and the daily drift check re-reads only entries
// whose discovery_status is exactly "ok".
func TestTheDocumentedVocabulariesHold(t *testing.T) {
	jwks := []string{"ok", "error", "unverified"}
	for _, e := range All() {
		if !oneOf(e.DiscoveryStatus, "ok", "not_found", "error", "unverified") {
			t.Errorf("%s: discovery_status %q not in the controlled vocabulary", e.Name, e.DiscoveryStatus)
		}
		allowed := jwks
		if e.Issuer == "not an OIDC issuer" {
			// No issuer, so no key set to fetch.
			allowed = append(slices.Clone(jwks), "n/a")
		}
		if !oneOf(e.JWKSStatus, allowed...) {
			t.Errorf("%s: jwks_status %q not in the controlled vocabulary", e.Name, e.JWKSStatus)
		}
		if !oneOf(e.Category, "", "ci", "iac", "runtime", "cloud", "ai-agent-platform", "platform") {
			t.Errorf("%s: category %q not in the controlled vocabulary", e.Name, e.Category)
		}
		if !oneOf(e.ControlTestResult, "", "passed", "failed", "inconclusive", "unverified") {
			t.Errorf("%s: control_test_result %q not in the controlled vocabulary", e.Name, e.ControlTestResult)
		}
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	unverified := 0
	var walk func(v any, where string)
	walk = func(v any, where string) {
		switch x := v.(type) {
		case string:
			if strings.EqualFold(strings.TrimSpace(x), "unverified") {
				unverified++
				if x != "unverified" {
					t.Errorf("%s: %q is spelled unverified; the census writes it in lower case", where, x)
				}
			}
		case map[string]any:
			for k, y := range x {
				walk(y, where+"."+k)
			}
		case []any:
			for i, y := range x {
				walk(y, fmt.Sprintf("%s[%d]", where, i))
			}
		}
	}
	walk(doc, "census")
	if unverified == 0 {
		t.Fatal("no value reads unverified, so the spelling was checked on nothing")
	}
}

func TestGetByHostAndByURL(t *testing.T) {
	a, ok := Get("token.actions.githubusercontent.com")
	if !ok {
		t.Fatal("GitHub Actions is not in the census")
	}
	b, ok := Get("https://token.actions.githubusercontent.com")
	if !ok || b.Name != a.Name {
		t.Fatal("lookup by full URL disagrees with lookup by host")
	}
	if _, ok := Get("example.invalid"); ok {
		t.Fatal("an unsurveyed host must not be found")
	}
}

// The safety property: an unverified issuer must never report that `aud`
// constrains anything. Callers that ignore the second return get "not a
// boundary", which is the safe direction.
func TestUnverifiedAudienceIsNeverReportedAsABoundary(t *testing.T) {
	for _, e := range All() {
		isB, known := e.AudienceIsBoundary()
		if e.AudControlledBy == "unverified" {
			if known {
				t.Errorf("%s: unverified audience reported as known", e.Name)
			}
			if isB {
				t.Errorf("%s: unverified audience reported as a boundary", e.Name)
			}
		}
		if e.AudControlledBy == "workload" && isB {
			t.Errorf("%s: workload-controlled audience reported as a boundary", e.Name)
		}
	}
}

func TestMultiTenantHostsIsUsefullyPopulated(t *testing.T) {
	h := MultiTenantHosts()
	if len(h) < 10 {
		t.Fatalf("only %d multi-tenant hosts; expected more", len(h))
	}
	want := "token.actions.githubusercontent.com"
	found := false
	for _, x := range h {
		if x == want {
			found = true
		}
		if strings.Contains(x, "/") || strings.Contains(x, "://") {
			t.Errorf("%q is not a bare hostname", x)
		}
	}
	if !found {
		t.Errorf("%s missing from the multi-tenant set", want)
	}
}

// The entries this release researched: the issuers and per-tenant patterns
// the tenancy research read, and two issuers researched for
// anonymous_tokens alone. Every other entry is not_in_this_release.
var researched = []string{
	"Bitbucket Pipelines", "Buildkite", "CircleCI", "GitHub Actions", "GitHub Actions (enterprise issuer path)",
	"GitLab.com", "HCP Terraform (Terraform Cloud)", "Spacelift",
	"Amazon EKS (Kubernetes service account issuer / IRSA)", "Azure Kubernetes Service (AKS workload identity)",
	"Google Kubernetes Engine (GKE)", "AWS (outbound identity federation)", "Google (accounts.google.com)",
	"Amazon Cognito identity pools", "Login with Amazon", "Facebook", "Microsoft Entra ID",
}

// The nine per-tenant patterns the research verified, with GitHub's
// enterprise path first.
var perTenant = []string{
	"GitHub Actions (enterprise issuer path)", "Amazon EKS (Kubernetes service account issuer / IRSA)",
	"Azure Kubernetes Service (AKS workload identity)", "Google Kubernetes Engine (GKE)", "Microsoft Entra ID",
	"Spacelift", "CircleCI", "Bitbucket Pipelines", "AWS (outbound identity federation)",
}

// matchCase is one case of tenancy/testdata/match_cases.json, which the
// tenancy sub-package and the Python package read too.
type matchCase struct {
	Issuer string  `json:"issuer"`
	Entry  *string `json:"entry"`
	Tenant string  `json:"tenant"`
	Why    string  `json:"why"`
}

// keyOf is the census string an entry is matched by, stated here apart from
// the package: its verified issuer pattern, or its exact issuer.
func keyOf(e Issuer) string {
	if e.Match.Value == "verified" {
		return e.Match.IssuerPattern
	}
	return e.Issuer
}

// matchable is the census's rule for which entries Match can return, written
// out apart from the package: a verified issuer pattern, or an exact issuer
// that is a host and not a note.
func matchable(e Issuer) bool {
	if e.Match.Value == "verified" {
		return true
	}
	host := strings.TrimPrefix(e.Issuer, "https://")
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	return e.Issuer != "" && !strings.Contains(e.Issuer, "<") && strings.Contains(host, ".") && !strings.ContainsAny(e.Issuer, " \t\n")
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

func byName(t *testing.T, name, issuer string) Issuer {
	t.Helper()
	for _, e := range All() {
		if e.Name == name && (issuer == "" || e.Issuer == issuer) {
			return e
		}
	}
	t.Fatalf("no census entry %s %s", name, issuer)
	return Issuer{}
}

func TestMatchReadsTheCensusAsTheSharedCasesSay(t *testing.T) {
	var mc struct {
		Census []matchCase `json:"census"`
	}
	readJSON(t, "tenancy/testdata/match_cases.json", &mc)
	matched, refused := 0, 0
	for _, c := range mc.Census {
		got, tenant, ok := Match(c.Issuer)
		switch {
		case c.Entry == nil && ok:
			t.Errorf("Match(%q) = %s (%q), tenant %q; want no match (%s)", c.Issuer, got.Name, keyOf(got), tenant, c.Why)
		case c.Entry != nil && !ok:
			t.Errorf("Match(%q) found nothing; want %q, tenant %q (%s)", c.Issuer, *c.Entry, c.Tenant, c.Why)
		case c.Entry != nil && (keyOf(got) != *c.Entry || tenant != c.Tenant):
			t.Errorf("Match(%q) = %q, tenant %q; want %q, tenant %q (%s)", c.Issuer, keyOf(got), tenant, *c.Entry, c.Tenant, c.Why)
		}
		if c.Entry == nil {
			refused++
		} else {
			matched++
		}
	}
	if matched == 0 || refused == 0 {
		t.Fatalf("the shared cases hold %d matches and %d refusals; both kinds must be exercised", matched, refused)
	}
}

// Get reads hosts as the shared cases say, the Python package too. Hosts
// compare without ASCII case and no other, as Match's do: a character that
// lower-cases onto an ASCII letter elsewhere in Unicode must not let a
// look-alike host pass for a census host.
func TestGetReadsTheSharedCases(t *testing.T) {
	var mc struct {
		Get []struct {
			Query string  `json:"query"`
			Entry *string `json:"entry"`
			Why   string  `json:"why"`
		} `json:"get"`
	}
	readJSON(t, "tenancy/testdata/match_cases.json", &mc)
	found, refused := 0, 0
	for _, c := range mc.Get {
		e, ok := Get(c.Query)
		switch {
		case c.Entry == nil && ok:
			t.Errorf("Get(%q) = %s; want nothing (%s)", c.Query, e.Name, c.Why)
		case c.Entry != nil && (!ok || e.Name != *c.Entry):
			t.Errorf("Get(%q) = %q, %v; want %q (%s)", c.Query, e.Name, ok, *c.Entry, c.Why)
		}
		if c.Entry == nil {
			refused++
		} else {
			found++
		}
	}
	if found == 0 || refused == 0 {
		t.Fatalf("the shared lookups hold %d finds and %d refusals; both kinds must be exercised", found, refused)
	}
}

// Match hands back the census's own entry, with every fact behind it, so a
// caller can quote the sentence that placed a grant.
func TestMatchReturnsTheWholeEntry(t *testing.T) {
	eks, tenant, ok := Match("https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE")
	if !ok || eks.Name != "Amazon EKS (Kubernetes service account issuer / IRSA)" || tenant != "EXAMPLED539D4633E53DE1B71EXAMPLE" {
		t.Fatalf("EKS: %q, tenant %q, %v", eks.Name, tenant, ok)
	}
	if eks.TenantMembership.Value != "controlled" || len(eks.TenantMembership.Chain) == 0 || eks.SubjectFormat == "" {
		t.Errorf("EKS: the entry came back without its facts: %+v", eks.TenantMembership)
	}
	gh, tenant, ok := Match("https://token.actions.githubusercontent.com/octocorp")
	if !ok || gh.Name != "GitHub Actions (enterprise issuer path)" || tenant != "octocorp" {
		t.Errorf("GitHub's enterprise path: %q, tenant %q, %v", gh.Name, tenant, ok)
	}
}

// scribble writes over everything an answer lets its holder reach: every
// string, every element of every slice and every value in every map, however
// deep. It returns how many values it wrote, so a test over an answer with
// nothing in it can say so.
func scribble(v reflect.Value) int {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString("scribbled")
			return 1
		}
	case reflect.Struct:
		n := 0
		for i := 0; i < v.NumField(); i++ {
			n += scribble(v.Field(i))
		}
		return n
	case reflect.Slice, reflect.Array:
		n := 0
		for i := 0; i < v.Len(); i++ {
			n += scribble(v.Index(i))
		}
		return n
	case reflect.Map:
		n := 0
		for _, k := range v.MapKeys() {
			if elem := v.MapIndex(k); elem.Kind() == reflect.Interface && !elem.IsNil() &&
				(elem.Elem().Kind() == reflect.Map || elem.Elem().Kind() == reflect.Slice) {
				n += scribble(elem.Elem())
				continue
			}
			// A slice in a map shares its elements with the map's, so they
			// are written through it, as Evidence's facts are.
			if elem := v.MapIndex(k); elem.Kind() == reflect.Slice {
				n += scribble(elem)
				continue
			}
			v.SetMapIndex(k, reflect.ValueOf("scribbled").Convert(v.Type().Elem()))
			n++
		}
		return n
	case reflect.Interface:
		if v.IsNil() {
			return 0
		}
		if inner := v.Elem(); inner.Kind() == reflect.Map || inner.Kind() == reflect.Slice || inner.Kind() == reflect.Pointer {
			return scribble(inner)
		}
		if v.CanSet() {
			v.Set(reflect.ValueOf("scribbled"))
			return 1
		}
	case reflect.Pointer:
		if !v.IsNil() {
			return scribble(v.Elem())
		}
	}
	return 0
}

// What All, Get and Match hand out is the caller's to edit, however deep:
// the next answer is the census's, not the last caller's. Handed the census's
// own slices and maps, one caller's edit would change what every later caller
// in the process reads, such as a claim's multi_valued turned to yes, which
// empties the sub-package's projection of it.
func TestAnswersAreCopies(t *testing.T) {
	var pristine census
	if err := json.Unmarshal(raw, &pristine); err != nil {
		t.Fatal(err)
	}
	const github, eks = "https://token.actions.githubusercontent.com",
		"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
	written := 0
	all := All()
	for i := range all {
		written += scribble(reflect.ValueOf(&all[i]).Elem())
	}
	got, _ := Get(github)
	written += scribble(reflect.ValueOf(&got).Elem())
	matched, _, _ := Match(eks)
	written += scribble(reflect.ValueOf(&matched).Elem())
	if written < 1000 {
		t.Fatalf("wrote over %d values; the census's answers hold far more, so this test examined too little", written)
	}
	if again := All(); !reflect.DeepEqual(again, pristine.Issuers) {
		for i := range again {
			if !reflect.DeepEqual(again[i], pristine.Issuers[i]) {
				t.Errorf("an edit to an earlier answer reached All()[%d], %s", i, pristine.Issuers[i].Name)
			}
		}
	}
	if e, ok := Get(github); !ok || e.Name != "GitHub Actions" || !reflect.DeepEqual(e, byName(t, "GitHub Actions", "")) {
		t.Error("an edit to an earlier answer reached Get")
	}
	if e, _, ok := Match(eks); !ok || len(e.TenantMembership.Chain) == 0 || e.TenantMembership.Chain[0].Quote == "scribbled" {
		t.Error("an edit to an earlier answer reached Match")
	}
}

// The sub-package is generated from this census by scripts/build.py. Each of
// its entries must be the Tenancy projection of one census entry, in census
// order, and every entry the census can match must be in it.
func TestTheTenancySubPackageIsInStepWithTheCensus(t *testing.T) {
	var want []tenancy.Issuer
	for _, e := range All() {
		if matchable(e) {
			want = append(want, e.Tenancy())
		}
	}
	got := tenancy.All()
	if len(want) < 29 || len(got) != len(want) {
		t.Fatalf("the sub-package holds %d entries; the census has %d an issuer can match (at least 29)", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("entry %d: the sub-package says\n  %+v\nthe census says\n  %+v", i, got[i], want[i])
		}
	}
	if tenancy.CensusDate() != CensusDate() {
		t.Errorf("census date: sub-package %q, census %q", tenancy.CensusDate(), CensusDate())
	}
}

// What never pins is carried whole: every claim a verified not_tenancy list
// holds, and every literal a verified subject_forms list says never pins, so
// the classifier reads the census's guards and not only its tests'.
func TestTenancyCarriesWhatNeverPins(t *testing.T) {
	e := Issuer{Name: "invented", Issuer: "https://example.com",
		NotTenancy: NotTenancy{Value: "verified", Claims: []NotTenancyClaim{{Claim: "actor"}, {Claim: "prop_*"}}},
		SubjectForms: SubjectForms{Value: "verified", Forms: []SubjectForm{{LeadingLiteral: "org:"}},
			NeverPin: []NeverPin{{LeadingLiteral: "job:"}}},
	}
	got := e.Tenancy()
	if !slices.Equal(got.NotTenancy, []string{"actor", "prop_*"}) || !slices.Equal(got.NeverPin, []string{"job:"}) {
		t.Errorf("Tenancy() carries not_tenancy %q and never_pin %q; want [actor prop_*] and [job:]", got.NotTenancy, got.NeverPin)
	}
	e.NotTenancy.Value, e.SubjectForms.Value = "unverified", "unverified"
	if got := e.Tenancy(); got.NotTenancy != nil || got.NeverPin != nil {
		t.Errorf("Tenancy() carries not_tenancy %q and never_pin %q from unverified lists", got.NotTenancy, got.NeverPin)
	}
}

// The projection keeps what a classifier may rely on and nothing it must not:
// no unverified value, no multi-valued claim, no claim of unknown cardinality,
// and nothing from a list that is itself unverified.
func TestTenancyKeepsOnlyWhatIsVerified(t *testing.T) {
	e := Issuer{
		Name: "invented", Issuer: "https://example.com",
		AnonymousTokens: AnonymousTokens{Value: "unverified"},
		TenancyClaims: TenancyClaims{Value: "verified", Claims: []TenantClaim{
			{Claim: "single", Kind: "id", Scope: "owner", MultiValued: "no", Immutable: "unverified"},
			{Claim: "list", Kind: "id", Scope: "owner", MultiValued: "yes", Immutable: "yes"},
			{Claim: "unknown", Kind: "id", Scope: "owner", MultiValued: "unverified", Immutable: "yes"},
		}},
		SubjectForms:                SubjectForms{Value: "unverified", Forms: []SubjectForm{{LeadingLiteral: "x:"}}},
		OwnerCharset:                OwnerCharset{Value: "unverified", Characters: []string{"a-z"}},
		NamesUniqueRegardlessOfCase: NameCase{Value: "unverified"},
		Match:                       MatchRule{Value: "unverified", IssuerPattern: "https://<t>.example.com", TenantRecyclable: "no"},
		TenantMembership:            TenantMembership{Value: "unverified"},
		AWSIdentityProviderControls: AWSIdentityProviderControls{Value: "unverified", Keys: []string{"sub"}},
	}
	want := tenancy.Issuer{Name: "invented", Issuer: "https://example.com",
		TenancyClaims: []tenancy.Claim{{Claim: "single", Kind: "id", Scope: "owner"}}}
	if got := e.Tenancy(); !reflect.DeepEqual(got, want) {
		t.Errorf("Tenancy() = %+v, want %+v", got, want)
	}
}

// A key's record reaches the sub-package with multivalued yes where AWS's
// sentence says so, whatever its claim, and with nothing where the census
// records it unverified, which the sub-package reads as not known.
func TestTenancyCarriesAMultivaluedKeyAsYesAlone(t *testing.T) {
	e := Issuer{Name: "invented", Issuer: "https://example.com", AWSConditionKeys: AWSConditionKeys{Value: "verified",
		Keys: []AWSConditionKey{
			{Key: "amr", Claim: "amr", Multivalued: "yes"},
			{Key: "sub", Claim: "sub", Multivalued: "unverified"},
			{Key: "org/number", Claim: "unverified", TableClaim: "org:number", Why: "nested", Multivalued: "yes"},
			{Key: "org/name", Claim: "unverified", TableClaim: "org:name", Why: "nested", Multivalued: "unverified"},
		}}}
	want := []tenancy.ConditionKey{
		{Key: "amr", Claim: "amr", Multivalued: "yes"},
		{Key: "sub", Claim: "sub"},
		{Key: "org/number", TableClaim: "org:number", Multivalued: "yes"},
		{Key: "org/name", TableClaim: "org:name"},
	}
	if got := e.Tenancy().AWSConditionKeys; !reflect.DeepEqual(got, want) {
		t.Errorf("Tenancy().AWSConditionKeys = %+v, want %+v", got, want)
	}
	e.AWSConditionKeys.Value = "unverified"
	if got := e.Tenancy().AWSConditionKeys; got != nil {
		t.Errorf("an unverified key list reaches the sub-package as %+v", got)
	}
}

// A claim the census records multi-valued reaches the sub-package by its name
// where the list is verified, and not at all where it is unverified, which
// the sub-package reads as not known.
func TestTenancyCarriesTheMultiValuedClaimsByName(t *testing.T) {
	e := Issuer{Name: "invented", Issuer: "https://example.com", MultiValuedClaims: MultiValuedClaims{Value: "verified",
		Claims: []MultiValuedClaim{{Claim: "aud", Evidence: []Fact{{Source: "https://example.com/doc", Quote: "q", VerifiedAt: "2026-09-27"}}}}}}
	if got := e.Tenancy().MultiValuedClaims; !slices.Equal(got, []string{"aud"}) {
		t.Errorf("Tenancy().MultiValuedClaims = %q, want [aud]", got)
	}
	e.MultiValuedClaims.Value = "unverified"
	if got := e.Tenancy().MultiValuedClaims; got != nil {
		t.Errorf("an unverified list reaches the sub-package as %q", got)
	}
}

// facts gathers every Fact an entry's tenancy fields carry, with where it sits.
func facts(e Issuer) map[string][]Fact {
	out := map[string][]Fact{}
	add := func(where string, fs ...Fact) { out[where] = append(out[where], fs...) }
	a := e.AnonymousTokens
	add("anonymous_tokens.evidence", a.Evidence...)
	add("anonymous_tokens.chain", a.Chain...)
	add("anonymous_tokens.context", a.Context...)
	for _, c := range e.TenancyClaims.Claims {
		add("tenancy_claims."+c.Claim, c.Evidence)
		add("tenancy_claims."+c.Claim+".immutable_evidence", c.ImmutableEvidence...)
		add("tenancy_claims."+c.Claim+".context", c.Context...)
	}
	for _, c := range e.NotTenancy.Claims {
		add("not_tenancy."+c.Claim, c.Evidence)
		add("not_tenancy."+c.Claim+".context", c.Context...)
	}
	s := e.SubjectForms
	for _, f := range s.Forms {
		if f.Evidence != (Fact{}) {
			add("subject_forms."+f.Form, f.Evidence)
		}
		add("subject_forms."+f.Form+".chain", f.Chain...)
		add("subject_forms."+f.Form+".issued_for", f.IssuedFor...)
	}
	for _, n := range s.NeverPin {
		add("subject_forms.never_pin."+n.LeadingLiteral, n.Evidence)
	}
	add("subject_forms.chosen_by", s.ChosenBy...)
	add("subject_forms.evidence", s.Evidence...)
	add("owner_charset.evidence", e.OwnerCharset.Evidence...)
	add("owner_charset.context", e.OwnerCharset.Context...)
	add("repository_charset.evidence", e.RepositoryCharset.Evidence...)
	add("repository_charset.context", e.RepositoryCharset.Context...)
	add("service_account_subject.evidence", e.ServiceAccountSubject.Evidence...)
	for _, p := range e.ServiceAccountSubject.Parts {
		add("service_account_subject."+p.Kind+".evidence", p.Rule.Evidence...)
		add("service_account_subject."+p.Kind+".discrepancy", p.Rule.Discrepancy...)
	}
	add("names_unique_regardless_of_case.evidence", e.NamesUniqueRegardlessOfCase.Evidence...)
	add("names_unique_regardless_of_case.context", e.NamesUniqueRegardlessOfCase.Context...)
	m := e.Match
	add("match.evidence", m.Evidence...)
	add("match.context", m.Context...)
	add("match.tenant_syntax_evidence", m.TenantSyntaxEvidence...)
	add("match.tenant_immutable_evidence", m.TenantImmutableEvidence...)
	add("match.tenant_recyclable_evidence", m.TenantRecyclableEvidence...)
	for _, x := range m.NotAControlledTenant {
		add("match.not_a_controlled_tenant."+x.Tenant, x.Evidence)
		add("match.not_a_controlled_tenant."+x.Tenant+".context", x.Context...)
	}
	add("tenant_membership.evidence", e.TenantMembership.Evidence...)
	add("tenant_membership.chain", e.TenantMembership.Chain...)
	add("tenant_membership.context", e.TenantMembership.Context...)
	add("accounts.evidence", e.Accounts.Evidence...)
	add("aws_condition_keys.evidence", e.AWSConditionKeys.Evidence...)
	add("aws_condition_keys.chain", e.AWSConditionKeys.Chain...)
	add("aws_condition_keys.context", e.AWSConditionKeys.Context...)
	add("aws_identity_provider_controls.evidence", e.AWSIdentityProviderControls.Evidence...)
	add("aws_identity_provider_controls.discrepancy", e.AWSIdentityProviderControls.Discrepancy...)
	add("built_in.evidence", e.BuiltIn.Evidence...)
	add("built_in.discrepancy", e.BuiltIn.Discrepancy...)
	for field, fs := range e.Evidence {
		add("evidence."+field, fs...)
	}
	for _, c := range e.MultiValuedClaims.Claims {
		add("multi_valued_claims."+c.Claim, c.Evidence...)
		add("multi_valued_claims."+c.Claim+".context", c.Context...)
	}
	researchFacts(e.Research, "research", out)
	return out
}

var factKeys = map[string]bool{"source": true, "quote": true, "verified_at": true, "role": true,
	"observed": true, "method": true, "at": true, "result": true}

// researchFacts gathers the facts inside an entry's free-form research block:
// every mapping that carries any key a fact or an observation has, so a fact
// written under other names is reported rather than walked past. A key named
// observed whose value is a mapping or a list names a group, not an
// observation. A mapping that looks like a fact and carries a key a fact does
// not have is reported as broken rather than read as a fact with the key
// dropped.
func researchFacts(v any, where string, out map[string][]Fact) {
	switch x := v.(type) {
	case map[string]any:
		looksLikeFact := false
		for k, v := range x {
			switch v.(type) {
			case map[string]any, []any:
			default:
				looksLikeFact = looksLikeFact || factKeys[k]
			}
		}
		if looksLikeFact {
			for k := range x {
				if !factKeys[k] {
					out[where+" (not a fact: "+k+")"] = append(out[where+" (not a fact: "+k+")"], Fact{})
				}
			}
			var f Fact
			b, err := json.Marshal(x)
			if err == nil {
				err = json.Unmarshal(b, &f)
			}
			if err != nil {
				out[where+" (not a fact)"] = append(out[where+" (not a fact)"], Fact{})
				return
			}
			out[where] = append(out[where], f)
			return
		}
		for k, y := range x {
			researchFacts(y, where+"."+k, out)
		}
	case []any:
		for i, y := range x {
			researchFacts(y, fmt.Sprintf("%s[%d]", where, i), out)
		}
	}
}

// isPage reports whether s is an https URL that names a host: what the source
// of a vendor's sentence must be.
func isPage(s string) bool {
	u, err := url.Parse(s)
	return err == nil && strings.HasPrefix(s, "https://") && !strings.ContainsAny(s, " \t\n") &&
		strings.Contains(strings.Trim(u.Hostname(), "."), ".")
}

// isDay reports whether s is a day on the calendar, written YYYY-MM-DD.
func isDay(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

// isMoment reports whether s is a day, or a day and a UTC time: when an
// observation was made.
func isMoment(s string) bool {
	for _, layout := range []string{time.DateOnly, "2006-01-02T15:04Z", "2006-01-02T15:04:05Z"} {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

// observationMayStand reports whether an observation may sit where a fact
// does: beside a value rather than behind it, in research, or behind a claim
// or a leading literal that never pins, which cannot move a grant inward.
// Anywhere else a fact settles a value, and unverified means that no vendor
// sentence establishes it.
func observationMayStand(where string) bool {
	return strings.HasSuffix(where, ".context") || strings.HasPrefix(where, "research") ||
		strings.HasPrefix(where, "not_tenancy.") || strings.HasPrefix(where, "subject_forms.never_pin.") ||
		observedValues[strings.TrimPrefix(where, "evidence.")] && strings.HasPrefix(where, "evidence.")
}

// observedValues are the older fields that record what a live endpoint
// returned, so an observation is what stands behind them.
var observedValues = map[string]bool{"control_test": true, "control_test_result": true, "discovery_status": true,
	"jwks_status": true, "known_defect": true, "claims_advertised": true, "claims_advertised_fetched_at": true}

// N5: every fact keeps its own source URL, its exact quote and the date it
// was read; an observation keeps what was requested, how, when and what came
// back, and settles nothing. A fact with no source or no quote is not a fact.
func TestEveryFactHasASourceAQuoteAndADate(t *testing.T) {
	examined, observations := 0, 0
	for _, e := range All() {
		for where, fs := range facts(e) {
			for _, f := range fs {
				examined++
				observation := f.Observed != "" || f.Method != "" || f.At != "" || f.Result != ""
				switch {
				case observation && (f.Observed == "" || f.Method == "" || !isMoment(f.At) || f.Result == "" || f.Quote != "" || f.Source != ""):
					t.Errorf("%s %s: an observation needs observed, method, a dated at and result, and no quote: %+v", e.Name, where, f)
				case observation && !observationMayStand(where):
					t.Errorf("%s %s: an observation settles no value; it needs the vendor's sentence: %+v", e.Name, where, f)
				case !observation && (!isPage(f.Source) || strings.TrimSpace(f.Quote) == "" || !isDay(f.VerifiedAt)):
					t.Errorf("%s %s: a fact needs an https source, a quote and a verified_at date: %+v", e.Name, where, f)
				}
				if observation {
					observations++
				}
			}
		}
	}
	if examined < 150 || observations == 0 {
		t.Fatalf("examined %d facts, %d of them observations; the tenancy research recorded more than 150, and observations",
			examined, observations)
	}
}

// census is the embedded file as the Go type reads it.
type census struct {
	CensusDate string   `json:"census_date"`
	Issuers    []Issuer `json:"issuers"`
}

// recorded is what this release recorded for each entry it researched: the
// facts each field carries, counted where they sit, and the keys of the
// entry's research block. Every other test checks the facts that are there,
// so a block of them that vanished, an entry's research above all, would leave
// those tests green. A change to the census's facts changes this table in the
// same commit.
var recorded = map[string]struct {
	facts    map[string]int
	research []string
}{
	"Bitbucket Pipelines": {map[string]int{"accounts": 1, "anonymous_tokens": 4, "aws_condition_keys": 4,
		"match": 1, "multi_valued_claims": 2, "tenant_membership": 4},
		[]string{"population", "sources"}},
	"Buildkite": {map[string]int{}, nil},
	"CircleCI": {map[string]int{"accounts": 1, "anonymous_tokens": 3, "aws_condition_keys": 4, "match": 1,
		"tenant_membership": 2},
		[]string{"population", "sources"}},
	"GitHub Actions": {map[string]int{"accounts": 3, "anonymous_tokens": 5, "aws_condition_keys": 5,
		"aws_identity_provider_controls": 7, "names_unique_regardless_of_case": 2, "not_tenancy": 20,
		"owner_charset": 6, "repository_charset": 2, "research": 23, "subject_forms": 22, "tenancy_claims": 11},
		[]string{"aws", "context_can_contain", "fork_pull_requests", "immutable_subject", "issuer_variants", "population",
			"population_evidence", "sources"}},
	"GitHub Actions (enterprise issuer path)": {map[string]int{"accounts": 1, "anonymous_tokens": 7,
		"aws_condition_keys": 6, "match": 7, "tenant_membership": 1},
		[]string{"population", "sources"}},
	"GitLab.com": {map[string]int{"aws_condition_keys": 10, "owner_charset": 4, "research": 11, "subject_forms": 4,
		"tenancy_claims": 7}, []string{"fork_merge_requests", "namespace_path", "sources"}},
	"HCP Terraform (Terraform Cloud)": {map[string]int{"accounts": 6, "anonymous_tokens": 3, "aws_condition_keys": 4,
		"owner_charset": 1, "subject_forms": 2, "tenancy_claims": 3}, nil},
	"Spacelift": {map[string]int{"anonymous_tokens": 1, "aws_condition_keys": 4, "match": 1, "tenant_membership": 2},
		[]string{"population", "sources"}},
	"Amazon EKS (Kubernetes service account issuer / IRSA)": {map[string]int{"anonymous_tokens": 1,
		"aws_condition_keys": 4, "match": 2, "multi_valued_claims": 2, "service_account_subject": 9,
		"tenant_membership": 8}, []string{"population", "sources"}},
	"Azure Kubernetes Service (AKS workload identity)": {map[string]int{"anonymous_tokens": 3,
		"aws_condition_keys": 4, "match": 2, "multi_valued_claims": 2,
		"tenant_membership": 12}, []string{"population", "sources"}},
	"Google Kubernetes Engine (GKE)": {map[string]int{"anonymous_tokens": 2, "aws_condition_keys": 4,
		"match": 4, "multi_valued_claims": 2, "tenant_membership": 8},
		[]string{"population", "sources"}},
	"AWS (outbound identity federation)": {map[string]int{"anonymous_tokens": 2, "aws_condition_keys": 4,
		"match": 1, "multi_valued_claims": 1, "tenant_membership": 1},
		[]string{"population", "sources"}},
	"Google (accounts.google.com)": {map[string]int{"accounts": 1, "anonymous_tokens": 9,
		"aws_condition_keys": 7, "built_in": 3}, []string{"sources"}},
	"Amazon Cognito identity pools": {map[string]int{"anonymous_tokens": 9, "aws_condition_keys": 5,
		"built_in": 3, "multi_valued_claims": 2, "not_tenancy": 4,
		"research": 6, "subject_forms": 2}, []string{"aws", "population", "sources"}},
	"Login with Amazon": {map[string]int{"anonymous_tokens": 3, "aws_condition_keys": 2, "built_in": 3,
		"research": 1},
		[]string{"sources", "token_kind"}},
	"Facebook": {map[string]int{"anonymous_tokens": 3, "aws_condition_keys": 2, "built_in": 3, "research": 1},
		[]string{"sources", "token_kind"}},
	"Microsoft Entra ID": {map[string]int{"anonymous_tokens": 1, "aws_condition_keys": 4, "match": 7,
		"tenant_membership": 7},
		[]string{"population", "sources"}},
}

func TestEveryResearchedEntryKeepsWhatWasRecorded(t *testing.T) {
	examined, total := 0, 0
	for _, e := range All() {
		if e.Researched != "in_release" {
			continue
		}
		want, ok := recorded[e.Name]
		if !ok {
			t.Errorf("%s is researched in this release and recorded here nowhere", e.Name)
			continue
		}
		examined++
		got := map[string]int{}
		for where, fs := range facts(e) {
			if len(fs) > 0 {
				got[strings.SplitN(where, ".", 2)[0]] += len(fs)
				total += len(fs)
			}
		}
		if !reflect.DeepEqual(got, want.facts) {
			t.Errorf("%s: facts per field %v; the release recorded %v", e.Name, got, want.facts)
		}
		var keys []string
		for k := range e.Research {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, want.research) {
			t.Errorf("%s: research holds %q; the release recorded %q", e.Name, keys, want.research)
		}
	}
	if examined != len(recorded) || total == 0 {
		t.Fatalf("examined %d of the %d entries recorded, holding %d facts", examined, len(recorded), total)
	}
}

// The embedded census decodes into Issuer with no key left over, so no field
// the census carries is silently dropped by the Go type.
func TestTheGoTypeReadsEveryField(t *testing.T) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c census
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("the census carries a field Issuer does not: %v", err)
	}
	if len(c.Issuers) != len(All()) {
		t.Fatalf("strict decode read %d entries, the package %d", len(c.Issuers), len(All()))
	}
}

func oneOf(v string, allowed ...string) bool { return slices.Contains(allowed, v) }

func TestTheNewFieldsKeepTheirVocabularies(t *testing.T) {
	threeWay := []string{"yes", "no", "unverified"}
	claims, keys := 0, 0
	for _, e := range All() {
		n := e.Name
		if !oneOf(e.Researched, "in_release", "not_in_this_release") {
			t.Errorf("%s: researched %q", n, e.Researched)
		}
		if !oneOf(e.AnonymousTokens.Value, threeWay...) || !oneOf(e.AnonymousTokens.Basis, "", "chain") {
			t.Errorf("%s: anonymous_tokens %q, basis %q", n, e.AnonymousTokens.Value, e.AnonymousTokens.Basis)
		}
		for field, v := range map[string]string{"tenancy_claims": e.TenancyClaims.Value, "not_tenancy": e.NotTenancy.Value,
			"subject_forms": e.SubjectForms.Value, "owner_charset": e.OwnerCharset.Value,
			"repository_charset": e.RepositoryCharset.Value, "match": e.Match.Value,
			"accounts": e.Accounts.Value, "aws_condition_keys": e.AWSConditionKeys.Value,
			"aws_identity_provider_controls": e.AWSIdentityProviderControls.Value,
			"service_account_subject":        e.ServiceAccountSubject.Value} {
			if !oneOf(v, "verified", "unverified") {
				t.Errorf("%s: %s value %q", n, field, v)
			}
		}
		if !oneOf(e.TenantMembership.Value, "controlled", "unverified") {
			t.Errorf("%s: tenant_membership %q", n, e.TenantMembership.Value)
		}
		if !oneOf(e.NamesUniqueRegardlessOfCase.Value, threeWay...) {
			t.Errorf("%s: names_unique_regardless_of_case %q", n, e.NamesUniqueRegardlessOfCase.Value)
		}
		if !oneOf(e.BuiltIn.Value, "yes", "unverified") {
			t.Errorf("%s: built_in %q", n, e.BuiltIn.Value)
		}
		seen := map[string]bool{}
		for _, c := range e.TenancyClaims.Claims {
			claims++
			if !oneOf(c.Kind, "name", "id") || !oneOf(c.Scope, "owner", "repository", "enterprise") ||
				!oneOf(c.MultiValued, threeWay...) || !oneOf(c.Immutable, threeWay...) || seen[c.Claim] {
				t.Errorf("%s: tenancy claim %+v", n, c)
			}
			seen[c.Claim] = true
		}
		for _, c := range e.NotTenancy.Claims {
			if seen[c.Claim] || c.Why == "" {
				t.Errorf("%s: %s is both a tenancy claim and not one, or says no why", n, c.Claim)
			}
		}
		for _, f := range e.SubjectForms.Forms {
			if f.LeadingLiteral == "" || len(f.OwnerParts)+len(f.RepositoryParts) == 0 {
				t.Errorf("%s: subject form %q has no leading literal or no parts", n, f.Form)
			}
			for _, p := range append(slices.Clone(f.OwnerParts), f.RepositoryParts...) {
				if !oneOf(p.Kind, "name", "id") || len(p.DelimiterAfter) != 1 {
					t.Errorf("%s: subject form %q part %+v", n, f.Form, p)
				}
			}
		}
		for _, c := range e.OwnerCharset.Characters {
			if !(len(c) == 1 || len(c) == 3 && c[1] == '-' && c[0] < c[2]) {
				t.Errorf("%s: owner character item %q is neither one character nor a range", n, c)
			}
		}
		for _, k := range e.AWSConditionKeys.Keys {
			keys++
			if !oneOf(k.Multivalued, "yes", "unverified") {
				t.Errorf("%s: condition key %s multivalued %q", n, k.Key, k.Multivalued)
			}
		}
		if m := e.MultiValuedClaims; !oneOf(m.Value, "verified", "unverified") || (m.Value == "verified") != (len(m.Claims) > 0) {
			t.Errorf("%s: multi_valued_claims %q with %d claims", n, m.Value, len(m.Claims))
		}
		if m := e.Match; m.Value == "verified" {
			if !oneOf(m.TenantKind, "name", "id") || !oneOf(m.TenantSyntax, "", "guid") ||
				!oneOf(m.TenantImmutable, "", "yes", "no", "unverified") || !oneOf(m.TenantRecyclable, threeWay...) {
				t.Errorf("%s: match %+v", n, m)
			}
		}
	}
	if claims == 0 || keys == 0 {
		t.Fatalf("examined %d tenancy claims and %d condition keys; the census holds both", claims, keys)
	}
}

// A value other than unverified is a claim about a vendor, and a claim with
// nothing behind it is not a fact.
func TestAVerifiedValueCarriesItsEvidence(t *testing.T) {
	controlled, patterns := 0, 0
	for _, e := range All() {
		n := e.Name
		a := e.AnonymousTokens
		if (a.Value == "yes" || a.Value == "no") && len(a.Evidence)+len(a.Chain) == 0 {
			t.Errorf("%s: anonymous_tokens %q with no evidence", n, a.Value)
		}
		if a.Basis == "chain" && len(a.Chain) == 0 {
			t.Errorf("%s: basis chain with no chain", n)
		}
		if a.Value == "unverified" && e.Researched == "in_release" && a.WhyUnverified == "" {
			t.Errorf("%s: researched, and anonymous_tokens unverified with no why", n)
		}
		if m := e.TenantMembership; m.Value == "controlled" {
			controlled++
			if len(m.Evidence)+len(m.Chain) == 0 || e.Match.Value != "verified" {
				t.Errorf("%s: a controlled tenant needs its evidence or its chain, and a verified pattern", n)
			}
		}
		if m := e.TenantMembership; m.Basis == "chain" && (len(m.Chain) == 0 || m.Value != "controlled") {
			t.Errorf("%s: membership basis chain on %q with %d links", n, m.Value, len(m.Chain))
		}
		for _, c := range e.TenancyClaims.Claims {
			if (c.Immutable == "yes" || c.Immutable == "no") && len(c.ImmutableEvidence) == 0 {
				t.Errorf("%s: %s immutable %q with no evidence", n, c.Claim, c.Immutable)
			}
		}
		if s := e.SubjectForms; s.Value == "verified" && len(s.Forms) == 0 && len(s.Evidence) == 0 {
			t.Errorf("%s: subject forms recorded as none, with nothing to say so", n)
		}
		if o := e.OwnerCharset; o.Value == "verified" && (len(o.Characters) == 0 || len(o.Evidence) == 0 || o.Description == "") {
			t.Errorf("%s: an owner character set needs its characters, its description and its evidence", n)
		}
		if o := e.RepositoryCharset; o.Value == "verified" && (len(o.Characters) == 0 || len(o.Evidence) == 0 || o.Description == "") {
			t.Errorf("%s: a repository character set needs its characters, its description and its evidence", n)
		}
		if p := e.AWSIdentityProviderControls; p.Value == "verified" && (len(p.Keys) == 0 || p.ExistingTrustPolicies != "not_evaluated" ||
			len(p.Evidence) == 0) || p.Value != "verified" && (len(p.Keys) != 0 || p.ExistingTrustPolicies != "" || len(p.Evidence) != 0) {
			t.Errorf("%s: AWS's check %+v; a verified check needs its keys, its reading of existing trust policies and its "+
				"evidence, and an unverified one names none", n, p)
		}
		if v := e.NamesUniqueRegardlessOfCase.Value; (v == "yes" || v == "no") && len(e.NamesUniqueRegardlessOfCase.Evidence) == 0 {
			t.Errorf("%s: names_unique_regardless_of_case %q with no evidence", n, v)
		}
		if m := e.Match; m.Value == "verified" {
			patterns++
			if m.IssuerPattern == "" || m.TenantPlaceholder == "" || len(m.Evidence) == 0 {
				t.Errorf("%s: a verified pattern needs its pattern, its tenant and its evidence", n)
			}
			if m.TenantSyntax != "" && len(m.TenantSyntaxEvidence) == 0 {
				t.Errorf("%s: tenant syntax %q with no evidence", n, m.TenantSyntax)
			}
			if (m.TenantImmutable == "yes" || m.TenantImmutable == "no") && len(m.TenantImmutableEvidence) == 0 {
				t.Errorf("%s: tenant_immutable %q with no evidence", n, m.TenantImmutable)
			}
			if (m.TenantRecyclable == "yes" || m.TenantRecyclable == "no") && len(m.TenantRecyclableEvidence) == 0 {
				t.Errorf("%s: tenant_recyclable %q with no evidence", n, m.TenantRecyclable)
			}
		}
		if e.BuiltIn.Value == "yes" && (len(e.BuiltIn.Evidence) == 0 || e.BuiltIn.Principal == "") {
			t.Errorf("%s: built_in with no evidence or no principal", n)
		}
		if a := e.Accounts; a.Value == "verified" && (a.Platform == "" || len(a.Evidence) == 0) ||
			a.Value != "verified" && (a.Platform != "" || a.DeclarationNamespace != "") {
			t.Errorf("%s: accounts %+v; a platform needs its evidence, and an unverified block names none", n, a)
		}
	}
	// Nine patterns, and six tenants whose owner the vendor says controls who
	// obtains tokens: no sentence in this release says who can cause a
	// Spacelift run or a Bitbucket pipeline, and Microsoft's defaults let any
	// user of a work tenant invite guests and consent to applications.
	if patterns != 9 || controlled != 6 {
		t.Fatalf("examined %d verified patterns and %d controlled memberships; the census records 9 and 6", patterns, controlled)
	}
}

// Every entry says whether this release researched it, and an entry it did
// not research holds only unverified in its new fields: each is written out,
// and each reads unverified and nothing else.
func TestEveryEntrySaysWhetherItWasResearched(t *testing.T) {
	var doc struct {
		Issuers []map[string]json.RawMessage `json:"issuers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	fields := []string{"anonymous_tokens", "tenancy_claims", "not_tenancy", "subject_forms", "owner_charset",
		"repository_charset", "names_unique_regardless_of_case", "match", "tenant_membership", "built_in", "accounts",
		"aws_condition_keys", "aws_identity_provider_controls", "service_account_subject"}
	var inRelease []string
	unresearched := 0
	for _, e := range doc.Issuers {
		var name, state string
		if err := json.Unmarshal(e["name"], &name); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(e["researched"], &state); err != nil {
			t.Errorf("%s: no researched field: %v", name, err)
			continue
		}
		for _, k := range fields {
			if _, ok := e[k]; !ok {
				t.Errorf("%s does not write out %s", name, k)
			}
		}
		if state == "in_release" {
			inRelease = append(inRelease, name)
			continue
		}
		unresearched++
		for _, k := range fields {
			if string(e[k]) != `{"value":"unverified"}` {
				t.Errorf("%s was not researched in this release, yet its %s reads %s", name, k, e[k])
			}
		}
		if _, ok := e["research"]; ok {
			t.Errorf("%s was not researched in this release, yet carries research", name)
		}
	}
	slices.Sort(inRelease)
	want := slices.Clone(researched)
	slices.Sort(want)
	if !slices.Equal(inRelease, want) {
		t.Errorf("researched in this release: %q\nthe research list: %q", inRelease, want)
	}
	if unresearched < 27 {
		t.Fatalf("examined %d entries this release did not research; the census has 27", unresearched)
	}
}

// GitHub's owner character set cites its sources, and the organisation-name
// sentence is AWS's, not GitHub's, which the census must say.
func TestGitHubsOwnerCharacterSetNamesItsSources(t *testing.T) {
	gh := byName(t, "GitHub Actions", "")
	if gh.OwnerCharset.Value != "verified" || len(gh.OwnerCharset.Characters) == 0 {
		t.Fatalf("GitHub's owner character set is not recorded: %+v", gh.OwnerCharset)
	}
	tg := gh.Tenancy()
	for _, r := range "/@:" {
		if tg.OwnerNameMayContain(r) {
			t.Errorf("GitHub's owner characters %q admit the delimiter %q", gh.OwnerCharset.Characters, r)
		}
	}
	aws, github := 0, 0
	for _, f := range gh.OwnerCharset.Evidence {
		switch {
		case strings.HasPrefix(f.Source, "https://docs.aws.amazon.com/"):
			aws++
			if !strings.Contains(f.Role, "AWS") || !strings.Contains(f.Quote, "organization name") {
				t.Errorf("the organisation-name sentence from %s is not labelled as AWS's: role %q", f.Source, f.Role)
			}
		case strings.HasPrefix(f.Source, "https://docs.github.com/"):
			github++
			if f.Role == "" {
				t.Errorf("a GitHub source of the character set says no role: %+v", f)
			}
		}
	}
	if aws != 1 || github < 3 {
		t.Errorf("GitHub's owner character set cites %d GitHub sentences and %d AWS ones; it rests on GitHub's and one of AWS's",
			github, aws)
	}
	if n := gh.NamesUniqueRegardlessOfCase; n.Value != "unverified" || len(n.LookedIn) == 0 {
		t.Errorf("GitHub names_unique_regardless_of_case = %q, looked in %d pages; no GitHub page states it", n.Value, len(n.LookedIn))
	}
	never := map[string]bool{}
	for _, np := range gh.SubjectForms.NeverPin {
		never[np.LeadingLiteral] = true
	}
	if !never["job_workflow_ref:"] {
		t.Error("GitHub: job_workflow_ref: is not recorded as a leading literal that never pins")
	}
	notTenancy := map[string]bool{}
	for _, c := range gh.NotTenancy.Claims {
		notTenancy[c.Claim] = true
	}
	for _, c := range []string{"actor", "actor_id", "job_workflow_ref", "job_workflow_sha", "environment", "ref",
		"event_name", "runner_environment", "repository_visibility", "workflow_ref", "enterprise"} {
		if !notTenancy[c] {
			t.Errorf("GitHub: %s is not recorded in not_tenancy: it names no owner, repository or enterprise", c)
		}
	}
}

// GitHub names the characters a repository's name can hold, and in both repo:
// forms the repository's name follows the owner's /. The census records them
// as a set of their own, on GitHub's sentences alone, and the tenancy
// sub-package carries it, so a reader can tell that no repository's name holds
// a character outside it.
func TestGitHubsRepositoryCharacterSetIsGitHubs(t *testing.T) {
	type charset struct {
		Value      string   `json:"value"`
		Characters []string `json:"characters"`
		Evidence   []Fact   `json:"evidence"`
		Context    []Fact   `json:"context"`
	}
	var doc struct {
		Issuers []map[string]json.RawMessage `json:"issuers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want := []string{"A-Z", "a-z", "0-9", ".", "-", "_"}
	sentences := map[string]string{
		"The repository name must not exceed 100 characters, and can only contain ASCII letters, digits, and the " +
			"characters `.`, `-`, and `_`.": "https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository",
		"The `@` separator is used between names and IDs because `@` cannot appear in GitHub usernames or repository names.": "https://docs.github.com/en/actions/reference/security/oidc",
	}
	found := false
	for _, e := range doc.Issuers {
		var name string
		if err := json.Unmarshal(e["name"], &name); err != nil {
			t.Fatal(err)
		}
		if name != "GitHub Actions" {
			continue
		}
		found = true
		if _, ok := e["repository_charset"]; !ok {
			t.Fatal("GitHub Actions writes out no repository_charset")
		}
		var rc, oc charset
		if err := json.Unmarshal(e["repository_charset"], &rc); err != nil {
			t.Fatalf("GitHub Actions repository_charset: %v", err)
		}
		if err := json.Unmarshal(e["owner_charset"], &oc); err != nil {
			t.Fatalf("GitHub Actions owner_charset: %v", err)
		}
		if rc.Value != "verified" || !slices.Equal(rc.Characters, want) {
			t.Errorf("GitHub's repository characters are %q %q; GitHub's sentence names %q", rc.Value, rc.Characters, want)
		}
		quoted := map[string]bool{}
		for _, f := range rc.Evidence {
			if !strings.HasPrefix(f.Source, "https://docs.github.com/") || f.VerifiedAt == "" || f.Role == "" {
				t.Errorf("GitHub's repository characters rest on a sentence that is not GitHub's, or says no date or role: %+v", f)
			}
			if sentences[f.Quote] == f.Source {
				quoted[f.Quote] = true
			}
		}
		if len(quoted) != len(sentences) || len(rc.Evidence) != len(sentences) {
			t.Errorf("GitHub's repository characters quote %d of GitHub's %d sentences, in %d facts", len(quoted),
				len(sentences), len(rc.Evidence))
		}
		for _, f := range slices.Concat(oc.Evidence, oc.Context) {
			if strings.HasPrefix(f.Quote, "The repository name must not exceed") {
				t.Errorf("the repository-name sentence is still held under owner_charset, from %s", f.Source)
			}
		}
	}
	if !found {
		t.Fatal("no census entry GitHub Actions")
	}
	var sub struct {
		Issuers []map[string]json.RawMessage `json:"issuers"`
	}
	readJSON(t, "tenancy/tenancy.json", &sub)
	carried := 0
	for _, e := range sub.Issuers {
		var name string
		var chars []string
		if err := json.Unmarshal(e["name"], &name); err != nil {
			t.Fatal(err)
		}
		if b, ok := e["repository_name_characters"]; ok {
			if err := json.Unmarshal(b, &chars); err != nil {
				t.Fatal(err)
			}
			carried++
		}
		if name == "GitHub Actions" && !slices.Equal(chars, want) {
			t.Errorf("the tenancy sub-package carries GitHub's repository characters as %q, want %q", chars, want)
		}
	}
	if carried != 1 {
		t.Errorf("%d entries of the tenancy sub-package carry repository characters; the census verifies GitHub's alone", carried)
	}
}

// AWS checks a trust policy that trusts GitHub's issuer when it is created or
// updated, and does not evaluate trust policies that existed before. Its two
// pages name the keys the check reads differently: its page on creating a role
// for an OIDC provider says the policy must test
// token.actions.githubusercontent.com:sub, with a value that is not solely a
// wildcard character or null, and its table of shared providers names sub or
// job_workflow_ref. The census records both keys, with the table among the
// check's evidence and the sentence that names sub alone as its one
// discrepancy, and the tenancy sub-package carries both, so a reader can tell
// that a policy that tests neither was not saved under the check, on either
// page, and that one that exists may test neither.
func TestAWSChecksGitHubsTrustPoliciesOnlyWhenSaved(t *testing.T) {
	type controls struct {
		Value                 string   `json:"value"`
		Keys                  []string `json:"keys"`
		ExistingTrustPolicies string   `json:"existing_trust_policies"`
		Evidence              []Fact   `json:"evidence"`
		Discrepancy           []Fact   `json:"discrepancy"`
	}
	const (
		oidc     = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html"
		table    = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html"
		markdown = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.md"
		subAlone = "When GitHub's OIDC IdP is the trusted Principal for your role, IAM checks the role trust policy " +
			"condition to verify that the condition key `token.actions.githubusercontent.com:sub` is present and " +
			"that its value is not solely a wildcard character (* and ?) or null."
		row = "| [GitHub actions](https://docs.github.com/en/actions/security-for-github-actions/" +
			"security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services) " +
			"| https://token.actions.githubusercontent.com | sub or job\\_workflow\\_ref | " +
			"`token.actions.githubusercontent.com:sub`<br />or<br />`token.actions.githubusercontent.com:job_workflow_ref` |"
	)
	sentences := map[string]string{
		subAlone: oidc,
		"IAM performs this check when the trust policy is created or updated.": oidc,
		"If the condition key `token.actions.githubusercontent.com:sub` is not present, or the key value doesn't " +
			"satisfy the mentioned value criteria, the request will fail and return an error.": oidc,
		"Identity-provider controls will not be evaluated by IAM for existing OIDC role trust policies.": table,
		"For any modifications to the role trust policy for existing OIDC roles, IAM will require that " +
			"identity-provider controls be included in the role trust policy.": table,
	}
	evidence := maps.Clone(sentences)
	evidence[row] = markdown
	keys := []string{"sub", "job_workflow_ref"}
	var doc struct {
		Issuers []map[string]json.RawMessage `json:"issuers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range doc.Issuers {
		var name string
		if err := json.Unmarshal(e["name"], &name); err != nil {
			t.Fatal(err)
		}
		if name != "GitHub Actions" {
			continue
		}
		found = true
		written, ok := e["aws_identity_provider_controls"]
		if !ok {
			t.Fatal("GitHub Actions writes out no aws_identity_provider_controls")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(written, &fields); err != nil {
			t.Fatalf("GitHub Actions aws_identity_provider_controls: %v", err)
		}
		if one, ok := fields["key"]; ok {
			t.Errorf("AWS's check on GitHub's issuer names one key, %s; AWS's pages name sub or job_workflow_ref", one)
		}
		var c controls
		if err := json.Unmarshal(written, &c); err != nil {
			t.Fatalf("GitHub Actions aws_identity_provider_controls: %v", err)
		}
		if c.Value != "verified" || !slices.Equal(c.Keys, keys) || c.ExistingTrustPolicies != "not_evaluated" {
			t.Errorf("AWS's check on GitHub's issuer reads %q, keys %q, existing trust policies %q; AWS's pages "+
				"say verified, %q and not_evaluated", c.Value, c.Keys, c.ExistingTrustPolicies, keys)
		}
		quoted := map[string]bool{}
		for _, f := range c.Evidence {
			if f.VerifiedAt != "2026-11-23" || f.Role == "" {
				t.Errorf("AWS's check rests on a sentence not read on 23 November, or with no role: %+v", f)
			}
			if evidence[f.Quote] == f.Source {
				quoted[f.Quote] = true
			}
		}
		if len(quoted) != len(evidence) || len(c.Evidence) != len(evidence) {
			t.Errorf("AWS's check quotes %d of AWS's %d sentences and rows, in %d facts", len(quoted), len(evidence),
				len(c.Evidence))
		}
		if len(c.Discrepancy) != 1 || c.Discrepancy[0].Quote != subAlone || c.Discrepancy[0].Source != oidc ||
			c.Discrepancy[0].VerifiedAt != "2026-11-23" || c.Discrepancy[0].Role == "" {
			t.Errorf("AWS's sentence that names sub alone, where its table names sub or job_workflow_ref, is not "+
				"held as the check's one discrepancy: %+v", c.Discrepancy)
		}
		var research struct {
			AWS map[string]json.RawMessage `json:"aws"`
		}
		if err := json.Unmarshal(e["research"], &research); err != nil {
			t.Fatal(err)
		}
		for k, v := range research.AWS {
			for s := range sentences {
				if strings.Contains(string(v), s[:40]) {
					t.Errorf("research.aws.%s still holds AWS's sentence %q", k, s[:40])
				}
			}
		}
	}
	if !found {
		t.Fatal("no census entry GitHub Actions")
	}
	var sub struct {
		Issuers []map[string]json.RawMessage `json:"issuers"`
	}
	readJSON(t, "tenancy/tenancy.json", &sub)
	carried := 0
	for _, e := range sub.Issuers {
		var name string
		var got []string
		if err := json.Unmarshal(e["name"], &name); err != nil {
			t.Fatal(err)
		}
		if one, ok := e["aws_required_condition_key"]; ok {
			t.Errorf("%s: the tenancy sub-package carries one key AWS requires, %s", name, one)
		}
		if b, ok := e["aws_identity_provider_control_keys"]; ok {
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			carried++
		}
		if name == "GitHub Actions" && !slices.Equal(got, keys) {
			t.Errorf("the tenancy sub-package carries the keys AWS checks GitHub's trust policies for as %q, want %q",
				got, keys)
		}
	}
	if carried != 1 {
		t.Errorf("%d entries of the tenancy sub-package carry the keys AWS checks; the census verifies GitHub's alone",
			carried)
	}
}

// An EKS token's sub names one service account: AWS's trust policy spells it
// system:serviceaccount:, the namespace, a colon and the account's name, and
// Kubernetes says what each name can hold. The census records both, every
// other entry holds it unverified, and the tenancy sub-package carries the
// literal, the delimiter and each name's characters, edges and length.
func TestEKSNamesItsServiceAccountInSub(t *testing.T) {
	const eks = "Amazon EKS (Kubernetes service account issuer / IRSA)"
	type rule struct {
		Value           string   `json:"value"`
		Description     string   `json:"description"`
		Characters      []string `json:"characters"`
		FirstCharacters []string `json:"first_characters"`
		LastCharacters  []string `json:"last_characters"`
		MaxLength       int      `json:"max_length"`
		Evidence        []Fact   `json:"evidence"`
		Discrepancy     []Fact   `json:"discrepancy"`
		Note            string   `json:"note"`
	}
	type part struct {
		Kind           string `json:"kind"`
		DelimiterAfter string `json:"delimiter_after"`
		Rule           rule   `json:"rule"`
	}
	type subject struct {
		Value          string `json:"value"`
		LeadingLiteral string `json:"leading_literal"`
		Parts          []part `json:"parts"`
		Evidence       []Fact `json:"evidence"`
	}
	const (
		aws        = "https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html"
		namespaces = "https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/"
		names      = "https://kubernetes.io/docs/concepts/overview/working-with-objects/names/"
		accounts   = "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"
		validation = "https://raw.githubusercontent.com/kubernetes/apimachinery/master/pkg/util/validation/validation.go"
	)
	// Each list of sentences, by the page it is read on, as the census must
	// quote it.
	sentences := map[string]map[string]string{
		"evidence": {
			`"$oidc_provider:sub": "system:serviceaccount:$namespace:$service_account"`: aws,
			"If you want to allow all service accounts within a namespace to use the role, then copy the following " +
				"contents to your device. Replace StringEquals with StringLike and replace $service_account with *.": aws,
		},
		"namespace": {
			"As a result, all namespace names must be valid RFC 1123 DNS labels.": namespaces,
			"Some resource types require their names to follow the DNS label standard as defined in RFC 1123. This " +
				"means the name must: contain at most 63 characters contain only lowercase alphanumeric characters or " +
				"'-' start with an alphabetic character end with an alphanumeric character": names,
			"a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-', and must start and " +
				"end with an alphanumeric character": validation,
		},
		"namespace discrepancy": {
			"start with an alphabetic character": names,
			"While RFC 1123 technically allows labels to start with digits, the current Kubernetes implementation " +
				"requires both RFC 1035 and RFC 1123 labels to start with an alphabetic character.": names,
		},
		"service_account": {
			"The name of a ServiceAccount object must be a valid DNS subdomain name.": accounts,
			"Most resource types require a name that can be used as a DNS subdomain name as defined in RFC 1123. " +
				"This means the name must: contain no more than 253 characters contain only lowercase alphanumeric " +
				"characters, '-' or '.' start with an alphanumeric character end with an alphanumeric character": names,
		},
	}
	// Every sentence was read on 23 November but the names page's line
	// under its RFC 1123 Label Names heading, read again on 24 November.
	readOn := func(quote string) string {
		if quote == "start with an alphabetic character" {
			return "2026-11-24"
		}
		return "2026-11-23"
	}
	quotes := func(where string, fs []Fact) {
		t.Helper()
		want := sentences[where]
		got := map[string]string{}
		for _, f := range fs {
			if f.VerifiedAt != readOn(f.Quote) || f.Role == "" {
				t.Errorf("%s: a sentence read on another day, or with no role: %+v", where, f)
			}
			got[f.Quote] = f.Source
		}
		if !reflect.DeepEqual(got, want) || len(fs) != len(want) {
			t.Errorf("%s quotes\n  %q\nwant\n  %q", where, got, want)
		}
	}
	var doc struct {
		Issuers []map[string]json.RawMessage `json:"issuers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range doc.Issuers {
		var name string
		if err := json.Unmarshal(e["name"], &name); err != nil {
			t.Fatal(err)
		}
		if name != eks {
			if string(e["service_account_subject"]) != `{"value":"unverified"}` {
				t.Errorf("%s: service_account_subject reads %s; the census verifies EKS's alone", name, e["service_account_subject"])
			}
			continue
		}
		found = true
		var s subject
		if err := json.Unmarshal(e["service_account_subject"], &s); err != nil {
			t.Fatalf("%s service_account_subject: %v", eks, err)
		}
		if s.Value != "verified" || s.LeadingLiteral != "system:serviceaccount:" || len(s.Parts) != 2 {
			t.Fatalf("EKS's subject is %q led by %q in %d parts; AWS's trust policy prints system:serviceaccount:, "+
				"a namespace and a service account", s.Value, s.LeadingLiteral, len(s.Parts))
		}
		quotes("evidence", s.Evidence)
		ns, sa := s.Parts[0], s.Parts[1]
		if ns.Kind != "namespace" || ns.DelimiterAfter != ":" || sa.Kind != "service_account" || sa.DelimiterAfter != "" {
			t.Errorf("EKS's parts are %q then %q, delimited by %q and %q; want namespace, a colon, then service_account",
				ns.Kind, sa.Kind, ns.DelimiterAfter, sa.DelimiterAfter)
		}
		for _, c := range []struct {
			p                 part
			chars, first, end []string
			max               int
		}{
			{ns, []string{"a-z", "0-9", "-"}, []string{"a-z", "0-9"}, []string{"a-z", "0-9"}, 63},
			{sa, []string{"a-z", "0-9", "-", "."}, []string{"a-z", "0-9"}, []string{"a-z", "0-9"}, 253},
		} {
			r := c.p.Rule
			if r.Value != "verified" || !slices.Equal(r.Characters, c.chars) || !slices.Equal(r.FirstCharacters, c.first) ||
				!slices.Equal(r.LastCharacters, c.end) || r.MaxLength != c.max || r.Description == "" {
				t.Errorf("%s: %q %q, first %q, last %q, at most %d; Kubernetes's sentences give %q, first %q, last %q, "+
					"at most %d", c.p.Kind, r.Value, r.Characters, r.FirstCharacters, r.LastCharacters, r.MaxLength,
					c.chars, c.first, c.end, c.max)
			}
			quotes(c.p.Kind, r.Evidence)
		}
		quotes("namespace discrepancy", ns.Rule.Discrepancy)
		if ns.Rule.Note == "" || len(sa.Rule.Discrepancy) != 0 {
			t.Errorf("the namespace's first characters need a note on the discrepancy, and the service account's "+
				"rule has none: %q, %d", ns.Rule.Note, len(sa.Rule.Discrepancy))
		}
	}
	if !found {
		t.Fatal("no census entry " + eks)
	}
	var sub struct {
		Issuers []map[string]json.RawMessage `json:"issuers"`
	}
	readJSON(t, "tenancy/tenancy.json", &sub)
	want := `{"leading_literal":"system:serviceaccount:","parts":[` +
		`{"kind":"namespace","delimiter_after":":","characters":["a-z","0-9","-"],"first_characters":["a-z","0-9"],` +
		`"last_characters":["a-z","0-9"],"max_length":63},` +
		`{"kind":"service_account","characters":["a-z","0-9","-","."],"first_characters":["a-z","0-9"],` +
		`"last_characters":["a-z","0-9"],"max_length":253}]}`
	carried := 0
	for _, e := range sub.Issuers {
		var name string
		if err := json.Unmarshal(e["name"], &name); err != nil {
			t.Fatal(err)
		}
		b, ok := e["service_account_subject"]
		if !ok {
			continue
		}
		carried++
		var got, wanted any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(want), &wanted); err != nil {
			t.Fatal(err)
		}
		if name != eks || !reflect.DeepEqual(got, wanted) {
			t.Errorf("the tenancy sub-package carries %s's service account subject as %s; want %s for EKS alone", name, b, want)
		}
	}
	if carried != 1 {
		t.Errorf("%d entries of the tenancy sub-package carry a service account subject; the census verifies EKS's alone", carried)
	}
}

// The four providers STS accepts with no identity provider in the account,
// and the discrepancy between AWS's pages about them.
func TestTheBuiltInProvidersAreRecorded(t *testing.T) {
	for _, name := range []string{"Amazon Cognito identity pools", "Login with Amazon", "Facebook", "Google (accounts.google.com)"} {
		e := byName(t, name, "")
		if e.BuiltIn.Value != "yes" {
			t.Errorf("%s: not recorded as a built-in provider", name)
		}
		if got, _, ok := Match(e.Issuer); !ok || got.Name != name {
			t.Errorf("%s: its issuer %q does not match its own entry", name, e.Issuer)
		}
	}
	if lwa := byName(t, "Login with Amazon", ""); len(lwa.BuiltIn.Discrepancy) < 2 || lwa.BuiltIn.Note == "" {
		t.Errorf("Login with Amazon: the census records %d pages naming three built-ins; AWS has two", len(lwa.BuiltIn.Discrepancy))
	}
	if c := byName(t, "Amazon Cognito identity pools", ""); c.AnonymousTokens.Value != "yes" {
		t.Errorf("Cognito anonymous_tokens %q, want yes", c.AnonymousTokens.Value)
	}
	if l := byName(t, "Login with Amazon", ""); l.AnonymousTokens.Value != "no" || l.AnonymousTokens.Basis != "" {
		t.Errorf("Login with Amazon anonymous_tokens %q, basis %q; the research gives no, on its sentences", l.AnonymousTokens.Value, l.AnonymousTokens.Basis)
	}
	if f := byName(t, "Facebook", ""); f.AnonymousTokens.Value != "unverified" || len(f.AnonymousTokens.LookedIn) == 0 ||
		f.AnonymousTokens.WhyUnverified == "" || len(f.AnonymousTokens.Evidence) != 0 {
		t.Errorf("Facebook anonymous_tokens %+v; the research found it unverified and says why", f.AnonymousTokens)
	}
	for _, e := range All() {
		if e.BuiltIn.Value == "yes" && !slices.Contains([]string{"Amazon Cognito identity pools", "Login with Amazon", "Facebook", "Google (accounts.google.com)"}, e.Name) {
			t.Errorf("%s is recorded as built in; AWS names four providers", e.Name)
		}
	}
}

// Cognito's aud is the identity pool, which pins the pool and never who can
// get into it, so it is recorded as not tenancy and no Cognito claim names a
// tenant.
func TestCognitosAudienceNamesThePoolNotATenant(t *testing.T) {
	c := byName(t, "Amazon Cognito identity pools", "")
	if c.TenancyClaims.Value != "unverified" || len(c.TenancyClaims.Claims) != 0 {
		t.Errorf("Cognito tenancy claims %+v; none is recorded", c.TenancyClaims)
	}
	found := false
	for _, x := range c.NotTenancy.Claims {
		if x.Claim == "aud" {
			found = true
			if !strings.Contains(x.Why, "pool") || !strings.Contains(x.Evidence.Quote, "identity pool ID") {
				t.Errorf("Cognito aud is not tenancy for the wrong reason: %+v", x)
			}
		}
	}
	if !found {
		t.Error("Cognito's aud is not recorded as not tenancy")
	}
	if tc := c.Tenancy().TenancyClaims; tc != nil {
		t.Errorf("Cognito's projection carries tenancy claims %+v", tc)
	}
}

// HCP Terraform has no tab of its own on AWS's reference, so AWS reads its
// tokens by the Default tab: sub from sub, and aud from azp, or from aud
// where the token sets no azp. Its subjects lead with the organization's
// name, which ends at a colon no organization name holds.
func TestHCPTerraformIsReadByAWSsDefaultTabAndPinsItsOrganization(t *testing.T) {
	e := byName(t, "HCP Terraform (Terraform Cloud)", "")
	tg := e.Tenancy()
	if e.AWSConditionKeys.Value != "verified" {
		t.Fatalf("HCP Terraform: aws_condition_keys is %q; AWS's Default tab covers an issuer with no tab of its own",
			e.AWSConditionKeys.Value)
	}
	if k, ok := tg.AWSConditionKey("sub"); !ok || k.Claim != "sub" || k.FallbackClaim != "" {
		t.Errorf("HCP Terraform: sub reads %+v, %v; the Default tab reads sub from sub alone", k, ok)
	}
	if k, ok := tg.AWSConditionKey("aud"); !ok || k.Claim != "azp" || k.FallbackClaim != "aud" {
		t.Errorf("HCP Terraform: aud reads %+v, %v; the Default tab reads it from azp, or aud where azp is not set", k, ok)
	}
	quoted := false
	for _, f := range e.AWSConditionKeys.Evidence {
		quoted = quoted || strings.HasPrefix(f.Source, "https://docs.aws.amazon.com/") &&
			f.Quote == "Use this mapping if your IdP is not listed in the tab options."
	}
	if !quoted {
		t.Error("HCP Terraform: the keys do not quote AWS's sentence that an issuer with no tab reads by the Default tab")
	}
	if e.SubjectForms.Value != "verified" || len(tg.SubjectForms) == 0 {
		t.Fatalf("HCP Terraform: subject_forms is %q with %d forms", e.SubjectForms.Value, len(tg.SubjectForms))
	}
	for _, f := range tg.SubjectForms {
		if f.LeadingLiteral != "organization:" || len(f.OwnerParts) != 1 ||
			f.OwnerParts[0] != (tenancy.Part{Kind: "name", DelimiterAfter: ":"}) || len(f.RepositoryParts) != 0 {
			t.Errorf("HCP Terraform: form %+v; each documented subject leads with organization:, then the name and a colon", f)
		}
	}
	if e.OwnerCharset.Value != "verified" || len(e.OwnerCharset.Evidence) == 0 || tg.OwnerNameMayContain(':') {
		t.Errorf("HCP Terraform: owner_charset %+v; HashiCorp's sentence names the characters, and the colon is not one",
			e.OwnerCharset)
	}
	claims := map[string]tenancy.Claim{}
	for _, c := range tg.TenancyClaims {
		claims[c.Claim] = c
	}
	name := claims["terraform_organization_name"]
	if name.Kind != "name" || name.Scope != "owner" {
		t.Errorf("HCP Terraform: terraform_organization_name is %+v; it names the organization", name)
	}
	if recyclable, known := name.ValueIsRecyclable(); !recyclable || !known {
		t.Errorf("HCP Terraform: terraform_organization_name recyclable = %v, %v; HashiCorp says organization names can be changed",
			recyclable, known)
	}
	if withoutCase, known := tg.NamesCompareWithoutCase(); withoutCase || known {
		t.Errorf("HCP Terraform: names compare without case = %v, %v; no sentence read says so", withoutCase, known)
	}
	// The organization the claims and the subjects name is, for this issuer,
	// one at https://app.terraform.io: created or joined by accounts there and
	// given a unique name there. Its owners are declared by that name under
	// terraform. HCP Europe keeps its organizations apart, at
	// https://app.eu.terraform.io, so the same name there, or under a
	// Terraform Enterprise instance, is another owner's. Each sentence is
	// checked against the page it was read on.
	a := e.Accounts
	if a.Value != "verified" || a.Platform != "HCP Terraform" || a.DeclarationNamespace != "terraform" {
		t.Errorf("HCP Terraform: accounts %q on %q under %q; HashiCorp's sentences name the platform, and its organizations are declared under terraform",
			a.Value, a.Platform, a.DeclarationNamespace)
	}
	const docs = "https://developer.hashicorp.com/terraform/cloud-docs/"
	for _, want := range []Fact{
		{Source: docs + "dynamic-provider-credentials/workload-identity-tokens",
			Quote: "Human-readable name of the HCP Terraform organization performing the run."},
		{Source: docs + "dynamic-provider-credentials/workload-identity-tokens",
			Quote: "If you don’t match against at least the organization name, any organization or workspace on HCP Terraform will be able to access your cloud resources!"},
		{Source: docs + "users-teams-organizations/users",
			Quote: "After you create an account, you do not belong to any organizations. To begin using HCP Terraform, you can either create an organization or ask an organization owner to send you an invitation email to join their organization."},
		{Source: docs + "users-teams-organizations/organizations",
			Quote: "Enter a unique Organization name"},
		{Source: docs + "europe",
			Quote: "If your URL includes portal.cloud.eu.hashicorp or app.eu.terraform.io, then you are in an HCP Europe organization."},
		{Source: docs + "europe",
			Quote: "In HCP Europe, your account, organization, projects, and workspaces are separate from your HCP Terraform resources in other regions."},
	} {
		quoted := false
		for _, f := range a.Evidence {
			quoted = quoted || f.Source == want.Source && f.Quote == want.Quote
		}
		if !quoted {
			t.Errorf("HCP Terraform: accounts does not quote %q from %s", want.Quote, want.Source)
		}
	}
	// HashiCorp's warning beside its trust policy is quoted whole: the
	// access it prevents is from other HCP Terraform organizations.
	if !strings.Contains(e.VendorExampleNote, `"should always check, at minimum, the audience and the name of the organization in order to prevent unauthorized access from other HCP Terraform organizations!"`) {
		t.Errorf("HCP Terraform: vendor_example_note does not quote HashiCorp's warning whole: %q", e.VendorExampleNote)
	}
}

// GitLab.com and Buildkite were researched for anonymous_tokens. The
// research recorded who can open an account, not that tokens need one, so
// the value is unverified and says why. Buildkite's other tenancy fields are
// unverified too.
func TestBuildkiteCarriesAnonymousTokensOnly(t *testing.T) {
	for _, name := range []string{"GitLab.com", "Buildkite"} {
		e := byName(t, name, "")
		if e.Researched != "in_release" || e.AnonymousTokens.Value != "unverified" || e.AnonymousTokens.WhyUnverified == "" {
			t.Errorf("%s: researched %q, anonymous_tokens %+v", name, e.Researched, e.AnonymousTokens)
		}
		if anonymous, known := e.Tenancy().IssuesAnonymousTokens(); !anonymous || known {
			t.Errorf("%s: IssuesAnonymousTokens() = %v, %v; unverified reads as may", name, anonymous, known)
		}
	}
	e := byName(t, "Buildkite", "")
	for field, v := range map[string]string{"tenancy_claims": e.TenancyClaims.Value, "not_tenancy": e.NotTenancy.Value,
		"subject_forms": e.SubjectForms.Value, "owner_charset": e.OwnerCharset.Value,
		"repository_charset": e.RepositoryCharset.Value, "match": e.Match.Value,
		"tenant_membership": e.TenantMembership.Value, "names_unique_regardless_of_case": e.NamesUniqueRegardlessOfCase.Value,
		"built_in": e.BuiltIn.Value} {
		if v != "unverified" {
			t.Errorf("Buildkite: %s is %q; only anonymous_tokens was researched", field, v)
		}
	}
}

// GitLab.com's tokens name the project and the namespace it is in, and its
// subject leads with project_path: and the project's path, or, where a
// project chooses, with project_id: and its ID. A path leads with the
// namespace at its top, a user's or a group's, whose name ends at the first
// /, the one character GitLab's names and slugs never hold. namespace_path
// names a subgroup by its group's path, a / and its own, so read whole it
// names no owner, and it is kept in research with the sentences that say so.
// AWS's GitLab.com tab lists nine keys and no sub; sub rests on AWS's table
// of identity-provider controls, and aud, which no AWS page names for
// GitLab.com, is not listed. In a merge request pipeline from a fork, the
// project and namespace claims name the fork, on GitLab's sentences.
func TestGitLabComPinsItsNamespaceAndProject(t *testing.T) {
	const (
		idToken  = "https://docs.gitlab.com/ci/secrets/id_token_authentication/"
		mrPages  = "https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/"
		controls = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html"
	)
	e := byName(t, "GitLab.com", "")
	tg := e.Tenancy()
	want := []tenancy.Claim{{Claim: "namespace_id", Kind: "id", Scope: "owner", Immutable: "yes"},
		{Claim: "project_path", Kind: "name", Scope: "repository", Immutable: "no"},
		{Claim: "project_id", Kind: "id", Scope: "repository", Immutable: "yes"}}
	if !reflect.DeepEqual(tg.TenancyClaims, want) {
		t.Errorf("GitLab.com: tenancy claims %+v, want %+v", tg.TenancyClaims, want)
	}
	for _, c := range e.TenancyClaims.Claims {
		if !strings.HasPrefix(c.Evidence.Source, idToken) {
			t.Errorf("GitLab.com: %s rests on %s, not GitLab's ID token page", c.Claim, c.Evidence.Source)
		}
	}
	wantForms := []tenancy.SubjectForm{
		{LeadingLiteral: "project_path:", OwnerParts: []tenancy.Part{{Kind: "name", DelimiterAfter: "/"}}},
		{LeadingLiteral: "project_id:", RepositoryParts: []tenancy.Part{{Kind: "id", DelimiterAfter: ":"}}}}
	if !reflect.DeepEqual(tg.SubjectForms, wantForms) || e.SubjectForms.Customisable != "yes" {
		t.Errorf("GitLab.com: subject forms %+v, customisable %q; want %+v, customisable", tg.SubjectForms,
			e.SubjectForms.Customisable, wantForms)
	}
	if f := e.SubjectForms.Forms; len(f) == 0 ||
		f[0].Evidence.Quote != "Defaults to project_path:{group}/{project}:ref_type:{type}:ref:{branch_name}." {
		t.Errorf("GitLab.com: the default form does not quote GitLab's sub claim: %+v", f)
	}
	if want := []string{"A-Z", "a-z", "0-9", "_", ".", "-"}; !slices.Equal(tg.OwnerNameCharacters, want) ||
		tg.OwnerNameMayContain('/') || tg.OwnerNameMayContain(':') || !tg.OwnerNameMayContain('.') {
		t.Errorf("GitLab.com: owner name characters %q; want %q, which hold no / and no colon", tg.OwnerNameCharacters, want)
	}
	if !strings.Contains(quotes(e.OwnerCharset.Evidence...),
		"Must contain only letters (a-zA-Z), digits (0-9), underscores (_), dots (.), or dashes (-).") {
		t.Error("GitLab.com: owner_charset does not quote GitLab's rule for usernames and group slugs")
	}
	var keys []string
	for _, k := range tg.AWSConditionKeys {
		keys = append(keys, k.Key)
	}
	if want := []string{"namespace_id", "project_id", "user_id", "user_login", "user_email", "user_access_level",
		"ref_protected", "pipeline_source", "runner_environment", "sub"}; !slices.Equal(keys, want) {
		t.Errorf("GitLab.com: AWS condition keys %q, want %q", keys, want)
	}
	if k, ok := tg.AWSConditionKey("sub"); !ok || k != (tenancy.ConditionKey{Key: "sub", Claim: "sub"}) {
		t.Errorf("GitLab.com: sub reads %+v, %v; AWS's table of identity-provider controls names sub as its tenancy claim", k, ok)
	}
	if mapped, known := tg.AWSMapsConditionKey("aud"); mapped || !known {
		t.Errorf("GitLab.com: aud mapped %v, known %v; no AWS page names gitlab.com:aud", mapped, known)
	}
	row := false
	for _, f := range e.AWSConditionKeys.Evidence {
		row = row || f.Source == controls && f.Quote == "GitLab https://gitlab.com sub gitlab.com:sub"
	}
	if !row {
		t.Error("GitLab.com: the keys do not quote GitLab's row in AWS's table of identity-provider controls")
	}
	if !strings.Contains(quotes(e.AWSConditionKeys.Context...), "only the sub and aud claims are supported as AWS condition keys") {
		t.Error("GitLab.com: GitLab's sentence that AWS reads aud is not kept beside the keys")
	}
	if slices.ContainsFunc(tg.TenancyClaims, func(c tenancy.Claim) bool { return c.Claim == "namespace_path" }) {
		t.Error("GitLab.com: namespace_path pins an owner, although a subgroup's path holds a /")
	}
	read := map[string][]Fact{}
	researchFacts(e.Research, "research", read)
	var fork, path []Fact
	for where, fs := range read {
		switch {
		case strings.HasPrefix(where, "research.fork_merge_requests"):
			fork = append(fork, fs...)
		case strings.HasPrefix(where, "research.namespace_path"):
			path = append(path, fs...)
		}
	}
	for _, want := range []Fact{
		{Source: mrPages, Quote: "Is created and runs in the fork (source) project, not the parent (target) project."},
		{Source: mrPages, Quote: "Is created and runs in the parent (target) project, not the fork (source) project."},
		{Source: idToken, Quote: "ID of the project running the job. In a merge request pipeline, this is the ID of the source project."},
		{Source: idToken, Quote: "Path of the project running the job. In a merge request pipeline, this is the path of the source project."},
		{Source: idToken, Quote: "Namespace ID of the project running the job. In a merge request pipeline, this is the namespace ID of the source project."},
		{Source: idToken, Quote: "Namespace path of the project running the job. In a merge request pipeline, this is the namespace path of the source project."},
		{Source: idToken, Quote: "ID of the project running the job. Use this to scope to the project by ID."},
	} {
		if !slices.ContainsFunc(fork, func(f Fact) bool { return f.Source == want.Source && f.Quote == want.Quote }) {
			t.Errorf("GitLab.com: research does not record, of a fork's merge request, %q from %s", want.Quote, want.Source)
		}
	}
	if !strings.Contains(quotes(path...), "alex-team/marketing") {
		t.Errorf("GitLab.com: research does not keep the sentence that a subgroup's namespace path holds a /: %q", quotes(path...))
	}
}

// A no that rests on a chain of sentences says so. That covers GitHub, the
// enterprise path, Google, HCP Terraform and the per-tenant patterns, and
// nothing else.
func TestAChainedValueIsMarked(t *testing.T) {
	want := append([]string{"GitHub Actions", "Google (accounts.google.com)", "HCP Terraform (Terraform Cloud)"}, perTenant...)
	var got []string
	for _, e := range All() {
		if e.AnonymousTokens.Basis == "chain" {
			got = append(got, e.Name)
			if e.AnonymousTokens.Value != "no" || len(e.AnonymousTokens.Chain) == 0 {
				t.Errorf("%s: basis chain on %q with %d links", e.Name, e.AnonymousTokens.Value, len(e.AnonymousTokens.Chain))
			}
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("chained values on %q\nwant them on %q", got, want)
	}
	if gh := byName(t, "GitHub Actions", ""); len(gh.AnonymousTokens.Chain) != 5 {
		t.Errorf("GitHub's chain has %d links; the research recorded five", len(gh.AnonymousTokens.Chain))
	}
	// HashiCorp says a token is minted for a run's plan or apply, that an
	// organization performs the run, and that an organization is created or
	// joined by HCP Terraform accounts.
	hcp := byName(t, "HCP Terraform (Terraform Cloud)", "")
	if len(hcp.AnonymousTokens.Chain) != 3 {
		t.Errorf("HCP Terraform's chain has %d links; the research recorded three", len(hcp.AnonymousTokens.Chain))
	}
	if anonymous, known := hcp.Tenancy().IssuesAnonymousTokens(); anonymous || !known {
		t.Errorf("HCP Terraform: IssuesAnonymousTokens() = %v, %v; the chain reads no", anonymous, known)
	}
}

// EKS's pattern is the provider AWS prints in its own trust-policy example:
// the regional host, then /id/ and the cluster's OIDC id. A sentence that
// says each cluster has an issuer URL says nothing of the URL's shape.
func TestTheEKSPatternIsShownByAWSsExample(t *testing.T) {
	eks := byName(t, "Amazon EKS (Kubernetes service account issuer / IRSA)", "")
	shown := false
	for _, f := range eks.Match.Evidence {
		_, provider, found := strings.Cut(f.Quote, "oidc-provider/")
		if !found || !strings.HasPrefix(f.Source, "https://docs.aws.amazon.com/eks/") {
			continue
		}
		provider, _, _ = strings.Cut(provider, `"`)
		got, tenant, ok := Match(provider)
		shown = shown || ok && got.Name == eks.Name && tenant == "EXAMPLED539D4633E53DE1B71EXAMPLE"
	}
	if !shown {
		t.Errorf("EKS: no match evidence prints a provider the pattern %q matches", eks.Match.IssuerPattern)
	}
}

// GitHub prints no subject led by repository_owner_id or repository_id. It
// instructs relying parties to require one, prints the subjects of other
// customised templates as each key, a colon and its value in the template's
// order, and encodes a colon inside a value. The two forms rest on those
// sentences, marked as a chain; every other form rests on a subject GitHub
// prints.
func TestTheIDLedFormsRestOnAChain(t *testing.T) {
	gh := byName(t, "GitHub Actions", "")
	chained := 0
	for _, f := range gh.SubjectForms.Forms {
		key := strings.TrimSuffix(f.LeadingLiteral, ":")
		if f.LeadingLiteral != "repository_owner_id:" && f.LeadingLiteral != "repository_id:" {
			if f.Basis != "" || f.Evidence.Quote == "" {
				t.Errorf("GitHub form %q: basis %q, evidence %q; it rests on a subject GitHub prints", f.Form, f.Basis, f.Evidence.Quote)
			}
			continue
		}
		chained++
		if f.Basis != "chain" || f.Evidence != (Fact{}) || !strings.Contains(f.Note, "prints no literal") {
			t.Errorf("GitHub form %q: basis %q, evidence %+v, note %q; it rests on a chain and says GitHub prints none",
				f.Form, f.Basis, f.Evidence, f.Note)
		}
		instruction, printed, encoded := false, false, false
		for _, l := range f.Chain {
			instruction = instruction || strings.Contains(l.Quote, "configure the `sub` condition to require a `"+key+"` claim") &&
				strings.Contains(l.Role, "instruction")
			printed = printed || strings.Contains(l.Quote, "\"sub\": \"repository_owner:monalisa")
			encoded = encoded || strings.Contains(l.Quote, "will be replaced with `%3A`")
		}
		if !instruction || !printed || !encoded {
			t.Errorf("GitHub form %q: instruction %v, printed subject %v, colon encoding %v; the chain needs all three",
				f.Form, instruction, printed, encoded)
		}
	}
	if chained != 2 {
		t.Fatalf("examined %d forms led by an id claim; GitHub's census records 2", chained)
	}
}

// A cluster issues a service account's token to whoever its authorization
// lets create one, or lets create a workload that runs as the account, and
// each platform's own sentence says that authorization is administered by
// whoever owns the cluster. No single sentence says the owner decides who
// obtains a token, so a cluster's controlled membership rests on that chain,
// marked as one, with both halves quoted.
func TestAClusterIsControlledOnAChain(t *testing.T) {
	kubernetes := []string{
		"Users with create rights on serviceaccounts/token can create TokenRequests to issue tokens for existing service accounts.",
		"granting permission to create workloads also implicitly grants the API access levels of any service account in that namespace.",
	}
	owners := map[string]struct{ docs, says string }{
		"Amazon EKS (Kubernetes service account issuer / IRSA)": {"https://docs.aws.amazon.com/eks/",
			"you can manage users with the same tools that you created the cluster with"},
		"Azure Kubernetes Service (AKS workload identity)": {"https://learn.microsoft.com/en-us/azure/aks/",
			"to manage access to namespaces and cluster resources"},
		"Google Kubernetes Engine (GKE)": {"https://docs.cloud.google.com/kubernetes-engine/",
			"to control access to your GKE cluster"},
	}
	for name, owner := range owners {
		m := byName(t, name, "").TenantMembership
		if m.Value != "controlled" || m.Basis != "chain" || len(m.Evidence) != 0 {
			t.Errorf("%s: membership %q, basis %q, %d facts of evidence; a cluster is controlled on a chain alone",
				name, m.Value, m.Basis, len(m.Evidence))
		}
		chain := quotes(m.Chain...)
		for _, s := range kubernetes {
			if !strings.Contains(chain, s) {
				t.Errorf("%s: the chain does not say who a cluster issues tokens to: %q", name, s)
			}
		}
		administered := false
		for _, f := range m.Chain {
			administered = administered || strings.HasPrefix(f.Source, owner.docs) && strings.Contains(f.Quote, owner.says)
		}
		if !administered {
			t.Errorf("%s: no link from %s says the cluster's owner administers its authorization", name, owner.docs)
		}
	}
}

// An AKS cluster at its defaults keeps local accounts, a cluster admin
// certificate that bypasses Entra ID, so sentences about clusters that sign
// in through Entra do not reach every way into its authorization. Microsoft's
// sentence that Azure RBAC limits who can get the kubeconfig file, and the
// permissions they have, reaches that one too: it is a link of AKS's chain,
// and the sentences about local accounts stay beside the value.
func TestAKSsChainReachesItsLocalAccounts(t *testing.T) {
	const kubeconfig = "You can use Azure role-based access control (Azure RBAC) to limit who can get access to the kubeconfig file and the permissions they have."
	m := byName(t, "Azure Kubernetes Service (AKS workload identity)", "").TenantMembership
	linked := false
	for _, f := range m.Chain {
		linked = linked || f.Source == "https://learn.microsoft.com/en-us/azure/aks/control-kubeconfig-access" && f.Quote == kubeconfig
	}
	if !linked {
		t.Errorf("AKS: no link of the chain says who can get the kubeconfig file: %q", kubeconfig)
	}
	beside := quotes(m.Context...)
	for _, s := range []string{
		"When you deploy an AKS cluster, local accounts are enabled by default.",
		"Local accounts: A built-in cluster admin certificate that bypasses Entra ID.",
	} {
		if !strings.Contains(beside, s) {
			t.Errorf("AKS: the membership's context does not carry %q", s)
		}
	}
}

// AWS names a condition key by the provider, and its GitHub tab, like every
// example it gives, uses token.actions.githubusercontent.com. No AWS sentence
// names a provider at an enterprise's path, so which keys AWS reads for that
// issuer's tokens is not established. A list that read as mapped would let a
// condition on a key AWS may not read pin a tenant; unverified, a condition
// on any of its keys reads as unread. What was read stays beside the value.
func TestNoAWSSentenceNamesTheEnterprisePathsKeys(t *testing.T) {
	ent := byName(t, "GitHub Actions (enterprise issuer path)", "")
	k := ent.AWSConditionKeys
	if k.Value != "unverified" || k.Basis != "" || len(k.Keys) != 0 || len(k.Evidence) != 0 || len(k.Chain) != 0 {
		t.Errorf("the enterprise path's AWS condition keys read %q, basis %q, with %d keys, %d facts of evidence and %d links",
			k.Value, k.Basis, len(k.Keys), len(k.Evidence), len(k.Chain))
	}
	for _, key := range []string{"sub", "aud", "oaud", "repository_owner_id", "enterprise_id"} {
		if mapped, known := ent.Tenancy().AWSMapsConditionKey(key); mapped || known {
			t.Errorf("the enterprise path maps %q: %v, known %v; no AWS sentence says it does", key, mapped, known)
		}
	}
	read := quotes(k.Context...)
	for _, s := range []string{
		"After this setting is applied, the JWT will contain the updated `iss` value.",
		"Define condition keys using the name of the OIDC provider (token.actions.githubusercontent.com) followed by a claim (:aud): token.actions.githubusercontent.com:aud.",
	} {
		if !strings.Contains(read, s) {
			t.Errorf("the enterprise path's AWS condition keys do not keep what was read beside them: %q", s)
		}
	}
}

// multivaluedSentence is AWS's entry for key as its reference renders it when
// it documents the key as multivalued: the key's name, the operators it works
// with, and the sentence. A key whose name another's ends, as mr ends amr, is
// not named by the longer key's entry.
func multivaluedSentence(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|\s)` + regexp.QuoteMeta(key) + ` Works with [a-z]+ operators\. The key is ` +
		`multivalued, meaning that you test it in a policy using condition set operators\.`)
}

// A key is multivalued in the census only on AWS's sentence saying so, quoted
// from AWS's page among the facts behind the key list, and a key whose
// sentence the census holds, even as context, is not recorded unverified:
// read as holding one value, it would narrow what a condition on it admits.
// scripts/build.py refuses a census that breaks either rule; this holds the
// census that was built.
func TestEachMultivaluedKeyRestsOnAWSsSentence(t *testing.T) {
	const awsDocs = "https://docs.aws.amazon.com/"
	multivalued, unverified := 0, 0
	for _, e := range All() {
		k := e.AWSConditionKeys
		for _, key := range k.Keys {
			says := multivaluedSentence(key.Key)
			said := func(fs []Fact) bool {
				return slices.ContainsFunc(fs, func(f Fact) bool { return strings.HasPrefix(f.Source, awsDocs) && says.MatchString(f.Quote) })
			}
			switch key.Multivalued {
			case "yes":
				multivalued++
				if !said(slices.Concat(k.Evidence, k.Chain)) {
					t.Errorf("%s: %s is recorded multivalued, and no quoted sentence of AWS's says so", e.Name, key.Key)
				}
			case "unverified":
				unverified++
				if said(slices.Concat(k.Evidence, k.Chain, k.Context)) {
					t.Errorf("%s: %s is recorded unverified, and a quoted sentence of AWS's says it is multivalued", e.Name, key.Key)
				}
			default:
				t.Errorf("%s: %s is recorded multivalued %q; the census writes yes or unverified", e.Name, key.Key, key.Multivalued)
			}
		}
	}
	if multivalued != 11 || unverified != 70 {
		t.Fatalf("examined %d keys recorded multivalued and %d recorded unverified; the census records 11 and 70",
			multivalued, unverified)
	}
}

// The README says how many researched entries carry AWS's condition keys, and
// the number is the census's, so a list written unverified cannot leave the
// README counting it.
func TestTheReadmeCountsTheConditionKeyListsTheCensusHolds(t *testing.T) {
	m := regexp.MustCompile(`Recorded\s+for\s+(\d+)\s+of\s+the\s+(\d+)\s+researched\s+entries`).FindSubmatch(mustRead(t, "README.md"))
	if m == nil {
		t.Fatal("README.md does not say how many of the researched entries carry AWS's condition keys")
	}
	lists, researched := 0, 0
	for _, e := range All() {
		if e.Researched == "in_release" {
			researched++
			if e.AWSConditionKeys.Value == "verified" {
				lists++
			}
		}
	}
	if said := fmt.Sprintf("%s of %s", m[1], m[2]); said != fmt.Sprintf("%d of %d", lists, researched) {
		t.Errorf("README.md says the keys are recorded for %s researched entries; the census records them for %d of %d",
			said, lists, researched)
	}
}

// clauseEnd ends a clause: a sentence's end, a semicolon or colon, or ", and"
// before the next clause of a list.
var clauseEnd = regexp.MustCompile(`[.;:] |, and `)

// clauses are a text's clauses, lower-cased, with its whitespace collapsed.
func clauses(text string) []string {
	return clauseEnd.Split(strings.ToLower(strings.Join(strings.Fields(text), " ")), -1)
}

// Microsoft's sentences say that by default all users, B2B collaboration
// guest users included, can invite external users, and that all users can
// consent to applications. None says guests can consent, so no clause of a
// readme or of a membership's notes puts guests and consent together.
func TestGuestsAreNotSaidToConsentWhereNoQuoteSaysSo(t *testing.T) {
	saysGuestsConsent := func(c string) bool { return strings.Contains(c, "guest") && strings.Contains(c, "consent") }
	for _, e := range All() {
		for where, fs := range facts(e) {
			for _, f := range fs {
				if slices.ContainsFunc(clauses(f.Quote), saysGuestsConsent) {
					t.Fatalf("%s %s quotes guests consenting, %q; this test holds that no quote does", e.Name, where, f.Quote)
				}
			}
		}
	}
	texts := map[string][]string{}
	for _, path := range []string{"README.md", "python/README.md"} {
		texts[path] = []string{string(mustRead(t, path))}
	}
	for _, e := range All() {
		m := e.TenantMembership
		texts[e.Name+" tenant_membership"] = slices.Concat(m.Notes, m.Unverified)
	}
	namingGuests := map[string]int{}
	for where, ts := range texts {
		for _, text := range ts {
			for _, c := range clauses(text) {
				if strings.Contains(c, "guest") {
					namingGuests[where]++
				}
				if saysGuestsConsent(c) {
					t.Errorf("%s says guests can consent, and no quoted sentence does: %q", where, c)
				}
			}
		}
	}
	if namingGuests["README.md"] == 0 || namingGuests["Microsoft Entra ID tenant_membership"] == 0 {
		t.Fatalf("clauses naming guests, by where they are: %v; the readme and Entra's membership each name them", namingGuests)
	}
}

// GitHub's enterprise slug is verified recyclable; every other researched
// tenant's recyclability is unverified, which reads as recyclable.
func TestTheEnterpriseSlugIsRecyclable(t *testing.T) {
	ent := byName(t, "GitHub Actions (enterprise issuer path)", "")
	if ent.Match.TenantRecyclable != "yes" || len(ent.Match.TenantRecyclableEvidence) == 0 ||
		!strings.Contains(ent.Match.TenantRecyclableEvidence[0].Quote, "slug") {
		t.Errorf("GitHub's enterprise path: tenant_recyclable %q with %+v", ent.Match.TenantRecyclable, ent.Match.TenantRecyclableEvidence)
	}
	for _, name := range perTenant[1:] {
		if r := byName(t, name, "").Match.TenantRecyclable; r != "unverified" {
			t.Errorf("%s: tenant_recyclable %q; no sentence in the research settles it", name, r)
		}
	}
}

// No v0.1.0 fact a vendor contradicts survives the release.
func TestTheCorrectionsTheVendorsForce(t *testing.T) {
	if e := byName(t, "Microsoft (Azure DevOps)", ""); e.Issuer != "unverified" || e.TenancyModel != "unverified" || strings.Contains(e.Notes, "nothing to scope on") {
		t.Errorf("Azure DevOps: issuer %q, tenancy_model %q, notes %q", e.Issuer, e.TenancyModel, e.Notes)
	}
	if e := byName(t, "env0", ""); strings.Contains(e.Notes, "WRONG") || strings.Contains(e.Notes, "not a deployment-token issuer") {
		t.Errorf("env0: the contradicted caution survives: %q", e.Notes)
	}
	if e := byName(t, "Codeberg (Forgejo)", ""); e.Issuer != "unverified" {
		t.Errorf("Codeberg: issuer %q, want unverified", e.Issuer)
	}
	if e := byName(t, "Cursor", "https://api2.cursor.sh/cloud-agent/identity"); strings.Contains(e.Notes, "exploitable") {
		t.Errorf("Cursor's legacy entry: the contradicted note survives: %q", e.Notes)
	}
	for _, name := range []string{"GitLab.com", "GitLab self-managed"} {
		if e := byName(t, name, ""); e.AudDefault != "unverified" {
			t.Errorf("%s: aud_default %q, want unverified", name, e.AudDefault)
		}
	}
	e := byName(t, "Bitbucket Pipelines", "")
	if e.AudControlledBy != "workload" || !strings.Contains(e.AudEvidence, "To customize your audiences") ||
		strings.Contains(e.AudEvidence, "I found no documented way") || strings.Contains(e.VendorExampleNote, "workspace-pinned anyway") {
		t.Errorf("Bitbucket: aud_controlled_by %q, aud_evidence %q, vendor_example_note %q", e.AudControlledBy, e.AudEvidence, e.VendorExampleNote)
	}
	if e := byName(t, "Chainguard", ""); e.TenancyClaim != "unverified" {
		t.Errorf("Chainguard: tenancy_claim %q, want unverified", e.TenancyClaim)
	}
	if e := byName(t, "Microsoft (Azure DevOps)", ""); e.SubjectFormat != "unverified" {
		t.Errorf("Azure DevOps: subject_format %q; the vendor documents three forms and the census carries none of their sentences", e.SubjectFormat)
	}
	if strings.Contains(e.Notes, "name-recyclable") {
		t.Errorf("Bitbucket: the note that no trust policy is name-recyclable survives, although the issuer carries the workspace ID, a name Atlassian lets a workspace change: %q", e.Notes)
	}
}

// quotes are the quotes of facts, joined, for a test to look a sentence up.
func quotes(fs ...Fact) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.Quote)
		b.WriteByte('\n')
	}
	return b.String()
}

// Values whose first sentences said something else than the value claimed:
// each now rests on a sentence that says it, or reads unverified where no
// sentence in this release does.
func TestEachValueRestsOnASentenceThatSaysIt(t *testing.T) {
	for name, why := range map[string]string{
		"Spacelift":           "who can cause a run in an account",
		"Bitbucket Pipelines": "who can run a pipeline in a workspace's repositories",
		"Microsoft Entra ID":  "who obtains tokens naming a work tenant",
	} {
		m := byName(t, name, "").TenantMembership
		if m.Value != "unverified" || len(m.Evidence) != 0 || !slices.ContainsFunc(m.Unverified, func(u string) bool {
			return strings.Contains(u, why)
		}) {
			t.Errorf("%s: membership %+v; no sentence here says %s, so it is unverified and says so", name, m, why)
		}
	}
	if m := byName(t, "Spacelift", "").TenantMembership; !strings.Contains(quotes(m.Context...), "available to every run in any paid Spacelift account") {
		t.Error("Spacelift: the sentence that was read stays beside the value as context")
	}
	// Entra's sentences say a service principal is created where an
	// application is used, and that a user's consent creates one: neither says
	// the tenant's owner decides. Microsoft's defaults say the opposite, and
	// they stay beside the value.
	membership := quotes(byName(t, "Microsoft Entra ID", "").TenantMembership.Context...)
	for _, s := range []string{
		"By default, all users in your organization, including B2B collaboration guest users, can invite external users to B2B collaboration.",
		"By default, all users are allowed to consent to applications for permissions that don't require administrator consent.",
		"A multitenant application also has a service principal created in each tenant where a user from that tenant has consented to its use.",
	} {
		if !strings.Contains(membership, s) {
			t.Errorf("Entra: the membership's context does not carry %q", s)
		}
	}

	circle := byName(t, "CircleCI", "")
	if chain := quotes(circle.AnonymousTokens.Chain...); !strings.Contains(chain, "Jobs can be configured to use these OIDC tokens") ||
		!strings.Contains(chain, "OpenID Provider URL") {
		t.Errorf("CircleCI: the chain does not name whom a token is minted for: %q", chain)
	}
	for _, note := range circle.TenantMembership.Notes {
		if strings.Contains(note, "404") {
			t.Errorf("CircleCI: a note says the v0.1.0 docs URL returned 404; it redirects to the page cited: %q", note)
		}
	}

	aks := byName(t, "Azure Kubernetes Service (AKS workload identity)", "")
	if aks.Match.TenantPlaceholder != "<region>/<tenant_id>/<cluster_uuid>" {
		t.Errorf("AKS: tenant %q; no sentence says which GUID is the cluster, so the tenant is the whole issuer", aks.Match.TenantPlaceholder)
	}
	if !strings.Contains(quotes(aks.AnonymousTokens.Chain...), "discover the API server's public signing keys") {
		t.Error("AKS: the chain does not tie the issuer to the cluster's API server")
	}

	bitbucket := byName(t, "Bitbucket Pipelines", "")
	if chain := quotes(bitbucket.AnonymousTokens.Chain...); !strings.Contains(chain, "rename your workspace ID") ||
		!strings.Contains(chain, "workspaces/bbcitest") {
		t.Errorf("Bitbucket: the chain does not tie the repository to the workspace the issuer names: %q", chain)
	}

	// A token is minted for a tenant, never for whoever caused the run, so a
	// no rests on the tenant being an account: each chain ends by saying so,
	// in the vendor's own words.
	for name, account := range map[string]struct{ docs, says string }{
		"Bitbucket Pipelines": {"https://support.atlassian.com/bitbucket-cloud/",
			"To join or create a workspace, you need an individual Bitbucket account."},
		"CircleCI": {"https://circleci.com/docs/",
			"An organization in CircleCI is a top-level account"},
	} {
		chain := byName(t, name, "").AnonymousTokens.Chain
		if len(chain) == 0 || !strings.HasPrefix(chain[len(chain)-1].Source, account.docs) ||
			!strings.Contains(chain[len(chain)-1].Quote, account.says) {
			t.Errorf("%s: the chain does not end on the vendor's sentence that its tenant is an account: %q", name, quotes(chain...))
		}
	}

	const iss = "Identifies the STS that constructs and returns the token, and the Microsoft Entra tenant of the authenticated user."
	entra := byName(t, "Microsoft Entra ID", "").Match
	for field, fs := range map[string][]Fact{"tenant_syntax_evidence": entra.TenantSyntaxEvidence,
		"tenant_immutable_evidence": entra.TenantImmutableEvidence,
		"not_a_controlled_tenant":   append([]Fact{entra.NotAControlledTenant[0].Evidence}, entra.NotAControlledTenant[0].Context...)} {
		if !strings.Contains(quotes(fs...), iss) {
			t.Errorf("Entra %s: the iss claim's sentence is not beside the tid claim's", field)
		}
		for _, f := range fs {
			if strings.Contains(f.Quote, "the GUID is the immutable tenant ID") && !strings.Contains(f.Role, "tid") {
				t.Errorf("Entra %s: the tid claim's sentence is not labelled as the tid claim's: role %q", field, f.Role)
			}
		}
	}

	gh := byName(t, "GitHub Actions", "")
	for _, c := range gh.TenancyClaims.Claims {
		if c.Claim == "enterprise" {
			t.Error("GitHub: enterprise pins, although no sentence says its value names one enterprise")
		}
	}
	found := false
	for _, c := range gh.NotTenancy.Claims {
		if c.Claim == "enterprise" {
			found = true
			if !strings.HasPrefix(c.Why, "unverified as a tenant claim") || !strings.Contains(c.Evidence.Quote, "The name of the enterprise") ||
				len(c.LookedIn) == 0 {
				t.Errorf("GitHub: enterprise is not tenancy for no stated reason: %+v", c)
			}
		}
	}
	if !found {
		t.Error("GitHub: enterprise is recorded nowhere")
	}
}

// v0.1.0's field is kept for the callers that read it.
func TestTheV010TenancyClaimIsKept(t *testing.T) {
	kept := map[string]string{"Depot": "org_id", "Namespace": "tenant_id", "Modal": "workspace_id", "Cognition": "org_id", "Warp": "teams"}
	examined := 0
	for _, e := range All() {
		if want, ok := kept[e.Name]; ok {
			examined++
			if e.TenancyClaim != want {
				t.Errorf("%s: tenancy_claim %q, want v0.1.0's %q", e.Name, e.TenancyClaim, want)
			}
		}
		if strings.EqualFold(e.TenancyClaim, "unverified") && e.TenancyClaim != "unverified" {
			t.Errorf("%s: tenancy_claim %q is not the census's spelling of unverified", e.Name, e.TenancyClaim)
		}
	}
	if examined != len(kept) {
		t.Fatalf("examined %d of the %d entries whose tenancy_claim v0.1.0 recorded", examined, len(kept))
	}
}

// Several entries may share a host. A lookup by host alone returns the
// entry whose issuer is that host, as it did before the enterprise path had
// an entry of its own.
func TestGetResolvesASharedHostToTheHostsOwnIssuer(t *testing.T) {
	for _, q := range []string{"token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com/octocorp"} {
		if e, ok := Get(q); !ok || e.Name != "GitHub Actions" {
			t.Errorf("Get(%q) = %q, %v; want GitHub Actions", q, e.Name, ok)
		}
	}
}

// The issuer field of a few entries carries a note ("unverified", "not an
// OIDC issuer") rather than an issuer. A note is not a host.
func TestACensusNoteIsNotAHost(t *testing.T) {
	notes := 0
	for _, e := range All() {
		if e.Issuer == "unverified" || e.Issuer == "not an OIDC issuer" {
			notes++
			if e.IssuerPattern == "" && e.Host() != "" {
				t.Errorf("%s: Host() = %q for the note %q", e.Name, e.Host(), e.Issuer)
			}
		}
	}
	if notes < 4 {
		t.Fatalf("examined %d entries whose issuer is a note; the census has at least 4", notes)
	}
	for _, q := range []string{"unverified", "not an OIDC issuer", "https://unverified"} {
		if e, ok := Get(q); ok {
			t.Errorf("Get(%q) = %s; a note is not a host", q, e.Name)
		}
	}
	for _, h := range MultiTenantHosts() {
		if !strings.Contains(h, ".") || strings.ContainsAny(h, " \t") {
			t.Errorf("MultiTenantHosts includes %q, which is not a hostname", h)
		}
	}
}

var update = flag.Bool("update", false, "rewrite tenancy/testdata/answers.json from this package's answers")

// answers is what every reader says about every census entry: the Go side of
// tenancy/testdata/answers.json. The Python package's tests compute the same
// answers from the same census and compare them with the file, so the two
// packages agree entry by entry, not only on the cases someone thought of.
type answers struct {
	About   string        `json:"about"`
	Probes  probes        `json:"probes"`
	Entries []entryAnswer `json:"entries"`
	// Charsets are character sets the census does not hold, which a caller
	// can still hand either package: what OwnerNameMayContain and
	// RepositoryNameMayContain answer for each probe character, 1 or 0 in
	// order.
	Charsets []charsetAnswer `json:"charsets"`
}

type charsetAnswer struct {
	Characters               []string `json:"characters"`
	OwnerNameMayContain      string   `json:"owner_name_may_contain"`
	RepositoryNameMayContain string   `json:"repository_name_may_contain"`
}

// probeCharsets are character sets in and out of the census's rule: ASCII
// characters and ranges each package reads alike, and items it must read as
// unreadable, so that any character may occur.
var probeCharsets = [][]string{
	{"a-z"}, {"A-Z", "a-z", "0-9", "-", "_"}, {"--/"}, {"z-a"}, {"a-\u00e9"}, {"\u00e9"}, {"a-z", "\u00e9"},
	{"\u20ac"}, {"a\u00e9"}, {"ab"}, {""}, {"a-"},
}

type probes struct {
	Characters    string   `json:"characters"`
	Tenants       []string `json:"tenants"`
	ConditionKeys []string `json:"condition_keys"`
	Claims        []string `json:"claims"`
}

type entryAnswer struct {
	Name   string `json:"name"`
	Issuer string `json:"issuer"`
	// Instance is an issuer URL made from the entry's own issuer, with every
	// placeholder filled; Match is what Match(Instance) returns.
	Instance                string             `json:"instance"`
	Match                   *matchAnswer       `json:"match"`
	AnonymousTokens         [2]bool            `json:"anonymous_tokens"`
	NamesCompareWithoutCase [2]bool            `json:"names_compare_without_case"`
	TenantIsRecyclable      [2]bool            `json:"tenant_is_recyclable"`
	ControlledTenant        map[string][2]bool `json:"controlled_tenant"`
	// ClaimIsRecyclable is what each tenancy claim's ValueIsRecyclable says.
	ClaimIsRecyclable map[string][2]bool `json:"claim_is_recyclable"`
	// AWSMapsConditionKey is what AWSMapsConditionKey says of each probe key,
	// and AWSConditionKey the key and claims AWSConditionKey reads for it,
	// null where it reads none.
	AWSMapsConditionKey map[string][2]bool               `json:"aws_maps_condition_key"`
	AWSConditionKey     map[string]*tenancy.ConditionKey `json:"aws_condition_key"`
	// AWSConditionKeyIsMultivalued is what IsMultivalued says of the record
	// AWSConditionKey reads for each probe key, or of no record where it
	// reads none.
	AWSConditionKeyIsMultivalued map[string][2]bool `json:"aws_condition_key_is_multivalued"`
	// ClaimIsMultiValued is what ClaimIsMultiValued says of each probe claim.
	ClaimIsMultiValued map[string][2]bool `json:"claim_is_multi_valued"`
	// OwnerNameMayContain and RepositoryNameMayContain hold 1 or 0 for each
	// probe character, in order.
	OwnerNameMayContain      string         `json:"owner_name_may_contain"`
	RepositoryNameMayContain string         `json:"repository_name_may_contain"`
	Tenancy                  tenancy.Issuer `json:"tenancy"`
}

type matchAnswer struct {
	Entry  string `json:"entry"`
	Tenant string `json:"tenant"`
}

const personalMSA = "9188040d-6c67-4c5b-b112-36a304b66dad"

var placeholderRE = regexp.MustCompile(`<[A-Za-z0-9_-]+>`)

// instanceOf fills every placeholder of an entry's issuer with a value built
// for it, a GUID where the tenant has one's syntax.
func instanceOf(e Issuer) string {
	issuer := e.Issuer
	if e.Match.Value == "verified" {
		issuer = e.Match.IssuerPattern
	} else if issuer == "" {
		issuer = e.IssuerPattern
	}
	n := 0
	return placeholderRE.ReplaceAllStringFunc(issuer, func(p string) string {
		n++
		if p == e.Match.TenantPlaceholder && e.Match.TenantSyntax == "guid" {
			return "0123abcd-4567-89ef-0123-456789abcdef"
		}
		// Lower case and dashes only, so the value fits a host label as well
		// as a path segment.
		return fmt.Sprintf("p%d-%s", n, strings.ReplaceAll(strings.Trim(strings.ToLower(p), "<>"), "_", "-"))
	})
}

func pair(a, b bool) [2]bool { return [2]bool{a, b} }

func goAnswers() answers {
	out := answers{
		About: "What every reader of the census answers about every entry, written by the Go tests " +
			"(go test . -run TestGoAndPythonAgree -update) and checked by the Go and the Python tests alike. " +
			"scripts/build.py copies it to python/tests/answers.json.",
		Probes: probes{Characters: "/@:-_.%aZ09 é*?", Tenants: []string{"acme", personalMSA},
			ConditionKeys: []string{"sub", "aud", "oaud", "OAUD", "amr", "AMR", "repository_owner", "repository_owner_id",
				"id", "user_id", "oidc.circleci.com/project-id", "google/organization_number"},
			Claims: []string{"aud", "Aud", "azp", "sub", "amr", "repository_owner_id"}},
	}
	for _, e := range All() {
		t := e.Tenancy()
		a := entryAnswer{Name: e.Name, Issuer: e.Issuer, Instance: instanceOf(e), Tenancy: t,
			ControlledTenant: map[string][2]bool{}, ClaimIsRecyclable: map[string][2]bool{}}
		for _, c := range t.TenancyClaims {
			a.ClaimIsRecyclable[c.Claim] = pair(c.ValueIsRecyclable())
		}
		a.AWSMapsConditionKey = map[string][2]bool{}
		a.AWSConditionKey = map[string]*tenancy.ConditionKey{}
		a.AWSConditionKeyIsMultivalued = map[string][2]bool{}
		for _, k := range out.Probes.ConditionKeys {
			a.AWSMapsConditionKey[k] = pair(t.AWSMapsConditionKey(k))
			a.AWSConditionKey[k] = nil
			key, ok := t.AWSConditionKey(k)
			if ok {
				a.AWSConditionKey[k] = &key
			}
			a.AWSConditionKeyIsMultivalued[k] = pair(key.IsMultivalued())
		}
		a.ClaimIsMultiValued = map[string][2]bool{}
		for _, c := range out.Probes.Claims {
			a.ClaimIsMultiValued[c] = pair(t.ClaimIsMultiValued(c))
		}
		tenants := slices.Clone(out.Probes.Tenants)
		if got, tenant, ok := Match(a.Instance); ok {
			a.Match = &matchAnswer{Entry: got.Name, Tenant: tenant}
			if tenant != "" {
				tenants = append(tenants, tenant)
			}
		}
		a.AnonymousTokens = pair(t.IssuesAnonymousTokens())
		a.NamesCompareWithoutCase = pair(t.NamesCompareWithoutCase())
		a.TenantIsRecyclable = pair(t.TenantIsRecyclable())
		for _, tenant := range tenants {
			a.ControlledTenant[tenant] = pair(t.ControlledTenant(tenant))
		}
		a.OwnerNameMayContain = mayContain(t.OwnerNameMayContain, out.Probes.Characters)
		a.RepositoryNameMayContain = mayContain(t.RepositoryNameMayContain, out.Probes.Characters)
		out.Entries = append(out.Entries, a)
	}
	for _, cs := range probeCharsets {
		out.Charsets = append(out.Charsets, charsetAnswer{Characters: cs,
			OwnerNameMayContain:      mayContain(tenancy.Issuer{OwnerNameCharacters: cs}.OwnerNameMayContain, out.Probes.Characters),
			RepositoryNameMayContain: mayContain(tenancy.Issuer{RepositoryNameCharacters: cs}.RepositoryNameMayContain, out.Probes.Characters)})
	}
	return out
}

// mayContain is 1 or 0 for each probe character, in order: whether may says
// it can occur in a name.
func mayContain(may func(rune) bool, probe string) string {
	var b strings.Builder
	for _, r := range probe {
		if may(r) {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	return b.String()
}

// Every reader, on every entry, answers as the shared file says. The Python
// tests hold the Python package to the same file.
func TestGoAndPythonAgree(t *testing.T) {
	const path = "tenancy/testdata/answers.json"
	got := goAnswers()
	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var want answers
	readJSON(t, path, &want)
	if len(want.Entries) != len(got.Entries) {
		t.Fatalf("%s holds %d entries; the census has %d. Run go test . -run TestGoAndPythonAgree -update", path, len(want.Entries), len(got.Entries))
	}
	matched, differ := 0, 0
	for i := range got.Entries {
		if got.Entries[i].Match != nil {
			matched++
		}
		if !reflect.DeepEqual(got.Entries[i], want.Entries[i]) {
			differ++
			t.Errorf("%s: the Go packages answer\n  %+v\n%s says\n  %+v", got.Entries[i].Name, got.Entries[i], path, want.Entries[i])
		}
	}
	if differ == 0 && !bytes.Equal(b, mustRead(t, path)) {
		t.Errorf("%s differs from the Go answers in form: run go test . -run TestGoAndPythonAgree -update", path)
	}
	if matched < 29 {
		t.Fatalf("%d entries' own issuers matched; the census has at least 29 an issuer can match", matched)
	}
	knownMultivalued := 0
	for _, e := range got.Entries {
		if e.AWSConditionKeyIsMultivalued["amr"] == [2]bool{true, true} && e.AWSConditionKeyIsMultivalued["AMR"] == [2]bool{true, true} {
			knownMultivalued++
		}
	}
	if knownMultivalued != 11 {
		t.Fatalf("%d entries read amr as known multivalued; the census records 11, so the shared file holds the answer both ways", knownMultivalued)
	}
	severalAudiences := 0
	for _, e := range got.Entries {
		if e.ClaimIsMultiValued["aud"] == [2]bool{true, true} {
			severalAudiences++
		}
	}
	if severalAudiences != 5 {
		t.Fatalf("%d entries read aud as known multi-valued; the census records 5, so the shared file holds the answer both ways", severalAudiences)
	}
	if len(got.Charsets) == 0 {
		t.Fatal("no invented character set was probed, so nothing holds the packages to one reading of them")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An entry's evidence reaches a Go caller keyed by the field it supports, so a
// value read through the package can be checked against its sentences.
func TestAnEntrysEvidenceReachesGo(t *testing.T) {
	in := `{"name":"x","issuer":"https://x.example.com","evidence":{"issuer":[` +
		`{"source":"https://example.com/doc","quote":"The issuer is https://x.example.com.","verified_at":"2026-09-27"}]}}`
	var e Issuer
	if err := json.Unmarshal([]byte(in), &e); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Evidence map[string][]map[string]string `json:"evidence"`
	}
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if fs := back.Evidence["issuer"]; len(fs) != 1 || fs[0]["quote"] != "The issuer is https://x.example.com." {
		t.Errorf("the issuer's evidence did not survive the Go type: %s", out)
	}
}

// Nine entries named a survey as their only source, a label nothing in the
// repository defined. Each now names no survey and carries the vendor's
// sentences behind every value it states, read on the day it says; a value no
// sentence supports reads unverified. The build refuses an entry whose
// evidence leaves a stated value bare, so this holds which entries those are.
func TestTheEntriesOnceSourcedToASurveyRestOnPages(t *testing.T) {
	nine := map[[2]string]bool{
		{"Depot", "https://identity.depot.dev"}: true, {"Harness", "https://app.harness.io/ng/api/oidc/account/<ACCOUNT_ID>"}: true,
		{"Namespace", "https://federation.namespaceapis.com"}: true, {"Modal", "https://oidc.modal.com"}: true,
		{"Cognition", "https://app.devin.ai"}: true, {"Cursor", "https://api.cursor.com"}: true,
		{"Cursor", "https://api2.cursor.sh/cloud-agent/identity"}: true, {"Warp", "https://app.warp.dev"}: true,
		{"Chainguard", "https://issuer.enforce.dev"}: true,
	}
	examined := 0
	for _, e := range All() {
		if strings.Contains(e.Source, "ai-agent") {
			t.Errorf("%s %s%s: source %q names a survey", e.Name, e.Issuer, e.IssuerPattern, e.Source)
		}
		if !nine[[2]string{e.Name, e.Issuer + e.IssuerPattern}] {
			continue
		}
		examined++
		id := "issuer"
		if e.IssuerPattern != "" {
			id = "issuer_pattern"
		}
		if e.Source != "" || len(e.Evidence[id]) == 0 || len(e.Evidence["tenancy_model"]) == 0 || e.VerifiedAt != "2026-09-27" {
			t.Errorf("%s %s%s: source %q, verified_at %s, evidence for %v", e.Name, e.Issuer, e.IssuerPattern, e.Source,
				e.VerifiedAt, slices.Sorted(maps.Keys(e.Evidence)))
		}
	}
	if examined != len(nine) {
		t.Fatalf("examined %d of the %d entries", examined, len(nine))
	}
}

// What the nine entries' vendors say against their earlier values.
func TestTheCorrectionsTheNineVendorsForce(t *testing.T) {
	if e := byName(t, "Namespace", ""); e.AudControlledBy != "workload" || !strings.Contains(quotes(e.Evidence["aud_controlled_by"]...), "--audience <aud>") {
		t.Errorf("Namespace: aud_controlled_by %q on %+v; a workload names the audience it asks for", e.AudControlledBy, e.Evidence["aud_controlled_by"])
	}
	if e := byName(t, "Modal", ""); e.AudControlledBy != "unverified" || strings.Contains(e.Notes, "because aud is shared") {
		t.Errorf("Modal: aud_controlled_by %q, notes %q; no sentence says who sets the audience", e.AudControlledBy, e.Notes)
	}
	if e := byName(t, "Cognition", ""); e.VendorExampleVerdict != "unverified" {
		t.Errorf("Cognition: vendor_example_verdict %q; the vendor prints no example policy", e.VendorExampleVerdict)
	}
	if e := byName(t, "Cursor", "https://api2.cursor.sh/cloud-agent/identity"); e.TenancyClaim != "unverified" || e.AudControlledBy != "unverified" {
		t.Errorf("Cursor's older issuer: tenancy_claim %q, aud_controlled_by %q; its tokens are no longer minted", e.TenancyClaim, e.AudControlledBy)
	}
	if e := byName(t, "Cursor", "https://api.cursor.com"); strings.Contains(e.VendorExampleNote, "Write it up") {
		t.Errorf("Cursor: the note says how to write it up: %q", e.VendorExampleNote)
	}
	if e := byName(t, "Warp", ""); strings.Contains(e.Notes, "only agent platform") {
		t.Errorf("Warp: a comparison no page supports survives: %q", e.Notes)
	}
	if e := byName(t, "Chainguard", ""); e.Notes != "" {
		t.Errorf("Chainguard: notes %q rest on no page", e.Notes)
	}
	for _, e := range All() {
		if e.IssuerPattern == "https://app.harness.io/ng/api/oidc/account/<ACCOUNT_ID>" && (e.KnownDefect != "unverified" || len(e.Evidence["control_test"]) == 0) {
			t.Errorf("Harness: known_defect %q, control test evidence %+v", e.KnownDefect, e.Evidence["control_test"])
		}
	}
}
