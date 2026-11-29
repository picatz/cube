package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// dnrURLFilterRegexp compiles a DNR urlFilter into an equivalent regular
// expression, so tests can check what a generated rule actually matches rather
// than only its string form. It models the documented syntax:
//
//   - `*` matches any run of characters.
//   - `|` at the start or end anchors to the start or end of the URL.
//   - `||` at the start anchors to the start of a (sub)domain.
//   - `^` matches a separator character (anything but a letter, digit, `_`,
//     `-`, `.`, or `%`) or the end of the URL.
//
// Without an anchor a pattern matches anywhere in the URL, and matching is
// case-insensitive unless isUrlFilterCaseSensitive is set.
//
// See https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest#property-RuleCondition-urlFilter
func dnrURLFilterRegexp(t *testing.T, filter string) *regexp.Regexp {
	t.Helper()

	var b strings.Builder
	b.WriteString("(?i)")
	switch {
	case strings.HasPrefix(filter, "||"):
		b.WriteString(`^[a-z][a-z0-9+.-]*://([^/?#]*\.)?`)
		filter = filter[2:]
	case strings.HasPrefix(filter, "|"):
		b.WriteString("^")
		filter = filter[1:]
	}
	endAnchor := strings.HasSuffix(filter, "|")
	filter = strings.TrimSuffix(filter, "|")

	for _, r := range filter {
		switch r {
		case '*':
			b.WriteString(".*")
		case '^':
			b.WriteString(`(?:[^a-z0-9_.%-]|$)`)
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	if endAnchor {
		b.WriteString("$")
	}
	return regexp.MustCompile(b.String())
}

// conditionMatchesURL reports whether a converted rule condition matches url,
// considering only its URL-shaped fields (urlFilter and requestDomains).
func conditionMatchesURL(t *testing.T, c condition, url string) bool {
	t.Helper()
	return conditionMatcher(t, c)(url)
}

// conditionMatcher is like conditionMatchesURL, but compiles the condition
// once for matching many URLs.
func conditionMatcher(t *testing.T, c condition) func(url string) bool {
	t.Helper()

	var re *regexp.Regexp
	if c.URLFilter != "" {
		re = dnrURLFilterRegexp(t, c.URLFilter)
	}
	return func(url string) bool {
		return requestDomainsMatch(c.RequestDomains, url) && (re == nil || re.MatchString(url))
	}
}

// requestDomainsMatch reports whether url's host is one of domains or a
// subdomain of one; an empty list matches every host.
func requestDomainsMatch(domains []string, url string) bool {
	if len(domains) != 0 {
		host := url
		if _, after, ok := strings.Cut(host, "://"); ok {
			host = after
		}
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		return slices.ContainsFunc(domains, func(d string) bool {
			return host == d || strings.HasSuffix(host, "."+d)
		})
	}
	return true
}

func convertSingleLine(t *testing.T, line string) ruleCandidate {
	t.Helper()

	r, kind, reason := parseABPLine(line)
	if kind != lineParsed {
		t.Fatalf("parseABPLine(%q): kind=%v reason=%q", line, kind, reason)
	}
	blocks, exceptions, _, err := convertABPRules([]abpRule{r}, map[string]struct{}{}, map[string]struct{}{}, "all", true)
	if err != nil {
		t.Fatalf("convertABPRules(%q): %v", line, err)
	}
	all := append(blocks, exceptions...)
	if len(all) != 1 {
		t.Fatalf("convertABPRules(%q): got %d candidates, want 1", line, len(all))
	}
	return all[0]
}

// TestDNRURLFilterRegexp checks the test-only urlFilter model against the
// examples from the Chrome documentation, so the regression tests that rely
// on it are grounded in documented behavior.
func TestDNRURLFilterRegexp(t *testing.T) {
	t.Parallel()

	tests := []struct {
		filter string
		url    string
		want   bool
	}{
		{"abc", "https://abcd.com", true},
		{"abc", "https://example.com/abcd", true},
		{"abc", "https://ab.com", false},
		{"abc*d", "https://abcd.com", true},
		{"abc*d", "https://example.com/abcxyzd", true},
		{"abc*d", "https://abc.com", false},
		{"||a.example.com", "https://a.example.com/", true},
		{"||a.example.com", "https://b.a.example.com/xyz", true},
		{"||a.example.com", "https://example.com/", false},
		{"|https*", "https://example.com", true},
		{"|https*", "http://example.com/", false},
		{"example*^123|", "https://example.com/123", true},
		{"example*^123|", "http://www.example.com/123", true},
		{"example*^123|", "https://example.com/1234", false},
		{"example*^123|", "https://example.com/abc123", false},
	}
	for _, tt := range tests {
		if got := dnrURLFilterRegexp(t, tt.filter).MatchString(tt.url); got != tt.want {
			t.Errorf("urlFilter %q on %q = %v, want %v", tt.filter, tt.url, got, tt.want)
		}
	}
}

// TestConvertABPRules_PathSpecificRulesStayPathSpecific is a regression test
// for rules such as `||google.com^*/fastbutton?` being converted into a block
// of the whole host, which blocked Google Fonts, CloudFront, and other shared
// infrastructure on most sites.
func TestConvertABPRules_PathSpecificRulesStayPathSpecific(t *testing.T) {
	t.Parallel()

	tests := []struct {
		line       string
		wantFilter string
		blocks     []string
		allows     []string
	}{
		{
			line:       "||google.com^*/fastbutton?$third-party",
			wantFilter: "||google.com^*/fastbutton?*",
			blocks:     []string{"https://apis.google.com/u/0/fastbutton?url=x"},
			allows:     []string{"https://www.google.com/recaptcha/api.js", "https://fonts.google.com/"},
		},
		{
			line:       "||cloudfront.net^*/sponsors/$domain=pbs.org",
			wantFilter: "||cloudfront.net^*/sponsors/*",
			blocks:     []string{"https://d1.cloudfront.net/img/sponsors/logo.png"},
			allows:     []string{"https://d1.cloudfront.net/app.js"},
		},
		{
			line:       "||cloudfront.net^*.bmp?",
			wantFilter: "||cloudfront.net^*.bmp?*",
			blocks:     []string{"https://d1.cloudfront.net/p.bmp?x=1"},
			allows:     []string{"https://d1.cloudfront.net/app.js"},
		},
		{
			line:       "||googleapis.com^*/ads/",
			wantFilter: "||googleapis.com^*/ads/*",
			blocks:     []string{"https://www.googleapis.com/x/ads/y"},
			allows:     []string{"https://fonts.googleapis.com/css2?family=Inter"},
		},
		{
			// `^` must stay a separator; rewriting it to `*` also matched /admin.
			line:       "||example.com/ad^",
			wantFilter: "||example.com/ad^*",
			blocks:     []string{"https://example.com/ad", "https://example.com/ad/x.js", "https://example.com/ad?x=1"},
			allows:     []string{"https://example.com/admin", "https://example.com/adverts.js"},
		},
		{
			line:       "||example.com/ads.js|",
			wantFilter: "||example.com/ads.js|",
			blocks:     []string{"https://example.com/ads.js"},
			allows:     []string{"https://example.com/ads.json"},
		},
		{
			// Root-only: `^|` anchors the separator to the end of the URL.
			line:       "||ads.example.com^|",
			wantFilter: "||ads.example.com^|",
			blocks:     []string{"https://ads.example.com/", "https://cdn.ads.example.com/"},
			allows:     []string{"https://ads.example.com/app.js"},
		},
		{
			line:       "|https://example.com/banner^",
			wantFilter: "|https://example.com/banner^",
			blocks:     []string{"https://example.com/banner?id=1"},
			allows:     []string{"https://example.com/banners"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			t.Parallel()

			c := convertSingleLine(t, tt.line).Condition
			if len(c.RequestDomains) != 0 {
				t.Fatalf("requestDomains=%v: path-specific rule became a whole-host rule", c.RequestDomains)
			}
			if c.URLFilter != tt.wantFilter {
				t.Fatalf("urlFilter=%q want %q", c.URLFilter, tt.wantFilter)
			}
			for _, u := range tt.blocks {
				if !conditionMatchesURL(t, c, u) {
					t.Errorf("urlFilter %q should match %q", c.URLFilter, u)
				}
			}
			for _, u := range tt.allows {
				if conditionMatchesURL(t, c, u) {
					t.Errorf("urlFilter %q should not match %q", c.URLFilter, u)
				}
			}
		})
	}
}

// TestConvertABPRules_WholeHostForms checks that only the forms that name an
// entire host become requestDomains rules.
//
// A bare `||ads.example.com` is a prefix match in ABP, so strictly it also
// matches hosts such as `ads.example.com.evil.test`. Lists use it to mean the
// host, and requestDomains is the narrower reading, so it is kept.
func TestConvertABPRules_WholeHostForms(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		"||ads.example.com^",
		"||ads.example.com",
	} {
		c := convertSingleLine(t, line).Condition
		if c.URLFilter != "" || !slices.Equal(c.RequestDomains, []string{"ads.example.com"}) {
			t.Errorf("%q: got urlFilter=%q requestDomains=%v, want requestDomains=[ads.example.com]", line, c.URLFilter, c.RequestDomains)
		}
	}
}

func TestURLFilterHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{"||example.com/", "example.com"},
		{"||example.com^*/path", "example.com"},
		{"||example.com^", "example.com"},
		{"||example.com?q", "example.com"},
		{"||example.com*.js", "example.com"},
		{"||example.com:8080/x", "example.com"},
		{"|https://example.com^", ""},
	}
	for _, tt := range tests {
		if got := urlFilterHost(tt.in); got != tt.want {
			t.Errorf("urlFilterHost(%q)=%q want %q", tt.in, got, tt.want)
		}
	}
	if got := hostFromSchemeURLPattern("|https://example.com^"); got != "example.com" {
		t.Errorf("hostFromSchemeURLPattern=%q want example.com", got)
	}
}

// TestConvertABPRules_Precedence is a regression test for exceptions
// overriding `$important` blocks. ABP precedence, highest first, is: important
// exception, important block, exception, block. DNR applies the matching rule
// with the highest priority, so priorities must follow the same order.
//
// See https://adguard.com/kb/general/ad-filtering/create-own-filters/#important-modifier
func TestConvertABPRules_Precedence(t *testing.T) {
	t.Parallel()

	block := convertSingleLine(t, "||example.com^/ads.js")
	exception := convertSingleLine(t, "@@||example.com^/ads.js")
	importantBlock := convertSingleLine(t, "||example.com^/ads.js$important")
	importantException := convertSingleLine(t, "@@||example.com^/ads.js$important")

	for _, tt := range []struct {
		name string
		c    ruleCandidate
		want string
	}{
		{"block", block, "block"},
		{"exception", exception, "allow"},
		{"important block", importantBlock, "block"},
		{"important exception", importantException, "allow"},
	} {
		if tt.c.ActionType != tt.want {
			t.Errorf("%s: action=%q want %q", tt.name, tt.c.ActionType, tt.want)
		}
	}

	ordered := []ruleCandidate{block, exception, importantBlock, importantException}
	for i := 1; i < len(ordered); i++ {
		lo, hi := ordered[i-1], ordered[i]
		if hi.Priority <= lo.Priority {
			t.Errorf("priority of %s rule (%d) must exceed %s rule (%d)", hi.ActionType, hi.Priority, lo.ActionType, lo.Priority)
		}
	}
	if importantException.Priority >= priorityAllowlist {
		t.Errorf("allowlist priority %d must exceed every list-derived rule", priorityAllowlist)
	}
	// Dynamic and session rules in background.js start at 90; user choices must
	// always outrank static rules.
	if priorityAllowlist >= 90 {
		t.Errorf("static priorities must stay below dynamic rule priorities")
	}
}

// criticalDomains are shared infrastructure that a subresource block of the
// whole host breaks on most of the web. Filter lists only target specific
// paths on them.
var criticalDomains = []string{
	"akamaihd.net",
	"bing.com",
	"cloudflare.com",
	"cloudfront.net",
	"facebook.com",
	"github.com",
	"google.com",
	"googleapis.com",
	"gstatic.com",
	"instagram.com",
	"linkedin.com",
	"microsoft.com",
	"twitter.com",
	"x.com",
	"yahoo.com",
	"youtube.com",
}

// TestCommittedRulesets_NoWholeHostBlocksOfCriticalDomains guards the rulesets
// shipped with the extension: none may block a critical domain outright for
// every initiator.
func TestCommittedRulesets_NoWholeHostBlocksOfCriticalDomains(t *testing.T) {
	t.Parallel()

	paths, err := filepath.Glob(filepath.Join("..", "..", "rules*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Skip("no committed rulesets found")
	}

	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var rules []rule
		if err := json.Unmarshal(b, &rules); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for _, r := range rules {
			if r.Action.Type != "block" || len(r.Condition.InitiatorDomains) != 0 {
				continue
			}
			matches := conditionMatcher(t, r.Condition)
			for _, d := range criticalDomains {
				if blocksWholeHost(matches, d) {
					t.Errorf("%s: rule %d blocks every request to %s: %+v", filepath.Base(p), r.ID, d, r.Condition)
				}
			}
		}
	}
}

// blocksWholeHost reports whether matches accepts both the root and an
// arbitrary asset path on domain and its www subdomain, which only a rule
// that is not narrowed by path does. Checking the root alone would flag
// legitimate root-only rules such as `||example.com/|`.
func blocksWholeHost(matches func(url string) bool, domain string) bool {
	for _, host := range []string{domain, "www." + domain} {
		for _, path := range []string{"/", "/cube-guard/asset.js?v=1"} {
			if !matches("https://" + host + path) {
				return false
			}
		}
	}
	return true
}

func TestBlocksWholeHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		c    condition
		want bool
	}{
		{condition{RequestDomains: []string{"google.com"}}, true},
		{condition{URLFilter: "||google.com/"}, true},
		{condition{URLFilter: "||google.com^"}, true},
		{condition{URLFilter: "||google.com/|"}, false},
		{condition{URLFilter: "||google.com^|"}, false},
		{condition{URLFilter: "||google.com^*/fastbutton?"}, false},
		{condition{RequestDomains: []string{"ads.google.com"}}, false},
	}
	for _, tt := range tests {
		if got := blocksWholeHost(conditionMatcher(t, tt.c), "google.com"); got != tt.want {
			t.Errorf("blocksWholeHost(%+v)=%v want %v", tt.c, got, tt.want)
		}
	}
}

// TestParseABPList_CosmeticRulesNeverBecomeDomainBlocks is a regression test
// for cosmetic rules such as `google.com#?#.ad` being read as the plain domain
// line `google.com`, which blocked the whole site.
func TestParseABPList_CosmeticRulesNeverBecomeDomainBlocks(t *testing.T) {
	t.Parallel()

	lines := []string{
		"example.com##.ad",
		"example.com#@#.ad",
		"example.com#?#div:has-text(Sponsored)",
		"example.com#@?#div:has-text(Sponsored)",
		"example.com#$#abort-on-property-read foo",
		"example.com#@$#abort-on-property-read foo",
		"example.com#$?#div { remove: true; }",
		"example.com#%#//scriptlet('abort-on-property-read', 'foo')",
		"example.com#@%#//scriptlet('abort-on-property-read', 'foo')",
		"example.com$$script[tag-content=\"ads\"]",
		"example.com$@$script[tag-content=\"ads\"]",
	}
	for _, line := range lines {
		rules, st, err := parseABPList(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) != 0 {
			t.Errorf("%q: parsed %d rules (%+v), want 0", line, len(rules), rules)
		}
		if st.LinesIgnored != 1 {
			t.Errorf("%q: LinesIgnored=%d want 1", line, st.LinesIgnored)
		}
	}
}

func TestParseDomainOnlyLine_Comments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"ads.example.com", "ads.example.com", true},
		{"ads.example.com # tracker", "ads.example.com", true},
		{"ads.example.com\t# tracker", "ads.example.com", true},
		{"example.com#?#.ad", "", false},
		{"example.com#foo", "", false},
	}
	for _, tt := range tests {
		got, ok := parseDomainOnlyLine(tt.in)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("parseDomainOnlyLine(%q)=(%q,%v) want (%q,%v)", tt.in, got, ok, tt.want, tt.wantOK)
		}
	}
}
