package render

import (
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestParseTTLRulesAllFormsAndGrouping(t *testing.T) {
	input := strings.Join([]string{
		"# Full comment line",
		"   # Indented comment",
		"",
		"corp.example@198.51.100.53:53, 203.0.113.53:53 # inline comment",
		"sub.corp.example@198.51.100.53:53,203.0.113.53:53",
		"corp.example@198.51.100.53:53,203.0.113.53:53",
		"full:auth.corp.example@tcp://198.51.100.54:53",
		"domain:.Dev.Example.@udp://198.51.100.55:53, [2001:db8::53]:5353",
		"regexp:^edge-[0-9]+\\.example$@https://dns.example/dns-query",
		"k8s.*.svc.example@2001:0db8::0053",
		"app.example@@192.0.2.10\t# IPv4",
		"APP.Example.@@2001:0db8::0010",
		"app.example@@192.0.2.10",
		"exact.example@@@192.0.2.20",
		"k8s.*.example@@192.0.2.30",
		"dl[0-8].example@@192.0.2.40",
		"ftp[a-c].example@@@192.0.2.50",
		"node?.example@@192.0.2.60",
		"alias.example@@old.target.example",
		"alias.example@@target.example.",
		"exact-alias.example@@@exact.target.example",
		"cdn.*.example@@edge.target.example",
	}, "\n")

	got, err := ParseTTLRules(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseTTLRules unexpected error: %v", err)
	}

	wantHosts := []string{
		"domain:app.example 192.0.2.10 2001:db8::10",
		"full:exact.example 192.0.2.20",
		`regexp:(^|\.)k8s\..*\.example$ 192.0.2.30`,
		`regexp:(^|\.)dl[0-8]\.example$ 192.0.2.40`,
		`regexp:^ftp[a-c]\.example$ 192.0.2.50`,
		`regexp:(^|\.)node.\.example$ 192.0.2.60`,
	}
	if !reflect.DeepEqual(got.HostEntries, wantHosts) {
		t.Errorf("HostEntries =\n  %#v\nwant:\n  %#v", got.HostEntries, wantHosts)
	}

	wantRedirects := []string{
		"domain:alias.example target.example",
		"full:exact-alias.example exact.target.example",
		`regexp:(^|\.)cdn\..*\.example$ edge.target.example`,
	}
	if !reflect.DeepEqual(got.RedirectRules, wantRedirects) {
		t.Errorf("RedirectRules =\n  %#v\nwant:\n  %#v", got.RedirectRules, wantRedirects)
	}

	wantGroups := []TTLForwardGroup{
		{
			Domains:   []string{"domain:corp.example", "domain:sub.corp.example"},
			Upstreams: []string{"198.51.100.53:53", "203.0.113.53:53"},
		},
		{
			Domains:   []string{"full:auth.corp.example"},
			Upstreams: []string{"tcp://198.51.100.54:53"},
		},
		{
			Domains:   []string{"domain:dev.example"},
			Upstreams: []string{"udp://198.51.100.55:53", "[2001:db8::53]:5353"},
		},
		{
			Domains:   []string{`regexp:^edge-[0-9]+\.example$`},
			Upstreams: []string{"https://dns.example/dns-query"},
		},
		{
			Domains:   []string{`regexp:(^|\.)k8s\..*\.svc\.example$`},
			Upstreams: []string{"[2001:db8::53]:53"},
		},
	}
	if !reflect.DeepEqual(got.ForwardGroups, wantGroups) {
		t.Errorf("ForwardGroups =\n  %#v\nwant:\n  %#v", got.ForwardGroups, wantGroups)
	}
}

func TestParseTTLRulesPreservesFileOrderPrecedence(t *testing.T) {
	input := strings.Join([]string{
		"foo.org@198.51.100.1",
		"full:api.example.com@198.51.100.2",
		"example.com@198.51.100.1",
		"sub.example.com@198.51.100.1",
	}, "\n")

	got, err := ParseTTLRules(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseTTLRules unexpected error: %v", err)
	}

	want := []TTLForwardGroup{
		{Domains: []string{"domain:foo.org"}, Upstreams: []string{"198.51.100.1"}},
		{Domains: []string{"full:api.example.com"}, Upstreams: []string{"198.51.100.2"}},
		{Domains: []string{"domain:example.com", "domain:sub.example.com"}, Upstreams: []string{"198.51.100.1"}},
	}
	if !reflect.DeepEqual(got.ForwardGroups, want) {
		t.Fatalf("ForwardGroups =\n  %#v\nwant:\n  %#v", got.ForwardGroups, want)
	}
}

func TestParseTTLRulesGlobRegexSemantics(t *testing.T) {
	cases := []struct {
		name    string
		rule    string
		match   []string
		noMatch []string
	}{
		{
			name:    "subdomain_star_glob",
			rule:    "k8s.*.example.com@@192.0.2.30",
			match:   []string{"k8s.prod.example.com", "sub.k8s.a.b.example.com"},
			noMatch: []string{"k8s.example.com", "xk8s.prod.example.com", "k8s.prod.example.com.org"},
		},
		{
			name:    "subdomain_digit_class",
			rule:    "dl[0-8].example.com@@192.0.2.40",
			match:   []string{"dl0.example.com", "dl8.example.com", "cdn.dl3.example.com"},
			noMatch: []string{"dl9.example.com", "xdl3.example.com", "dl33.example.com"},
		},
		{
			name:    "exact_alpha_class",
			rule:    "ftp[a-c].example.com@@@192.0.2.50",
			match:   []string{"ftpa.example.com", "ftpb.example.com", "ftpc.example.com"},
			noMatch: []string{"ftpd.example.com", "sub.ftpa.example.com"},
		},
		{
			name:    "negated_glob_class",
			rule:    "srv[!0-1].example.com@@@192.0.2.60",
			match:   []string{"srv2.example.com", "srva.example.com"},
			noMatch: []string{"srv0.example.com", "srv1.example.com"},
		},
		{
			name:    "exact_question_mark",
			rule:    "db?.example.com@@@192.0.2.70",
			match:   []string{"db1.example.com", "dba.example.com"},
			noMatch: []string{"db10.example.com", "sub.db1.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTTLRules(strings.NewReader(tc.rule))
			if err != nil {
				t.Fatalf("ParseTTLRules(%q) unexpected error: %v", tc.rule, err)
			}
			if len(got.HostEntries) != 1 {
				t.Fatalf("expected 1 host entry, got %#v", got.HostEntries)
			}
			matcher := strings.Fields(got.HostEntries[0])[0]
			if !strings.HasPrefix(matcher, "regexp:") {
				t.Fatalf("expected regexp matcher, got %q", matcher)
			}
			re, err := regexp.Compile(strings.TrimPrefix(matcher, "regexp:"))
			if err != nil {
				t.Fatalf("compiled matcher %q invalid: %v", matcher, err)
			}
			for _, m := range tc.match {
				if !re.MatchString(m) {
					t.Errorf("pattern %q (%s) did not match %q", tc.rule, matcher, m)
				}
			}
			for _, nm := range tc.noMatch {
				if re.MatchString(nm) {
					t.Errorf("pattern %q (%s) unexpectedly matched %q", tc.rule, matcher, nm)
				}
			}
		})
	}
}

func TestParseTTLRulesMissingFileAndBOM(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does_not_exist.txt")
	got, err := ParseTTLRulesFile(missing)
	if err != nil {
		t.Fatalf("ParseTTLRulesFile(missing) unexpected error: %v", err)
	}
	if len(got.HostEntries) != 0 || len(got.RedirectRules) != 0 || len(got.ForwardGroups) != 0 {
		t.Fatalf("expected empty TTLSets for missing file, got %#v", got)
	}

	bomInput := "\uFEFF# comment\napp.example@@192.0.2.10\n"
	got, err = ParseTTLRules(strings.NewReader(bomInput))
	if err != nil {
		t.Fatalf("ParseTTLRules(BOM) unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got.HostEntries, []string{"domain:app.example 192.0.2.10"}) {
		t.Fatalf("unexpected HostEntries with BOM: %#v", got.HostEntries)
	}
}

func TestParseTTLRulesErrors(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantLine string
	}{
		{name: "missing_separator", input: "example.com\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "second_line_error", input: "# ok\napp.example@@192.0.2.10\nbad line here\n", wantLine: "force_ttl_rules.txt:3:"},
		{name: "empty_host_pattern", input: "@@192.0.2.10\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "empty_host_value", input: "app.example@@\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "invalid_ip_all_numeric_tld", input: "app.example@@192.0.2.999\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "zoned_ipv6_host", input: "app.example@@fe80::1%eth0\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "extra_at_in_value", input: "app.example@@192.0.2.10@@extra\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "quad_at_separator", input: "app.example@@@@192.0.2.10\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "unclosed_glob_bracket", input: "dl[0-8.example@@192.0.2.10\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "empty_glob_bracket", input: "dl[].example@@192.0.2.10\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "invalid_glob_range", input: "dl[9-0].example@@192.0.2.10\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "unmatched_close_bracket", input: "dl0-8].example@@192.0.2.10\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "quoted_pattern", input: "\"app.example\"@@192.0.2.10\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "leading_dot_redirect_target", input: "alias.example@@.target.example\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_missing_servers", input: "corp.example@\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_trailing_comma", input: "corp.example@198.51.100.53,\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_bad_port", input: "corp.example@198.51.100.53:70000\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_missing_scheme_host", input: "corp.example@tcp://\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_bare_word_server", input: "corp.example@not-an-ip\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_bad_prefix", input: "keyword:corp@198.51.100.53\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_invalid_regexp", input: "regexp:[unclosed@198.51.100.53\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_rust_incompatible_regex_Q", input: `regexp:^\Qa.b\E$@198.51.100.53` + "\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_unsupported_scheme_foo", input: "corp.example@foo://198.51.100.53:53\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_unsupported_scheme_tsl", input: "corp.example@tsl://198.51.100.53:853\n", wantLine: "force_ttl_rules.txt:1:"},
		{name: "forward_whitespace_in_server", input: "corp.example@198.51.100.53 extra\n", wantLine: "force_ttl_rules.txt:1:"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTTLRules(strings.NewReader(tc.input))
			if err == nil {
				t.Fatalf("expected error for %q, got nil", tc.input)
			}
			if !strings.Contains(err.Error(), tc.wantLine) {
				t.Errorf("error %q missing expected line prefix %q", err.Error(), tc.wantLine)
			}
		})
	}

	t.Run("errors_never_echo_secrets_in_port_or_scheme", func(t *testing.T) {
		for _, line := range []string{
			"corp.example@h:SEKRIT@dns.example\n",
			"corp.example@user:SEKRIT@htps://dns.example\n",
		} {
			_, err := ParseTTLRules(strings.NewReader(line))
			if err == nil {
				t.Fatalf("expected error for %q", line)
			}
			if strings.Contains(err.Error(), "SEKRIT") {
				t.Fatalf("ParseTTLRules echoed secret in error for %q: %v", line, err)
			}
		}
	})
}
