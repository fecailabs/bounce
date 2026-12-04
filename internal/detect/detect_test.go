package detect

import "testing"

func TestLocationAbsolute(t *testing.T) {
	if !LocationMatch("https://evil.example/path", "evil.example") {
		t.Fatal("expected match for absolute url")
	}
}

func TestLocationProtocolRelative(t *testing.T) {
	if !LocationMatch("//evil.example/x", "evil.example") {
		t.Fatal("expected match for protocol-relative url")
	}
}

func TestLocationBackslash(t *testing.T) {
	if !LocationMatch("/\\evil.example", "evil.example") {
		t.Fatal("expected match for backslash bypass")
	}
}

func TestLocationUserinfo(t *testing.T) {
	if !LocationMatch("https://trusted.site@evil.example/", "evil.example") {
		t.Fatal("expected match past userinfo")
	}
}

func TestLocationNoMatch(t *testing.T) {
	if LocationMatch("https://trusted.site/evil.example", "evil.example") {
		t.Fatal("did not expect match when canary is only in the path")
	}
	if LocationMatch("/relative/path", "evil.example") {
		t.Fatal("did not expect match for relative path")
	}
}

func TestEncodedVectorsNormalize(t *testing.T) {
	cases := []string{
		"https://canary.example%2f%2e%2e",
		"/%2f%2fcanary.example",
		"/%5ccanary.example",
		"//canary.example%09",
		"//canary.example%2f",
		"//canary.example%00",
		"https://canary.example ",
	}
	for _, location := range cases {
		if !LocationMatch(location, "canary.example") {
			t.Fatalf("expected match for %q, host=%q", location, hostOf(location))
		}
	}
}

func TestUserinfoBeatsEncodedSlash(t *testing.T) {
	if LocationMatch("//canary.example%2f@legit.test", "canary.example") {
		t.Fatal("encoded slash before @ must not win; host is legit.test")
	}
	if LocationMatch("https://canary.example%23@legit.test", "canary.example") {
		t.Fatal("encoded fragment keeps @ as userinfo separator; host is legit.test")
	}
}

func TestSchemeMatch(t *testing.T) {
	if SchemeMatch("javascript:alert('canary.example')//", "canary.example") != "javascript" {
		t.Fatal("expected javascript scheme match")
	}
	if SchemeMatch("data:text/html,canary.example", "canary.example") != "data" {
		t.Fatal("expected data scheme match")
	}
	if SchemeMatch("https://canary.example", "canary.example") != "" {
		t.Fatal("https is not a dangerous scheme match")
	}
}

func TestRefreshTarget(t *testing.T) {
	if RefreshTarget("0;url=https://canary.example/x") != "https://canary.example/x" {
		t.Fatalf("unexpected refresh target: %q", RefreshTarget("0;url=https://canary.example/x"))
	}
}

func TestBodyRedirect(t *testing.T) {
	body := "<script>window.location = 'https://evil.example/go'</script>"
	if !BodyRedirect(body, "evil.example") {
		t.Fatal("expected client-side redirect match")
	}
	if BodyRedirect("<p>evil.example mentioned in text</p>", "evil.example") {
		t.Fatal("did not expect match for plain reflection")
	}
}
