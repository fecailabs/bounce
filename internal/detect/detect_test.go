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

func TestBodyRedirect(t *testing.T) {
	body := "<script>window.location = 'https://evil.example/go'</script>"
	if !BodyRedirect(body, "evil.example") {
		t.Fatal("expected client-side redirect match")
	}
	if BodyRedirect("<p>evil.example mentioned in text</p>", "evil.example") {
		t.Fatal("did not expect match for plain reflection")
	}
}
