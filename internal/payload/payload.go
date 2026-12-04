package payload

import (
	"crypto/rand"
	"encoding/hex"
)

func Canary() string {
	buffer := make([]byte, 4)
	if _, err := rand.Read(buffer); err != nil {
		return "sentinel0000.example"
	}
	return "sentinel" + hex.EncodeToString(buffer) + ".example"
}

func Vectors(canary string) []string {
	return []string{
		"https://" + canary,
		"http://" + canary,
		"//" + canary,
		"///" + canary,
		"////" + canary,
		"\\\\" + canary,
		"/\\" + canary,
		"\\/" + canary,
		"https:/" + canary,
		"https:\\\\" + canary,
		"https://target@" + canary,
		"//" + canary + "/%2e%2e",
		"https://" + canary + "%2f%2e%2e",
		"/%2f%2f" + canary,
		"/%5c" + canary,
		"//" + canary + "%09",
		"//" + canary + "%2f",
		"//" + canary + "?",
		"//" + canary + "#",
		"https://" + canary + "\t",
		"//" + canary + "%00",
		"/%252f%252f" + canary,
		"//%EF%BC%8F" + canary,
		"https://" + canary + "%2e",
		"//" + canary + "\\.",
	}
}

func SchemeVectors(canary string) []string {
	return []string{
		"javascript:alert('" + canary + "')//",
		"data:text/html,<script>/*" + canary + "*/</script>",
	}
}

func Markup(canary string) []string {
	return []string{
		"https://" + canary,
		"//" + canary,
	}
}

func ParamNames() []string {
	return []string{
		"next", "url", "redirect", "redir", "redirect_uri", "redirect_url",
		"return", "returnurl", "return_url", "returnto", "continue", "dest",
		"destination", "goto", "go", "out", "view", "to", "u", "r", "link",
		"target", "rurl", "forward", "forward_url", "callback", "cb", "back",
		"backurl", "success", "success_url", "cancel", "cancelurl", "image",
		"image_url", "file", "path", "domain", "host", "site", "page",
	}
}
