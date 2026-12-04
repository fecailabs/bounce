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
	}
}

func Markup(canary string) []string {
	return []string{
		"https://" + canary,
		"//" + canary,
	}
}
