package detect

import (
	"net/url"
	"strings"
)

func LocationMatch(location, canary string) bool {
	trimmed := strings.TrimSpace(location)
	if trimmed == "" {
		return false
	}
	if host := hostOf(trimmed); host != "" {
		return equal(host, canary)
	}
	return false
}

func hostOf(location string) string {
	if parsed, err := url.Parse(location); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	value := location
	for _, scheme := range []string{"https:", "http:"} {
		value = strings.TrimPrefix(value, scheme)
	}
	value = strings.TrimLeft(value, "/\\")
	if at := strings.Index(value, "@"); at >= 0 {
		if stop := strings.IndexAny(value, "/\\?#"); stop < 0 || at < stop {
			value = value[at+1:]
		}
	}
	stop := strings.IndexAny(value, "/\\?#:")
	if stop >= 0 {
		value = value[:stop]
	}
	return value
}

func equal(host, canary string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	canary = strings.ToLower(canary)
	return host == canary || strings.HasSuffix(host, "."+canary)
}

func BodyRedirect(body, canary string) bool {
	lower := strings.ToLower(body)
	mark := strings.ToLower(canary)
	sinks := []string{
		"http-equiv=\"refresh\"",
		"http-equiv='refresh'",
		"window.location",
		"location.href",
		"location.replace",
		"location.assign",
		"document.location",
	}
	for _, sink := range sinks {
		index := strings.Index(lower, sink)
		for index >= 0 {
			window := lower[index:]
			if len(window) > 200 {
				window = window[:200]
			}
			if strings.Contains(window, mark) {
				return true
			}
			next := strings.Index(lower[index+len(sink):], sink)
			if next < 0 {
				break
			}
			index = index + len(sink) + next
		}
	}
	return false
}
