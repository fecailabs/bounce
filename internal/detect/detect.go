package detect

import "strings"

func LocationMatch(location, canary string) bool {
	trimmed := strings.TrimSpace(location)
	if trimmed == "" {
		return false
	}
	host := hostOf(trimmed)
	return host != "" && equal(host, canary)
}

func hostOf(location string) string {
	value := location
	lower := strings.ToLower(value)
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(lower, scheme) {
			value = value[len(scheme):]
			break
		}
	}
	value = trimLeading(value)

	end := len(value)
	if index := strings.IndexAny(value, "/\\?#"); index >= 0 {
		end = index
	}
	authority := value[:end]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	return normalizeHost(authority)
}

func trimLeading(value string) string {
	for len(value) > 0 {
		if value[0] == '/' || value[0] == '\\' {
			value = value[1:]
			continue
		}
		if len(value) >= 3 && value[0] == '%' {
			switch strings.ToLower(value[1:3]) {
			case "2f", "5c", "09", "0a", "0d", "20":
				value = value[3:]
				continue
			}
		}
		break
	}
	return value
}

func normalizeHost(authority string) string {
	var builder strings.Builder
	for index := 0; index < len(authority); {
		char := authority[index]
		if char == '%' && index+2 < len(authority) {
			switch strings.ToLower(authority[index+1 : index+3]) {
			case "2f", "5c", "23", "3f", "00":
				return builder.String()
			case "09", "0a", "0d", "20":
				index += 3
				continue
			}
			builder.WriteByte(char)
			index++
			continue
		}
		switch char {
		case '/', '\\', '?', '#', ':', 0:
			return builder.String()
		case ' ', '\t', '\r', '\n':
			index++
			continue
		}
		builder.WriteByte(char)
		index++
	}
	return builder.String()
}

func equal(host, canary string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	canary = strings.ToLower(canary)
	return host == canary || strings.HasSuffix(host, "."+canary)
}

func SchemeMatch(location, canary string) string {
	trimmed := strings.ToLower(strings.TrimSpace(location))
	if !strings.Contains(trimmed, strings.ToLower(canary)) {
		return ""
	}
	if strings.HasPrefix(trimmed, "javascript:") {
		return "javascript"
	}
	if strings.HasPrefix(trimmed, "data:") {
		return "data"
	}
	return ""
}

func BodyRedirect(body, canary string) bool {
	lower := strings.ToLower(body)
	mark := strings.ToLower(canary)
	sinks := []string{
		"http-equiv=\"refresh\"",
		"http-equiv='refresh'",
		"window.location",
		"document.location",
		"top.location",
		"self.location",
		"parent.location",
		"location.href",
		"location.replace",
		"location.assign",
		"<base href",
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

func RefreshTarget(header string) string {
	lower := strings.ToLower(header)
	index := strings.Index(lower, "url=")
	if index < 0 {
		return ""
	}
	value := header[index+4:]
	value = strings.Trim(value, "'\" ")
	if cut := strings.IndexAny(value, ";"); cut >= 0 {
		value = value[:cut]
	}
	return value
}
