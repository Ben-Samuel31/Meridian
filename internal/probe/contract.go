package probe

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// MatchesShape reports whether data contains every key in shape. A nested map
// in shape is matched recursively; the strings "string", "number" and
// "boolean" also check the value's JSON type.
func MatchesShape(data map[string]any, shape map[string]any) bool {
	for k, want := range shape {
		got, ok := data[k]
		if !ok {
			return false
		}
		if nested, ok := want.(map[string]any); ok {
			m, ok := got.(map[string]any)
			if !ok || !MatchesShape(m, nested) {
				return false
			}
		} else if typ, ok := want.(string); ok && typ != "" {
			if typ == "string" {
				if _, ok := got.(string); !ok {
					return false
				}
			}
			if typ == "number" {
				switch got.(type) {
				case float64, float32, int, int64:
				default:
					return false
				}
			}
			if typ == "boolean" {
				if _, ok := got.(bool); !ok {
					return false
				}
			}
		}
	}
	return true
}

// JSONPath looks up a dotted path such as "user.id" in decoded JSON.
func JSONPath(data map[string]any, path string) (any, bool) {
	var cur any = data
	for _, p := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// AssertionOK evaluates one L4 rule against the value found at its path.
func AssertionOK(v any, exists bool, a Assertion) bool {
	switch a.Rule {
	case "exists":
		return exists
	case "non_empty":
		if !exists {
			return false
		}
		s, ok := v.(string)
		return ok && strings.TrimSpace(s) != ""
	case "equals":
		return exists && fmt.Sprint(v) == fmt.Sprint(a.Value)
	case "greater_than":
		f, e := strconv.ParseFloat(fmt.Sprint(v), 64)
		w, e2 := strconv.ParseFloat(fmt.Sprint(a.Value), 64)
		return e == nil && e2 == nil && f > w
	case "less_than":
		f, e := strconv.ParseFloat(fmt.Sprint(v), 64)
		w, e2 := strconv.ParseFloat(fmt.Sprint(a.Value), 64)
		return e == nil && e2 == nil && f < w
	}
	return false
}

// ResponseShape flattens decoded JSON into path -> JSON type, for example
// {"user": "object", "user.id": "string", "items": "array", "items[].n": "number"}.
// Arrays are described by their first element.
func ResponseShape(value any) map[string]string {
	out := map[string]string{}
	var walk func(any, string)
	walk = func(item any, path string) {
		switch value := item.(type) {
		case map[string]any:
			if path != "" {
				out[path] = "object"
			}
			for key, child := range value {
				next := key
				if path != "" {
					next = path + "." + key
				}
				walk(child, next)
			}
		case []any:
			out[path] = "array"
			if len(value) > 0 {
				walk(value[0], path+"[]")
			}
		case string:
			out[path] = "string"
		case float64:
			out[path] = "number"
		case bool:
			out[path] = "boolean"
		case nil:
			out[path] = "null"
		default:
			out[path] = fmt.Sprintf("%T", item)
		}
	}
	walk(value, "")
	return out
}

// DiffShapes lists the paths removed from, added to, or changed in type
// between baseline and current, sorted by path.
func DiffShapes(baseline, current map[string]string) []BaselineChange {
	changes := []BaselineChange{}
	for path, before := range baseline {
		if after, ok := current[path]; !ok {
			changes = append(changes, BaselineChange{Path: path, Change: "removed", Before: before})
		} else if after != before {
			changes = append(changes, BaselineChange{Path: path, Change: "type_changed", Before: before, After: after})
		}
	}
	for path, after := range current {
		if _, ok := baseline[path]; !ok {
			changes = append(changes, BaselineChange{Path: path, Change: "added", After: after})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes
}

func contractDiagnostics(expectedStatus, actualStatus int, expectedShape map[string]any, body []byte) *Diagnostics {
	return &Diagnostics{ExpectedStatus: expectedStatus, ActualStatus: actualStatus, ExpectedShape: expectedShape, ResponsePreview: safeResponsePreview(body)}
}

// safeResponsePreview returns up to 12 KiB of a JSON body with credential-like
// fields redacted, so diagnostics never store secrets returned by an API.
func safeResponsePreview(body []byte) any {
	const maxPreviewBytes = 12 * 1024
	if len(body) > maxPreviewBytes {
		body = body[:maxPreviewBytes]
	}
	var value any
	if json.Unmarshal(body, &value) == nil {
		return redactValue(value)
	}
	return "[non-JSON response preview omitted]"
}

func redactValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			lower := strings.ToLower(key)
			if strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "authorization") || strings.Contains(lower, "api_key") || strings.Contains(lower, "apikey") || strings.Contains(lower, "cookie") || strings.Contains(lower, "credential") {
				out[key] = "[redacted]"
				continue
			}
			out[key] = redactValue(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = redactValue(item)
		}
		return out
	default:
		return value
	}
}
