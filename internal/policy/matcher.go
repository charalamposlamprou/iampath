package policy

import (
	"fmt"
	"sort"
	"strings"
)

// MatchWildcard matches value against an AWS IAM pattern supporting '*' and '?' wildcards.
// Iterative two-pointer matching avoids regex compilation and ReDoS exposure.
func MatchWildcard(pattern, value string, caseSensitive bool) bool {
	if !caseSensitive {
		pattern = strings.ToLower(pattern)
		value = strings.ToLower(value)
	}

	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0

	for vi < len(value) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == value[vi]):
			pi++
			vi++
		case pi < len(pattern) && pattern[pi] == '*':
			starIdx = pi
			matchIdx = vi
			pi++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			vi = matchIdx
		default:
			return false
		}
	}

	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// MatchAny checks whether value matches any pattern in patterns.
func MatchAny(patterns []string, value string, caseSensitive bool) bool {
	for _, p := range patterns {
		if MatchWildcard(p, value, caseSensitive) {
			return true
		}
	}
	return false
}

// MatchesStatementAction checks Action and NotAction fields (IAM actions are case-insensitive).
func MatchesStatementAction(actions, notActions []string, targetAction string) bool {
	if len(actions) > 0 {
		return MatchAny(actions, targetAction, false)
	}
	if len(notActions) > 0 {
		return !MatchAny(notActions, targetAction, false)
	}
	return false
}

// MatchesStatementResource checks Resource and NotResource fields (ARNs/paths are case-sensitive).
func MatchesStatementResource(resources, notResources []string, targetResource string) bool {
	if len(resources) > 0 {
		return MatchAny(resources, targetResource, true)
	}
	if len(notResources) > 0 {
		return !MatchAny(notResources, targetResource, true)
	}
	return false
}

// IsWildcardAction returns true if an action pattern is "*" or "<service>:*".
func IsWildcardAction(action string) bool {
	trimmed := strings.TrimSpace(action)
	return trimmed == "*" || strings.HasSuffix(trimmed, ":*")
}

// FormatConditions converts a ConditionMap into sorted human-readable strings.
func FormatConditions(conds map[string]map[string][]string) []string {
	if len(conds) == 0 {
		return nil
	}
	ops := make([]string, 0, len(conds))
	for op := range conds {
		ops = append(ops, op)
	}
	sort.Strings(ops)

	var out []string
	for _, op := range ops {
		keys := make([]string, 0, len(conds[op]))
		for k := range conds[op] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			vals := append([]string(nil), conds[op][k]...)
			sort.Strings(vals)
			out = append(out, fmt.Sprintf("%s(%s=%s)", op, k, strings.Join(vals, ",")))
		}
	}
	return out
}
