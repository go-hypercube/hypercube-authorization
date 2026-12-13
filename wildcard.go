package authorization

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// validRoleName enforces bounded, printable, exactly compared administrative names.
func validRoleName(name string) error {
	if name == "" || len(name) > 128 || !utf8.ValidString(name) || strings.TrimSpace(name) != name || strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("%w: role name", ErrInvalidInput)
	}
	return nil
}

// validPermissionName accepts dot-separated tokens and whole-segment wildcards.
func validPermissionName(name string) error {
	if name == "" || len(name) > 191 {
		return fmt.Errorf("%w: permission name", ErrInvalidInput)
	}
	for _, part := range strings.Split(name, ".") {
		if part == "*" {
			continue
		}
		if part == "" {
			return fmt.Errorf("%w: empty permission segment", ErrInvalidInput)
		}
		for _, r := range part {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			default:
				return fmt.Errorf("%w: permission segment", ErrInvalidInput)
			}
		}
	}
	return nil
}

// matchesPermission compares a concrete name with one explicit grant pattern.
func matchesPermission(pattern, name string, wildcards bool) bool {
	if pattern == name {
		return true
	}
	if !wildcards {
		return false
	}
	parts, target := strings.Split(pattern, "."), strings.Split(name, ".")
	for i, part := range parts {
		if i >= len(target) {
			return false
		}
		if part == "*" && i == len(parts)-1 {
			return true
		}
		if part != "*" && part != target[i] {
			return false
		}
	}
	return len(parts) == len(target)
}
