package server

import (
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Goal gate (DFIRIA). ARTEX rejected any goal that named no URL/domain/IP/path
// (ouroboros take, #99), unless it carried the literal marker [targetless]. An
// incident is often described by a host name (DC01), an account (CORP\jdoe), a
// case ID or only a symptom, with no network address at all, so DFIRIA accepts
// targetless goals by default and only asks for a description long enough to
// investigate. The [targetless] marker is still accepted (and still skips the
// length floor) so existing templates and tasks keep working.
var (
	goalMinRunes = 40

	goalTargetlessRE = regexp.MustCompile(`\[targetless\]`)

	// goalDomainRE no longer gates goals; ask_operator.go (goalTargets) still uses
	// it to read the bare host names a goal mentions.
	goalDomainRE = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(/\S*)?\b`)
)

// goalGateCheck returns a descriptive error when the goal is too short to
// investigate. Order: explicit marker, length floor (in characters, so accented
// Spanish text is not penalized).
func goalGateCheck(goal string) error {
	g := strings.TrimSpace(goal)
	if goalTargetlessRE.MatchString(g) {
		return nil
	}
	if utf8.RuneCountInString(g) < goalMinRunes {
		return errors.New("goal is too short to investigate (min 40 characters): describe the incident — what happened, and the affected host, account or case if known")
	}
	return nil
}
