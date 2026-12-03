package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// OperatorRequest is one thing an investigation needs from the human operator
// (DFIRIA): an access (kind=access) or a context question (kind=question). The
// requests of a task form one board the operator answers when they can; recording
// one never pauses a run.
//
// Subject and Detail are written by an agent, possibly after it read content the
// incident's attacker controls, so they are data for whoever reads them. Answer is
// written by the operator.
type OperatorRequest struct {
	ID         int64      `json:"id"`
	TaskID     int64      `json:"task_id"`
	Kind       string     `json:"kind"` // "access" | "question"
	Subject    string     `json:"subject"`
	Detail     string     `json:"detail,omitempty"`
	AccessType string     `json:"access_type,omitempty"`
	Priority   string     `json:"priority"` // "blocking" | "high" | "normal"
	Status     string     `json:"status"`   // "open" | "answered" | "granted" | "denied" | "dismissed"
	Answer     string     `json:"answer,omitempty"`
	AskedBy    string     `json:"asked_by,omitempty"`
	IntentID   int64      `json:"intent_id,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

const (
	OperatorRequestAccess   = "access"
	OperatorRequestQuestion = "question"

	OperatorRequestOpen      = "open"
	OperatorRequestAnswered  = "answered"
	OperatorRequestGranted   = "granted"
	OperatorRequestDenied    = "denied"
	OperatorRequestDismissed = "dismissed"

	// MaxOpenOperatorRequests bounds the open requests of one task, so a run that
	// loops cannot bury the operator's board.
	MaxOpenOperatorRequests = 60

	operatorRequestSubjectMax = 500
	operatorRequestDetailMax  = 2000
	operatorRequestAnswerMax  = 8000
)

// OperatorAccessTypes are the access kinds an agent can ask for. "other" covers
// what the list does not name; the subject then says what it is.
var OperatorAccessTypes = []string{
	"windows_admin", "linux_ssh", "edr", "siem", "identity_provider", "email_collaboration",
	"cloud", "network_device", "backup", "log_export", "forensic_image", "other",
}

var (
	ErrOperatorRequestInvalid  = errors.New("operator request needs a kind (access or question) and a subject")
	ErrOperatorRequestNotFound = errors.New("operator request not found")
	ErrOperatorRequestsFull    = fmt.Errorf("this task already has %d open operator requests; work with the answers you have, or wait for the operator, before recording more", MaxOpenOperatorRequests)
)

// OperatorRequestInput is one request to record.
type OperatorRequestInput struct {
	Kind       string
	Subject    string
	Detail     string
	AccessType string
	Priority   string
	AskedBy    string
	IntentID   int64
}

func (in OperatorRequestInput) normalize() (OperatorRequestInput, error) {
	in.Kind = strings.TrimSpace(in.Kind)
	in.Subject = clipRunes(strings.TrimSpace(in.Subject), operatorRequestSubjectMax)
	in.Detail = clipRunes(strings.TrimSpace(in.Detail), operatorRequestDetailMax)
	in.AccessType = strings.TrimSpace(in.AccessType)
	in.AskedBy = strings.TrimSpace(in.AskedBy)
	if (in.Kind != OperatorRequestAccess && in.Kind != OperatorRequestQuestion) || in.Subject == "" {
		return in, ErrOperatorRequestInvalid
	}
	switch in.Priority {
	case "blocking", "high":
	default:
		in.Priority = "normal"
	}
	if in.Kind == OperatorRequestQuestion {
		in.AccessType = ""
	} else if !knownOperatorAccessType(in.AccessType) {
		in.AccessType = "other"
	}
	if in.IntentID < 0 {
		in.IntentID = 0
	}
	return in, nil
}

func knownOperatorAccessType(s string) bool {
	for _, t := range OperatorAccessTypes {
		if t == s {
			return true
		}
	}
	return false
}

func clipRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// OperatorRequestFingerprint identifies a request inside its task: the kind, the
// access type and the subject reduced to its letters and digits in lower case.
// Two wordings that differ only in case, spacing or punctuation are one request.
func OperatorRequestFingerprint(kind, accessType, subject string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(subject) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	sum := sha256.Sum256([]byte(kind + "\x00" + accessType + "\x00" + b.String()))
	return hex.EncodeToString(sum[:16])
}

const operatorRequestCols = `id, task_id, kind, subject, detail, access_type, priority, status, answer, asked_by, intent_id, created_at, answered_at, updated_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanOperatorRequest(r rowScanner) (OperatorRequest, error) {
	var o OperatorRequest
	var answered sql.NullTime
	err := r.Scan(&o.ID, &o.TaskID, &o.Kind, &o.Subject, &o.Detail, &o.AccessType, &o.Priority, &o.Status, &o.Answer, &o.AskedBy, &o.IntentID, &o.CreatedAt, &answered, &o.UpdatedAt)
	if answered.Valid {
		t := answered.Time
		o.AnsweredAt = &t
	}
	return o, err
}

// CreateOperatorRequest records one request. A request the task already holds
// (same fingerprint) is returned as it stands, with created=false, whatever its
// status: an answered question is not asked again.
func (d *DB) CreateOperatorRequest(taskID int64, in OperatorRequestInput) (req OperatorRequest, created bool, err error) {
	in, err = in.normalize()
	if err != nil {
		return OperatorRequest{}, false, err
	}
	fp := OperatorRequestFingerprint(in.Kind, in.AccessType, in.Subject)
	if got, e := scanOperatorRequest(d.QueryRow(`SELECT `+operatorRequestCols+` FROM task_operator_requests WHERE task_id=$1 AND fingerprint=$2`, taskID, fp)); e == nil {
		return got, false, nil
	} else if !errors.Is(e, sql.ErrNoRows) {
		return OperatorRequest{}, false, e
	}
	var open int
	if err = d.QueryRow(`SELECT count(*) FROM task_operator_requests WHERE task_id=$1 AND status='open'`, taskID).Scan(&open); err != nil {
		return OperatorRequest{}, false, err
	}
	if open >= MaxOpenOperatorRequests {
		return OperatorRequest{}, false, ErrOperatorRequestsFull
	}
	req, err = scanOperatorRequest(d.QueryRow(`
		INSERT INTO task_operator_requests (task_id, kind, subject, detail, access_type, priority, asked_by, intent_id, fingerprint)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (task_id, fingerprint) DO NOTHING
		RETURNING `+operatorRequestCols,
		taskID, in.Kind, in.Subject, in.Detail, in.AccessType, in.Priority, in.AskedBy, in.IntentID, fp))
	if errors.Is(err, sql.ErrNoRows) { // a concurrent run recorded the same request first
		req, err = scanOperatorRequest(d.QueryRow(`SELECT `+operatorRequestCols+` FROM task_operator_requests WHERE task_id=$1 AND fingerprint=$2`, taskID, fp))
		return req, false, err
	}
	return req, err == nil, err
}

// OperatorRequests lists a task's requests, oldest first. status "" lists all.
func (d *DB) OperatorRequests(taskID int64, status string) ([]OperatorRequest, error) {
	q := `SELECT ` + operatorRequestCols + ` FROM task_operator_requests WHERE task_id=$1`
	args := []any{taskID}
	if status = strings.TrimSpace(status); status != "" {
		q += ` AND status=$2`
		args = append(args, status)
	}
	rows, err := d.Query(q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OperatorRequest
	for rows.Next() {
		o, err := scanOperatorRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ResolveOperatorRequest stores the operator's decision on one request. status
// must fit the kind: a question is answered, an access is granted or denied, and
// either can be dismissed or reopened. An answer is required except to dismiss
// or reopen. taskID scopes the update so a stale request cannot cross tasks.
func (d *DB) ResolveOperatorRequest(taskID, id int64, status, answer string) (OperatorRequest, error) {
	status = strings.TrimSpace(status)
	answer = clipRunes(strings.TrimSpace(answer), operatorRequestAnswerMax)
	cur, err := scanOperatorRequest(d.QueryRow(`SELECT `+operatorRequestCols+` FROM task_operator_requests WHERE id=$1 AND task_id=$2`, id, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return OperatorRequest{}, ErrOperatorRequestNotFound
	}
	if err != nil {
		return OperatorRequest{}, err
	}
	switch status {
	case OperatorRequestDismissed, OperatorRequestOpen:
	case OperatorRequestAnswered:
		if cur.Kind != OperatorRequestQuestion {
			return OperatorRequest{}, errors.New("an access request is granted or denied, not answered")
		}
	case OperatorRequestGranted, OperatorRequestDenied:
		if cur.Kind != OperatorRequestAccess {
			return OperatorRequest{}, errors.New("a question is answered, not granted or denied")
		}
	default:
		return OperatorRequest{}, errors.New("status must be answered, granted, denied, dismissed or open")
	}
	if answer == "" && (status == OperatorRequestAnswered || status == OperatorRequestGranted) {
		return OperatorRequest{}, errors.New("an answer is required")
	}
	if status == OperatorRequestOpen {
		return scanOperatorRequest(d.QueryRow(`UPDATE task_operator_requests SET status='open', answer='', answered_at=NULL, updated_at=now() WHERE id=$1 AND task_id=$2 RETURNING `+operatorRequestCols, id, taskID))
	}
	return scanOperatorRequest(d.QueryRow(`UPDATE task_operator_requests SET status=$3, answer=$4, answered_at=now(), updated_at=now() WHERE id=$1 AND task_id=$2 RETURNING `+operatorRequestCols, id, taskID, status, answer))
}

// DeleteOperatorRequest removes one request; taskID scopes the delete.
func (d *DB) DeleteOperatorRequest(taskID, id int64) error {
	tag, err := d.Exec(`DELETE FROM task_operator_requests WHERE id=$1 AND task_id=$2`, id, taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return ErrOperatorRequestNotFound
	}
	return nil
}

// Thin wrappers on ExplorationStore, as for the task credentials: the ToolSet
// already holds the task's exploration store.

func (s *ExplorationStore) CreateOperatorRequest(taskID int64, in OperatorRequestInput) (OperatorRequest, bool, error) {
	return s.db.CreateOperatorRequest(taskID, in)
}

func (s *ExplorationStore) OperatorRequests(taskID int64, status string) ([]OperatorRequest, error) {
	return s.db.OperatorRequests(taskID, status)
}
