package db

import "testing"

func TestOperatorRequestNormalize(t *testing.T) {
	if _, err := (OperatorRequestInput{Kind: "question"}).normalize(); err == nil {
		t.Error("an empty subject is accepted")
	}
	if _, err := (OperatorRequestInput{Kind: "note", Subject: "x"}).normalize(); err == nil {
		t.Error("an unknown kind is accepted")
	}
	q, err := (OperatorRequestInput{Kind: OperatorRequestQuestion, Subject: "  Was DC01 rebooted on purpose?  ", AccessType: "edr", Priority: "urgent", IntentID: -4}).normalize()
	if err != nil {
		t.Fatal(err)
	}
	if q.Subject != "Was DC01 rebooted on purpose?" || q.AccessType != "" || q.Priority != "normal" || q.IntentID != 0 {
		t.Errorf("question not normalized: %+v", q)
	}
	a, err := (OperatorRequestInput{Kind: OperatorRequestAccess, Subject: "DC01", AccessType: "mainframe", Priority: "blocking"}).normalize()
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessType != "other" || a.Priority != "blocking" {
		t.Errorf("access not normalized: %+v", a)
	}
	long := make([]rune, operatorRequestSubjectMax+50)
	for i := range long {
		long[i] = 'ñ'
	}
	c, err := (OperatorRequestInput{Kind: OperatorRequestQuestion, Subject: string(long)}).normalize()
	if err != nil || len([]rune(c.Subject)) != operatorRequestSubjectMax {
		t.Errorf("subject not clipped on a rune boundary: %d runes, err %v", len([]rune(c.Subject)), err)
	}
}

// Two wordings that differ only in case, spacing or punctuation are one request;
// a different kind, access type or subject is another.
func TestOperatorRequestFingerprint(t *testing.T) {
	base := OperatorRequestFingerprint("question", "", "Was DC01 rebooted on purpose at 03:10?")
	if got := OperatorRequestFingerprint("question", "", "was dc01  rebooted on purpose at 03:10"); got != base {
		t.Error("case, spacing and punctuation change the fingerprint")
	}
	for name, other := range map[string]string{
		"kind":        OperatorRequestFingerprint("access", "", "Was DC01 rebooted on purpose at 03:10?"),
		"access type": OperatorRequestFingerprint("question", "edr", "Was DC01 rebooted on purpose at 03:10?"),
		"subject":     OperatorRequestFingerprint("question", "", "Was DC02 rebooted on purpose at 03:10?"),
	} {
		if other == base {
			t.Errorf("a different %s keeps the fingerprint", name)
		}
	}
}

// The board against PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestOperatorRequestsBoardPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("operator board fixture", "ransomware on FS02", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("operator board fixture 2", "other case", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(other.ID)
	})

	q, created, err := d.CreateOperatorRequest(task.ID, OperatorRequestInput{Kind: OperatorRequestQuestion, Subject: "Was FS02 rebooted on purpose at 03:10 UTC?", Detail: "rules out a crash", AskedBy: "worker", IntentID: 7})
	if err != nil || !created || q.Status != OperatorRequestOpen || q.AnsweredAt != nil {
		t.Fatalf("question not recorded open: %+v created=%v err=%v", q, created, err)
	}
	again, created, err := d.CreateOperatorRequest(task.ID, OperatorRequestInput{Kind: OperatorRequestQuestion, Subject: "was fs02 rebooted on purpose at 03:10 utc"})
	if err != nil || created || again.ID != q.ID {
		t.Fatalf("the same question was recorded twice: %+v created=%v err=%v", again, created, err)
	}
	acc, created, err := d.CreateOperatorRequest(task.ID, OperatorRequestInput{Kind: OperatorRequestAccess, Subject: "file server FS02", AccessType: "windows_admin", Priority: "blocking"})
	if err != nil || !created {
		t.Fatalf("access not recorded: %v", err)
	}

	if _, err := d.ResolveOperatorRequest(task.ID, q.ID, OperatorRequestGranted, "yes"); err == nil {
		t.Error("a question was granted")
	}
	if _, err := d.ResolveOperatorRequest(task.ID, acc.ID, OperatorRequestAnswered, "yes"); err == nil {
		t.Error("an access was answered")
	}
	if _, err := d.ResolveOperatorRequest(task.ID, q.ID, OperatorRequestAnswered, "  "); err == nil {
		t.Error("an empty answer was stored")
	}
	if _, err := d.ResolveOperatorRequest(other.ID, q.ID, OperatorRequestAnswered, "yes"); err != ErrOperatorRequestNotFound {
		t.Errorf("another task resolved the request: %v", err)
	}
	done, err := d.ResolveOperatorRequest(task.ID, q.ID, OperatorRequestAnswered, "Yes, planned patching window.")
	if err != nil || done.Status != OperatorRequestAnswered || done.Answer != "Yes, planned patching window." || done.AnsweredAt == nil {
		t.Fatalf("answer not stored: %+v err=%v", done, err)
	}
	// An answered question asked again comes back with its answer.
	back, created, err := d.CreateOperatorRequest(task.ID, OperatorRequestInput{Kind: OperatorRequestQuestion, Subject: "Was FS02 rebooted on purpose at 03:10 UTC?"})
	if err != nil || created || back.Answer != done.Answer {
		t.Fatalf("answered question not returned: %+v created=%v err=%v", back, created, err)
	}
	if denied, err := d.ResolveOperatorRequest(task.ID, acc.ID, OperatorRequestDenied, ""); err != nil || denied.Status != OperatorRequestDenied {
		t.Fatalf("access not denied without a note: %v", err)
	}
	if reopened, err := d.ResolveOperatorRequest(task.ID, acc.ID, OperatorRequestOpen, "ignored"); err != nil || reopened.Status != OperatorRequestOpen || reopened.Answer != "" || reopened.AnsweredAt != nil {
		t.Fatalf("access not reopened clean: %+v err=%v", reopened, err)
	}

	open, err := d.OperatorRequests(task.ID, OperatorRequestOpen)
	if err != nil || len(open) != 1 || open[0].ID != acc.ID {
		t.Fatalf("open filter: %+v err=%v", open, err)
	}
	all, err := d.OperatorRequests(task.ID, "")
	if err != nil || len(all) != 2 || all[0].ID != q.ID {
		t.Fatalf("list: %+v err=%v", all, err)
	}
	if list, _ := d.OperatorRequests(other.ID, ""); len(list) != 0 {
		t.Errorf("the other task sees %d requests", len(list))
	}

	if err := d.DeleteOperatorRequest(other.ID, acc.ID); err != ErrOperatorRequestNotFound {
		t.Errorf("another task deleted the request: %v", err)
	}
	if err := d.DeleteOperatorRequest(task.ID, acc.ID); err != nil {
		t.Fatal(err)
	}

	// The cap counts open requests only.
	for i := 0; i < MaxOpenOperatorRequests; i++ {
		if _, _, err := d.CreateOperatorRequest(other.ID, OperatorRequestInput{Kind: OperatorRequestQuestion, Subject: "question number " + string(rune('a'+i%26)) + string(rune('a'+i/26))}); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, _, err := d.CreateOperatorRequest(other.ID, OperatorRequestInput{Kind: OperatorRequestQuestion, Subject: "one too many"}); err != ErrOperatorRequestsFull {
		t.Errorf("the cap did not hold: %v", err)
	}
}
