package db

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNormalizeHostname(t *testing.T) {
	cases := []struct {
		in, short, fqdn string
		wantErr         string
	}{
		{"DC01", "dc01", "", ""},
		{"  DC01.Corp.Local. ", "dc01", "dc01.corp.local", ""},
		{`\\FS02`, "fs02", "", ""},
		{"", "", "", "required"},
		{"10.0.0.5", "", "", "is an IP address"},
		{"bad host", "", "", "cannot have"},
		{`corp\dc01`, "", "", "cannot have"},
		{".corp.local", "", "", "no machine name"},
		{strings.Repeat("a", 254), "", "", "longer than"},
	}
	for _, c := range cases {
		short, fqdn, err := NormalizeHostname(c.in)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("NormalizeHostname(%q): want error %q, got %v", c.in, c.wantErr, err)
			}
			continue
		}
		if err != nil || short != c.short || fqdn != c.fqdn {
			t.Errorf("NormalizeHostname(%q) = %q, %q, %v; want %q, %q", c.in, short, fqdn, err, c.short, c.fqdn)
		}
	}
}

func TestNormalizeAccount(t *testing.T) {
	ok := map[string]string{
		`CORP\JDoe`:           `corp\jdoe`,
		" jdoe@Corp.Local ":   "jdoe@corp.local",
		"svc_backup":          "svc_backup",
		`NT AUTHORITY\SYSTEM`: `nt authority\system`,
	}
	for in, want := range ok {
		if got, err := NormalizeAccount(in); err != nil || got != want {
			t.Errorf("NormalizeAccount(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", `\jdoe`, `corp\`, `a\b\c`, "jdoe\x00"} {
		if _, err := NormalizeAccount(bad); err == nil {
			t.Errorf("NormalizeAccount(%q): want error", bad)
		}
	}
}

func dfirSuffix() string { return fmt.Sprintf("%d", time.Now().UnixNano()) }

func extraOf(t *testing.T, d *DB, id int64) map[string]any {
	t.Helper()
	var raw []byte
	if err := d.QueryRow(`SELECT extra FROM assets WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func TestUpsertHostMerges(t *testing.T) {
	d, as, _ := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })
	name := "dfirhost" + dfirSuffix()
	ip := "198.51.100.77"
	t.Cleanup(func() {
		d.Exec(`DELETE FROM assets WHERE (type='host' AND hostname=$1) OR (type='ip' AND ip=$2)`, name, ip)
	})

	id1, err := as.UpsertHost(UpsertHostReq{Hostname: strings.ToUpper(name), OS: "Windows Server 2019"})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := as.UpsertHost(UpsertHostReq{Hostname: name + ".corp.local", IP: ip, Role: "domain controller"})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("same host must merge: %d vs %d", id1, id2)
	}
	x := extraOf(t, d, id1)
	if x["os"] != "Windows Server 2019" || x["role"] != "domain controller" || x["fqdn"] != name+".corp.local" {
		t.Fatalf("extra not merged: %v", x)
	}
	if ips, _ := x["ips"].([]any); len(ips) != 1 || ips[0] != ip {
		t.Fatalf("ips not recorded: %v", x["ips"])
	}
	var gotIP string
	if err := d.QueryRow(`SELECT COALESCE(ip,'') FROM assets WHERE id=$1`, id1).Scan(&gotIP); err != nil || gotIP != ip {
		t.Fatalf("ip column = %q, %v", gotIP, err)
	}
	var ipAssets int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='ip' AND ip=$1`, ip).Scan(&ipAssets); err != nil || ipAssets != 1 {
		t.Fatalf("host ip must also be registered as an ip asset: %d %v", ipAssets, err)
	}
	if _, err := as.UpsertHost(UpsertHostReq{Hostname: "10.1.2.3"}); err == nil {
		t.Fatal("an IP as hostname must be refused")
	}
	if _, err := as.UpsertHost(UpsertHostReq{Hostname: name, IP: "not-an-ip"}); err == nil {
		t.Fatal("an invalid ip must be refused")
	}
}

func TestUpsertAccountMerges(t *testing.T) {
	d, as, _ := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })
	user := "jdoe" + dfirSuffix()
	t.Cleanup(func() { d.Exec(`DELETE FROM assets WHERE type='account' AND account LIKE $1`, "%"+user+"%") })

	yes := true
	id1, err := as.UpsertAccount(UpsertAccountReq{Account: `CORP\` + strings.ToUpper(user), AccountType: "user", Hosts: []string{"WS01"}})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := as.UpsertAccount(UpsertAccountReq{Account: `corp\` + user, SID: "S-1-5-21-1-2-3-1104", Privileged: &yes, Hosts: []string{"dc01.corp.local", "ws01"}})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("same account must merge: %d vs %d", id1, id2)
	}
	x := extraOf(t, d, id1)
	hosts, _ := x["hosts"].([]any)
	got := []string{}
	for _, h := range hosts {
		got = append(got, h.(string))
	}
	if !slices.Equal(got, []string{"dc01", "ws01"}) {
		t.Fatalf("hosts must be unioned by short name: %v", got)
	}
	if x["account_type"] != "user" || x["sid"] != "S-1-5-21-1-2-3-1104" || x["privileged"] != true {
		t.Fatalf("extra not merged: %v", x)
	}
	// A UPN is a different spelling the store cannot map to the NetBIOS form.
	id3, err := as.UpsertAccount(UpsertAccountReq{Account: user + "@corp.local"})
	if err != nil || id3 == id1 {
		t.Fatalf("UPN must stay a distinct account: id=%d err=%v", id3, err)
	}
	if _, err := as.UpsertAccount(UpsertAccountReq{Account: user, AccountType: "admin"}); err == nil {
		t.Fatal("an unknown account_type must be refused")
	}
	if _, err := as.UpsertAccount(UpsertAccountReq{Account: "   "}); err == nil {
		t.Fatal("an empty account must be refused")
	}
}

// The identity check constraint refuses rows that bypass the store.
func TestHostAccountIdentityConstraint(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })
	if _, err := d.Exec(`INSERT INTO assets(type) VALUES ('host')`); err == nil {
		d.Exec(`DELETE FROM assets WHERE type='host' AND hostname IS NULL`)
		t.Fatal("a host without hostname must be refused by the schema")
	}
	if _, err := d.Exec(`INSERT INTO assets(type, account) VALUES ('account', '')`); err == nil {
		d.Exec(`DELETE FROM assets WHERE type='account' AND account=''`)
		t.Fatal("an account with an empty name must be refused by the schema")
	}
}

// An ARTEX database (old type CHECK, no hostname/account columns' constraint)
// is upgraded by the idempotent schema on the next start.
func TestSchemaUpgradesArtexAssetTypes(t *testing.T) {
	d, as, _ := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })
	var n int
	if err := d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type IN ('host','account')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n > 0 {
		var names []string
		rows, _ := d.Query(`SELECT type || ':' || COALESCE(hostname,account,'') FROM assets WHERE type IN ('host','account')`)
		for rows != nil && rows.Next() {
			var s string
			_ = rows.Scan(&s)
			names = append(names, s)
		}
		t.Skipf("database already holds host/account rows %v; cannot restore the ARTEX constraint", names)
	}
	for _, q := range []string{
		`ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_dfiria_identity_check`,
		`ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_type_check`,
		`ALTER TABLE assets ADD CONSTRAINT assets_type_check CHECK (type IN ('root_domain','ip','subdomain','app','service','endpoint'))`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO assets(type, hostname) VALUES ('host','artexcheck')`); err == nil {
		t.Fatal("the ARTEX constraint should refuse a host row")
	}
	if err := applySchemaWithRetry(t.Context(), d, func(time.Duration) {}); err != nil {
		t.Fatalf("schema re-apply: %v", err)
	}
	name := "upgraded" + dfirSuffix()
	t.Cleanup(func() { d.Exec(`DELETE FROM assets WHERE type='host' AND hostname=$1`, name) })
	if _, err := as.UpsertHost(UpsertHostReq{Hostname: name}); err != nil {
		t.Fatalf("host after upgrade: %v", err)
	}
}
