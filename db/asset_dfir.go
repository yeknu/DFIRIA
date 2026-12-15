package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"unicode"
)

// DFIRIA incident assets: hosts and accounts. They complement the web asset
// types (a case may start on a compromised web app) and are keyed so that the
// same machine or identity seen twice merges into one row:
//   - host: lower-case short hostname ("DC01.corp.local" and "dc01" merge);
//     the FQDN, OS and role are kept in extra.
//   - account: lower-case canonical name as written ("CORP\JDoe" and
//     "corp\jdoe" merge). "CORP\jdoe" and "jdoe@corp.local" stay distinct: the
//     NetBIOS/DNS domain mapping is not known here, so merging would be a guess.

// AccountTypes are the accepted values of an account's account_type.
var AccountTypes = []string{"user", "service", "machine", "cloud", "unknown"}

const (
	maxHostnameLen = 253
	maxAccountLen  = 256
	maxShortText   = 200
)

func hasControlOrSpace(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0
}

// NormalizeHostname returns the merge key (short name) and the FQDN, if one
// was given. IP addresses, UNC prefixes and paths are refused or stripped.
func NormalizeHostname(raw string) (short, fqdn string, err error) {
	h := strings.TrimSpace(raw)
	h = strings.TrimPrefix(h, `\\`)
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" {
		return "", "", fmt.Errorf("hostname is required for a host asset")
	}
	if len(h) > maxHostnameLen {
		return "", "", fmt.Errorf("hostname is longer than %d characters", maxHostnameLen)
	}
	if net.ParseIP(h) != nil {
		return "", "", fmt.Errorf("hostname %q is an IP address: put it in the ip field (or register an ip asset) and give the machine name as hostname", raw)
	}
	if hasControlOrSpace(h) || strings.ContainsAny(h, `/\@:*?"<>|`) {
		return "", "", fmt.Errorf("hostname %q contains characters a machine name cannot have", raw)
	}
	short = h
	if i := strings.IndexByte(h, '.'); i >= 0 {
		short, fqdn = h[:i], h
	}
	if short == "" {
		return "", "", fmt.Errorf("hostname %q has no machine name", raw)
	}
	return short, fqdn, nil
}

// NormalizeAccount returns the lower-case merge key of an account name:
// DOMAIN\user, user@domain or a bare user name.
func NormalizeAccount(raw string) (string, error) {
	a := strings.TrimSpace(raw)
	if a == "" {
		return "", fmt.Errorf("account is required for an account asset")
	}
	if len(a) > maxAccountLen {
		return "", fmt.Errorf("account is longer than %d characters", maxAccountLen)
	}
	if strings.IndexFunc(a, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("account %q contains control characters", raw)
	}
	if strings.Count(a, `\`) > 1 || strings.HasPrefix(a, `\`) || strings.HasSuffix(a, `\`) {
		return "", fmt.Errorf("account %q is not DOMAIN\\user, user@domain or a user name", raw)
	}
	return strings.ToLower(a), nil
}

func normalizeAccountType(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" {
		return "", nil
	}
	if !slices.Contains(AccountTypes, t) {
		return "", fmt.Errorf("account_type %q is not one of %s", raw, strings.Join(AccountTypes, ", "))
	}
	return t, nil
}

func shortText(field, v string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) > maxShortText {
		return "", fmt.Errorf("%s is longer than %d characters", field, maxShortText)
	}
	return v, nil
}

// UpsertHostReq registers or merges a host.
type UpsertHostReq struct {
	Hostname  string
	IP        string
	OS        string
	Role      string // e.g. domain controller, file server, workstation
	CompanyID *int64 // explicit owner; otherwise derived from the IP scope
	TaskID    int64
}

// UpsertAccountReq registers or merges an account.
type UpsertAccountReq struct {
	Account     string
	AccountType string // one of AccountTypes
	SID         string
	Privileged  *bool
	Hosts       []string // hostnames where the account was seen; merged
	CompanyID   *int64
	TaskID      int64
}

func taskIDsLiteral(taskID int64) string {
	if taskID > 0 {
		return fmt.Sprintf("{%d}", taskID)
	}
	return "{}"
}

// mergeExtra locks the existing row (if any) and returns its extra merged
// with upd; list keys in unionKeys are unioned instead of replaced.
func mergeExtra(tx *sql.Tx, typ, keyCol, key string, upd map[string]any, unionKeys ...string) (string, error) {
	cur := map[string]any{}
	var raw []byte
	err := tx.QueryRow(`SELECT extra FROM assets WHERE type=$1 AND `+keyCol+`=$2 FOR UPDATE`, typ, key).Scan(&raw)
	if err != nil && err != sql.ErrNoRows {
		return "", err
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cur)
	}
	for k, v := range upd {
		if slices.Contains(unionKeys, k) {
			seen := map[string]bool{}
			var merged []string
			for _, src := range []any{cur[k], v} {
				switch list := src.(type) {
				case []any:
					for _, x := range list {
						if s, ok := x.(string); ok && s != "" && !seen[s] {
							seen[s] = true
							merged = append(merged, s)
						}
					}
				case []string:
					for _, s := range list {
						if s != "" && !seen[s] {
							seen[s] = true
							merged = append(merged, s)
						}
					}
				}
			}
			slices.Sort(merged)
			cur[k] = merged
			continue
		}
		cur[k] = v
	}
	out, err := json.Marshal(cur)
	return string(out), err
}

const dfirCompanyMerge = `
    task_ids   = (SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids))),
    company_id = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id)
    END,
    company_source = CASE
        WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN EXCLUDED.company_source
        ELSE assets.company_source
    END,
    last_seen  = now()`

// UpsertHost inserts or merges a host asset keyed by its short hostname.
func (s *AssetStore) UpsertHost(req UpsertHostReq) (int64, error) {
	short, fqdn, err := NormalizeHostname(req.Hostname)
	if err != nil {
		return 0, err
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return 0, err
	}
	osName, err := shortText("os", req.OS)
	if err != nil {
		return 0, err
	}
	role, err := shortText("role", req.Role)
	if err != nil {
		return 0, err
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertHost(req) })
	}
	companyID, source := req.CompanyID, "explicit"
	if companyID == nil {
		source = "scope"
		if companyID, err = s.resolveCompanyWithICP("", req.IP, ""); err != nil {
			return 0, err
		}
	}
	upd := map[string]any{}
	for k, v := range map[string]string{"fqdn": fqdn, "os": osName, "role": role} {
		if v != "" {
			upd[k] = v
		}
	}
	if req.IP != "" {
		upd["ips"] = []string{req.IP}
	}
	extra, err := mergeExtra(s.tx, "host", "hostname", short, upd, "ips")
	if err != nil {
		return 0, err
	}
	var ipVal, csegVal any
	if req.IP != "" {
		ipVal = req.IP
		if c := calcCSegment(req.IP); c != "" {
			csegVal = c
		}
	}
	var id int64
	err = s.tx.QueryRow(`
INSERT INTO assets(type, hostname, ip, c_segment, extra, company_id, company_source, task_ids)
VALUES ('host', $1, $2, $3::cidr, $4::jsonb, $5, $6, $7::bigint[])
ON CONFLICT (hostname) WHERE type = 'host' DO UPDATE SET
    ip         = COALESCE(EXCLUDED.ip, assets.ip),
    c_segment  = COALESCE(EXCLUDED.c_segment, assets.c_segment),
    extra      = EXCLUDED.extra,`+dfirCompanyMerge+`
RETURNING id`, short, ipVal, csegVal, extra, companyID, source, taskIDsLiteral(req.TaskID)).Scan(&id)
	if err != nil {
		return 0, err
	}
	if req.IP != "" {
		_, _ = s.UpsertIP(UpsertIPReq{IP: req.IP, TaskID: req.TaskID})
	}
	return id, nil
}

// UpsertAccount inserts or merges an account asset keyed by its canonical name.
func (s *AssetStore) UpsertAccount(req UpsertAccountReq) (int64, error) {
	key, err := NormalizeAccount(req.Account)
	if err != nil {
		return 0, err
	}
	accType, err := normalizeAccountType(req.AccountType)
	if err != nil {
		return 0, err
	}
	sid, err := shortText("sid", req.SID)
	if err != nil {
		return 0, err
	}
	var hosts []string
	for _, h := range req.Hosts {
		short, _, herr := NormalizeHostname(h)
		if herr != nil {
			return 0, fmt.Errorf("hosts: %w", herr)
		}
		hosts = append(hosts, short)
	}
	if s.tx == nil {
		return s.withCompanyScopeMutation(func(scoped *AssetStore) (int64, error) { return scoped.UpsertAccount(req) })
	}
	upd := map[string]any{"display_name": strings.TrimSpace(req.Account)}
	if accType != "" {
		upd["account_type"] = accType
	}
	if sid != "" {
		upd["sid"] = sid
	}
	if req.Privileged != nil {
		upd["privileged"] = *req.Privileged
	}
	if len(hosts) > 0 {
		upd["hosts"] = hosts
	}
	extra, err := mergeExtra(s.tx, "account", "account", key, upd, "hosts")
	if err != nil {
		return 0, err
	}
	source := "explicit"
	if req.CompanyID == nil {
		source = "scope"
	}
	var id int64
	err = s.tx.QueryRow(`
INSERT INTO assets(type, account, extra, company_id, company_source, task_ids)
VALUES ('account', $1, $2::jsonb, $3, $4, $5::bigint[])
ON CONFLICT (account) WHERE type = 'account' DO UPDATE SET
    extra      = EXCLUDED.extra,`+dfirCompanyMerge+`
RETURNING id`, key, extra, req.CompanyID, source, taskIDsLiteral(req.TaskID)).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}
