// Package access defines DFIRIA's access templates: the kinds of connection to
// a client's infrastructure an operator can register (Microsoft 365 today;
// SSH, WinRM and MCP later). A template says which fields an access has, which
// of them are secret, how they are validated and how a connection is tested.
// The values live in db.client_accesses; secret fields are sealed at rest and
// never returned by the API or shown to the agents.
package access

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/m365"
)

// Field is one input of a template.
type Field struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Kind     string `json:"kind"` // text | textarea | secret
	Required bool   `json:"required"`
	Help     string `json:"help,omitempty"`
}

// Template describes a kind of access.
type Template struct {
	Type        string  `json:"type"`
	Label       string  `json:"label"`
	Description string  `json:"description"`
	Fields      []Field `json:"fields"`
	// AgentHint tells the agents what the access is for and which tools use it.
	AgentHint string `json:"agent_hint"`

	validate func(cfg, secret map[string]string) error
	test     func(ctx context.Context, cfg, secret map[string]string) error
}

var registry = map[string]*Template{}

func register(t *Template) { registry[t.Type] = t }

// Get returns a template by type.
func Get(typ string) (*Template, bool) {
	t, ok := registry[typ]
	return t, ok
}

// All lists the templates by label.
func All() []*Template {
	out := make([]*Template, 0, len(registry))
	for _, t := range registry {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// Split separates submitted values into config (non-secret) and secret
// fields, dropping keys the template does not define.
func (t *Template) Split(values map[string]string) (cfg, secret map[string]string) {
	cfg, secret = map[string]string{}, map[string]string{}
	for _, f := range t.Fields {
		v, ok := values[f.Key]
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if f.Kind == "secret" {
			secret[f.Key] = v
		} else {
			cfg[f.Key] = v
		}
	}
	return cfg, secret
}

// Validate checks a complete access: required fields present, then the
// template's own checks. secret holds the effective secret (stored values
// merged with the submitted ones).
func (t *Template) Validate(cfg, secret map[string]string) error {
	for _, f := range t.Fields {
		v := cfg[f.Key]
		if f.Kind == "secret" {
			v = secret[f.Key]
		}
		if f.Required && strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s is required", f.Label)
		}
	}
	if t.validate != nil {
		return t.validate(cfg, secret)
	}
	return nil
}

// Test opens a connection with the access, without collecting anything.
func (t *Template) Test(ctx context.Context, cfg, secret map[string]string) error {
	if t.test == nil {
		return errors.New("this access type has no connection test")
	}
	return t.test(ctx, cfg, secret)
}

// M365Options are applied to the Microsoft 365 clients the templates build
// (tests point them at a fake Graph).
var M365Options []m365.Option

// M365Signer builds the Microsoft 365 signer of an access.
func M365Signer(cfg, secret map[string]string) (*m365.Signer, error) {
	return m365.SignerFromAccess(cfg, secret)
}

func init() {
	register(&Template{
		Type:  "m365",
		Label: "Microsoft 365",
		Description: "Read-only collection of Microsoft 365 logs (Purview audit, Entra sign-ins and directory audits, inbox rules, " +
			"message trace, Defender/Purview alerts) through an app registration in the client's tenant, authenticated with a " +
			"certificate. No permission that reads mail or file content is used. Set-up: docs/dfiria/m365-connector.md.",
		Fields: []Field{
			{Key: "tenant_id", Label: "Directory (tenant) ID", Kind: "text", Required: true},
			{Key: "client_id", Label: "Application (client) ID", Kind: "text", Required: true},
			{Key: "certificate", Label: "Certificate (PEM)", Kind: "textarea", Required: true,
				Help: "Public certificate uploaded to the app registration."},
			{Key: "private_key", Label: "Private key (PEM, unencrypted)", Kind: "secret", Required: true,
				Help: "Stored encrypted and never shown again."},
		},
		AgentHint: "Microsoft 365 tenant of the client: use m365_collect with this access_id (only inside the task's recorded authorization), then m365_collection_status.",
		validate: func(cfg, secret map[string]string) error {
			_, err := M365Signer(cfg, secret)
			return err
		},
		test: func(ctx context.Context, cfg, secret map[string]string) error {
			s, err := M365Signer(cfg, secret)
			if err != nil {
				return err
			}
			return m365.NewClient(s, M365Options...).Ping(ctx)
		},
	})
}
