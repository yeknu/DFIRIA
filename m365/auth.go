// Package m365 is DFIRIA's read-only Microsoft 365 collector. It calls
// Microsoft Graph with an Entra ID app registration (client credentials and a
// certificate, never a client secret) and writes the raw records it receives
// to evidence files. It asks for no permission that reads mail or file
// content; see docs/dfiria/m365-connector.md for the permission set.
package m365

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Credentials identify the app registration in the client's tenant.
type Credentials struct {
	TenantID string
	ClientID string
	// CertPEM holds the app's certificate; KeyPEM its RSA private key
	// (PKCS#1 or PKCS#8, unencrypted PEM).
	CertPEM string
	KeyPEM  string
}

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Signer is a parsed, validated credential set.
type Signer struct {
	tenantID   string
	clientID   string
	key        *rsa.PrivateKey
	thumbprint string // base64url SHA-256 of the certificate DER (x5t#S256)
	notAfter   time.Time
}

// ParseCredentials validates the tenant and client IDs, the certificate and the
// private key, and checks that the key belongs to the certificate.
func ParseCredentials(c Credentials) (*Signer, error) {
	tenant := strings.TrimSpace(c.TenantID)
	client := strings.TrimSpace(c.ClientID)
	if !guidRE.MatchString(tenant) {
		return nil, errors.New("tenant ID must be the directory (tenant) GUID")
	}
	if !guidRE.MatchString(client) {
		return nil, errors.New("client ID must be the application (client) GUID")
	}
	cert, err := parseCertificate(c.CertPEM)
	if err != nil {
		return nil, err
	}
	key, err := parseRSAKey(c.KeyPEM)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the private key does not match the certificate")
	}
	sum := sha256.Sum256(cert.Raw)
	return &Signer{
		tenantID:   strings.ToLower(tenant),
		clientID:   strings.ToLower(client),
		key:        key,
		thumbprint: base64.RawURLEncoding.EncodeToString(sum[:]),
		notAfter:   cert.NotAfter,
	}, nil
}

// CertificateInfo describes a certificate without exposing key material.
type CertificateInfo struct {
	Subject   string    `json:"subject"`
	NotAfter  time.Time `json:"not_after"`
	SHA1      string    `json:"sha1_thumbprint"` // what the Entra portal shows
	SHA256B64 string    `json:"x5t_s256"`
}

// DescribeCertificate returns the certificate's subject, expiry and thumbprints.
func DescribeCertificate(certPEM string) (CertificateInfo, error) {
	cert, err := parseCertificate(certPEM)
	if err != nil {
		return CertificateInfo{}, err
	}
	s1 := sha1Hex(cert.Raw)
	s256 := sha256.Sum256(cert.Raw)
	return CertificateInfo{
		Subject:   cert.Subject.String(),
		NotAfter:  cert.NotAfter,
		SHA1:      s1,
		SHA256B64: base64.RawURLEncoding.EncodeToString(s256[:]),
	}, nil
}

func parseCertificate(s string) (*x509.Certificate, error) {
	rest := []byte(strings.TrimSpace(s))
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no PEM CERTIFICATE block found")
		}
		if b.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("certificate: %w", err)
			}
			return cert, nil
		}
	}
}

func parseRSAKey(s string) (*rsa.PrivateKey, error) {
	rest := []byte(strings.TrimSpace(s))
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no PEM private key block found (use an unencrypted RSA key)")
		}
		switch b.Type {
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("private key: %w", err)
			}
			return k, nil
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("private key: %w", err)
			}
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("private key must be RSA")
			}
			return rk, nil
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("encrypted private keys are not supported: export the key without a passphrase")
		}
	}
}

// assertion builds the client_assertion JWT (PS256, x5t#S256) for a token
// request to aud.
func (s *Signer) assertion(aud string, now time.Time) (string, error) {
	header := map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": s.thumbprint}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	claims := map[string]any{
		"aud": aud,
		"iss": s.clientID,
		"sub": s.clientID,
		"jti": hex.EncodeToString(jti),
		"nbf": now.Unix(),
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPSS(rand.Reader, s.key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return "", err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// tokenSource fetches and caches app-only Graph tokens.
type tokenSource struct {
	signer    *Signer
	http      *http.Client
	loginBase string // https://login.microsoftonline.com
	scope     string // https://graph.microsoft.com/.default
	now       func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (ts *tokenSource) get(ctx context.Context) (string, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	now := ts.now()
	if ts.token != "" && now.Before(ts.expires.Add(-2*time.Minute)) {
		return ts.token, nil
	}
	endpoint := ts.loginBase + "/" + url.PathEscape(ts.signer.tenantID) + "/oauth2/v2.0/token"
	jwt, err := ts.signer.assertion(endpoint, now)
	if err != nil {
		return "", err
	}
	form := url.Values{
		"client_id":             {ts.signer.clientID},
		"scope":                 {ts.scope},
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {jwt},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := ts.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		msg := out.Error
		if out.Description != "" {
			msg += ": " + firstLine(out.Description)
		}
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("token request refused: %s", msg)
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 3600
	}
	ts.token = out.AccessToken
	ts.expires = now.Add(time.Duration(out.ExpiresIn) * time.Second)
	return ts.token, nil
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}
