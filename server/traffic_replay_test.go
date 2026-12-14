package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// replayServer wires a Server like ingestServer. With traffic off,
// s.m.Traffic() is nil. With trafficOn but not live, the store is open and the
// proxy is not listening. With live, NewManager opens the store and starts the
// recording proxy on a free loopback port, as in production; the proxy has no
// exported stop, so it keeps listening until the test binary exits.
func replayServer(t *testing.T, trafficOn, live bool) (*Server, func(body string) *httptest.ResponseRecorder) {
	t.Helper()
	skipWithoutDSN(t)
	proxyAddr := ""
	if live {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxyAddr = ln.Addr().String()
		ln.Close()
	}
	m, err := NewManager(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if live {
		if m.traffic == nil {
			t.Fatal("NewManager did not open the traffic store")
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, err := net.Dial("tcp", proxyAddr)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("proxy did not listen on %s: %v", proxyAddr, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	} else if trafficOn {
		if m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0"); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/traffic/replay", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
}

func TestGetTrafficExposesRewriteStats(t *testing.T) {
	// Traffic disabled: rewrite object still present with zero counters.
	sOff := &Server{m: &Manager{}}
	wOff := httptest.NewRecorder()
	sOff.getTraffic(wOff, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
	if wOff.Code != http.StatusOK {
		t.Fatalf("getTraffic(off) status = %d", wOff.Code)
	}
	var bodyOff map[string]any
	if err := json.Unmarshal(wOff.Body.Bytes(), &bodyOff); err != nil {
		t.Fatal(err)
	}
	rwOff, ok := bodyOff["rewrite"].(map[string]any)
	if !ok {
		t.Fatalf("getTraffic(off) missing rewrite object: %s", wOff.Body.String())
	}
	for _, k := range []string{"large_responses", "capacity_refusals", "tombstone_drops", "conversions", "sweeps"} {
		if _, exists := rwOff[k]; !exists {
			t.Fatalf("getTraffic(off) rewrite object missing key %q: %v", k, rwOff)
		}
	}

	// Traffic store open: rewrite counters mirror tr.RewriteStats().
	tr, err := traffic.Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	sOn := &Server{m: &Manager{traffic: tr}}
	wOn := httptest.NewRecorder()
	sOn.getTraffic(wOn, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
	if wOn.Code != http.StatusOK {
		t.Fatalf("getTraffic(on) status = %d", wOn.Code)
	}
	var bodyOn struct {
		Rewrite traffic.RewriteStats `json:"rewrite"`
	}
	if err := json.Unmarshal(wOn.Body.Bytes(), &bodyOn); err != nil {
		t.Fatal(err)
	}
	if bodyOn.Rewrite != tr.RewriteStats() {
		t.Fatalf("getTraffic rewrite = %+v, want %+v", bodyOn.Rewrite, tr.RewriteStats())
	}
}
