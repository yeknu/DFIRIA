package server

import (
	"log"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// startupNoiseProfile is the noise profile to apply at startup. DFIRIA removes
// the low-and-slow noise profiles (they exist to stay under a target's
// detection thresholds): it is always "off", whatever the stored noise_profile
// setting or ARTEX_NOISE_PROFILE say (off is upstream's strict passthrough).
func startupNoiseProfile(pg *db.DB) egress.Profile {
	if v, ok, err := pg.GetSetting(settingNoiseProfile); err == nil && ok && v != "off" {
		log.Printf("[egress] stored %s=%q ignored: noise profiles are removed in DFIRIA", settingNoiseProfile, v)
	}
	if env := egress.ProfileFromEnv(); env.Name != "" && env.Name != "off" {
		log.Printf("[egress] ARTEX_NOISE_PROFILE=%q ignored: noise profiles are removed in DFIRIA", env.Name)
	}
	off, _ := egress.ProfileByName("off")
	return off
}

// noiseStatus returns the current noise profile and the per-host counters of
// its governor, read without starting a new minute.
func (s *Server) noiseStatus(w http.ResponseWriter, r *http.Request) {
	g := egress.Current()
	writeJSON(w, 200, map[string]any{"profile": g.Profile().Name, "hosts": g.Snapshot()})
}
