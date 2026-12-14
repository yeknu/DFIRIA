package server

import "net/http"

// DFIRIA removes ARTEX's traffic manipulation: capture-proxy rewrite rules,
// constrained Go tamper hooks and request replay. They exist to alter or resend
// traffic towards a target, which has no place in a defensive investigation
// tool. The capture proxy keeps recording (an audit of what the agents
// themselves sent); it no longer changes anything.
//
// The library code (traffic/rewrite, traffic/hookvm) and its unit tests stay
// so the fork keeps merging cleanly with upstream; what is cut is the wiring:
// the HTTP endpoints answer 410 Gone and the proxy never loads rules or hooks,
// whatever the database or ARTEX_TAMPER_HOOKS_ENABLED say.
const trafficManipulationRemoved = true

// trafficManipulationRemovedMsg is the body of every removed endpoint.
const trafficManipulationRemovedMsg = "not available in DFIRIA: traffic manipulation (rewrite rules, tamper hooks, replay) is removed"

// trafficManipulationGone answers a removed traffic-manipulation endpoint.
func (s *Server) trafficManipulationGone(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusGone, trafficManipulationRemovedMsg)
}
