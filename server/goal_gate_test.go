package server

import (
	"strings"
	"testing"
)

func TestGoalGateCheck(t *testing.T) {
	good := map[string]string{
		"host name only":     "Ransomware note found on DC01 this morning; determine initial access and scope.",
		"account only":       "Suspicious sign-ins for the account CORP\\jdoe outside business hours since Monday.",
		"case id only":       "Caso INC-2026-0142: posible exfiltración de datos desde el servidor de ficheros.",
		"symptom only":       "Users report that files on the shared drive were renamed with a .locked extension.",
		"url still accepted": "Investigate the web shell suspected on https://intranet.example.com/upload since Friday.",
		"ipv4":               "Outbound beaconing from 10.0.0.5 every 60 seconds detected by the firewall last night.",
		"targetless marker":  "[targetless] " + strings.Repeat("summarize ", 5),
	}
	good["marker short"] = "[targetless] triage"

	bad := map[string]string{
		"too short":       "malware on DC01",
		"short and bare":  "incident",
		"blank":           "   ",
		"short accented":  "Exfiltración en SRV-FS02",
		"padded but tiny": "        DC01 compromised        ",
	}
	for name, g := range good {
		if err := goalGateCheck(g); err != nil {
			t.Errorf("%s: unexpected error: %v", name, err)
		}
	}
	for name, g := range bad {
		if err := goalGateCheck(g); err == nil {
			t.Errorf("%s: expected error, got none", name)
		}
	}
}
