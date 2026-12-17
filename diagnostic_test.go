package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestAntigravityReportIsSessionScoped(t *testing.T) {
	raw := "LOCATION_NOT_ELIGIBLE Detected location: DE\nHTTP 429\nStarting language server process with pid 333\n[auth-status] valid=true\n"
	raw += "User location is not supported for the API use. HTTP 400\n"
	raw += "Your location is not eligible for this service at this time. Detected location: RU. token=fake-credential\n"
	raw += "RESOURCE_EXHAUSTED HTTP 429\nTLS handshake timeout\n"
	s, err := readLogTail(strings.NewReader(raw), int64(len(raw)))
	if err != nil || s.Auth != "valid" || s.Country != "RU" || s.Regional != 2 || s.RateLimited != 1 || s.NetworkErrors != 1 {
		t.Errorf("%+v %v", s, err)
	}
	var report bytes.Buffer
	s.print(&report)
	if strings.Contains(report.String(), "credential") || !strings.Contains(report.String(), "(RU)") {
		t.Error("wrong scope of report")
	}
}

func TestEmptyOrAnonymousLogIsInconclusive(t *testing.T) {
	for _, raw := range []string{"", "HTTP 401\nHTTP 403\n", "unrelated valid=true\n"} {
		s, err := readLogTail(strings.NewReader(raw), int64(len(raw)))
		if err != nil || s.Auth != "unknown" || s.Regional != 0 {
			t.Errorf("%+v %v", s, err)
		}
	}
	if _, err := inspectLog(t.TempDir()); err == nil {
		t.Error("accepted a directory")
	}
}

func TestTailBounds(t *testing.T) {
	data := "LOCATION_NOT_ELIGIBLE\n" + strings.Repeat("x", logTail) + "\n[auth-status] valid=false\n"
	s, err := readLogTail(strings.NewReader(data), int64(len(data)))
	if err != nil || !s.Shortened || s.Auth != "invalid" || s.Regional != 0 {
		t.Errorf("%+v %v", s, err)
	}
}
