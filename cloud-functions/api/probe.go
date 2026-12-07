package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/fenfenxu/pq-tls-checker/cloud-functions/pkg/probe"
	"github.com/fenfenxu/pq-tls-checker/cloud-functions/pkg/safehost"
)

type probeRequest struct {
	Host  string   `json:"host"`
	Hosts []string `json:"hosts"`
}

func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":"method not allowed"}`))
		return
	}

	var hosts []string
	if r.Method == http.MethodGet {
		q := r.URL.Query().Get("host")
		if q == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"missing host"}`))
			return
		}
		hosts = []string{q}
	} else {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"read body"}`))
			return
		}
		var req probeRequest
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid json"}`))
			return
		}
		if req.Host != "" {
			hosts = append(hosts, req.Host)
		}
		hosts = append(hosts, req.Hosts...)
	}

	if len(hosts) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"no hosts"}`))
		return
	}
	if len(hosts) > 30 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"too many hosts (max 30)"}`))
		return
	}

	out := make([]probe.Result, 0, len(hosts))
	for _, h := range hosts {
		h = probe.NormalizeHost(h)
		if err := safehost.ValidatePublicHostname(h); err != nil {
			out = append(out, probe.Result{
				Host:      h,
				CheckedAt: probe.FormatCheckedAt(time.Now()),
				Method:    "go crypto/tls exclusive CurvePreferences",
				Error:     err.Error(),
				Note:      "rejected before dial",
			})
			continue
		}
		out = append(out, probe.ProbeHost(h))
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"results": out,
		"ua":      probe.UserAgent,
	})
}
