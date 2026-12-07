package handler

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const UserAgent = "pq-tls-checker/1.0 (+https://pqtls.ganhai.cloud; research scanner)"

// Result is one host's probe outcome.
type Result struct {
	Host                     string `json:"host"`
	SupportX25519MLKEM768    bool   `json:"support_x25519_mlkem768"`
	SupportSecP256r1MLKEM768 bool   `json:"support_secp256r1_mlkem768"`
	TLSVersion               string `json:"tls_version"`
	CertPublicKey            string `json:"cert_public_key"`
	CheckedAt                string `json:"checked_at"`
	Method                   string `json:"method"`
	Error                    string `json:"error,omitempty"`
	Note                     string `json:"note,omitempty"`
	RemoteAddr               string `json:"remote_addr,omitempty"`
}

func FormatCheckedAt(t time.Time) string {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		return t.UTC().Format(time.RFC3339)
	}
	return t.In(loc).Format(time.RFC3339)
}

func shanghaiNow() time.Time {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		return time.Now().UTC()
	}
	return time.Now().In(loc)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func certPublicKeyDesc(cert *x509.Certificate) string {
	if cert == nil {
		return "unknown"
	}
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		name := pub.Curve.Params().Name
		switch name {
		case "P-256", "prime256v1":
			return "ECDSA P-256"
		case "P-384":
			return "ECDSA P-384"
		case "P-521":
			return "ECDSA P-521"
		default:
			return fmt.Sprintf("ECDSA %s", name)
		}
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", pub.N.BitLen())
	default:
		return fmt.Sprintf("%T", pub)
	}
}

func NormalizeHost(raw string) string {
	host := strings.TrimSpace(strings.ToLower(raw))
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if i := strings.IndexByte(host, '?'); i >= 0 {
		host = host[:i]
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return host
}

func dialGroup(host string, group tls.CurveID, timeout time.Duration) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	cfg := &tls.Config{
		ServerName:       host,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{group},
		NextProtos:       []string{"http/1.1"},
	}
	return tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, "443"), cfg)
}

func dialFlexible(host string, timeout time.Duration) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	cfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
		NextProtos: []string{"http/1.1"},
	}
	return tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, "443"), cfg)
}

func appendNote(res *Result, s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	if res.Note == "" {
		res.Note = s
		return
	}
	res.Note = res.Note + "; " + s
}

// ProbeHost checks PQ hybrid groups (exclusive offer) and leaf certificate public key.
// Support is true only when TLS 1.3 negotiates exactly that CurveID.
func ProbeHost(host string) Result {
	host = NormalizeHost(host)
	now := shanghaiNow()
	res := Result{
		Host:      host,
		CheckedAt: FormatCheckedAt(now),
		Method:    "go crypto/tls exclusive CurvePreferences",
	}
	timeout := 12 * time.Second

	if conn, err := dialFlexible(host, timeout); err != nil {
		res.Error = err.Error()
		appendNote(&res, "flexible dial failed")
	} else {
		st := conn.ConnectionState()
		res.TLSVersion = tlsVersionName(st.Version)
		if len(st.PeerCertificates) > 0 {
			res.CertPublicKey = certPublicKeyDesc(st.PeerCertificates[0])
		}
		res.RemoteAddr = conn.RemoteAddr().String()
		_ = conn.Close()
	}

	if conn, err := dialGroup(host, tls.X25519MLKEM768, timeout); err != nil {
		res.SupportX25519MLKEM768 = false
	} else {
		st := conn.ConnectionState()
		_ = conn.Close()
		if st.Version == tls.VersionTLS13 && st.CurveID == tls.X25519MLKEM768 {
			res.SupportX25519MLKEM768 = true
			if res.TLSVersion == "" {
				res.TLSVersion = tlsVersionName(st.Version)
			}
			if res.CertPublicKey == "" && len(st.PeerCertificates) > 0 {
				res.CertPublicKey = certPublicKeyDesc(st.PeerCertificates[0])
			}
		} else {
			res.SupportX25519MLKEM768 = false
			appendNote(&res, fmt.Sprintf("X25519MLKEM768 exclusive dial negotiated %s curve=0x%x (not counted as support)",
				tlsVersionName(st.Version), uint16(st.CurveID)))
		}
	}

	if conn, err := dialGroup(host, tls.SecP256r1MLKEM768, timeout); err != nil {
		res.SupportSecP256r1MLKEM768 = false
	} else {
		st := conn.ConnectionState()
		_ = conn.Close()
		if st.Version == tls.VersionTLS13 && st.CurveID == tls.SecP256r1MLKEM768 {
			res.SupportSecP256r1MLKEM768 = true
		} else {
			res.SupportSecP256r1MLKEM768 = false
		}
	}

	if res.CertPublicKey != "" {
		res.Error = ""
	}
	return res
}

var hostRe = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidatePublicHostname checks format and resolves to non-private addresses.
func ValidatePublicHostname(host string) error {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return fmt.Errorf("empty host")
	}
	if len(host) > 253 {
		return fmt.Errorf("host too long")
	}
	if strings.Contains(host, ":") || strings.Contains(host, "/") {
		return fmt.Errorf("host must not include port or path")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isPublicIP(ip) {
			return fmt.Errorf("IP is not a public unicast address")
		}
		return nil
	}
	if !hostRe.MatchString(host) {
		return fmt.Errorf("invalid hostname")
	}
	if strings.HasSuffix(host, ".localhost") || host == "localhost" {
		return fmt.Errorf("localhost not allowed")
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("DNS lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no DNS records")
	}
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return fmt.Errorf("resolves to non-public address %s", ip.String())
		}
	}
	return nil
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
		// 198.18.0.0/15 used by benchmarking and some local transparent proxies (e.g. Clash fake-ip)
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return false
		}
		if v4[0] == 0 {
			return false
		}
	}
	if ip.To4() == nil && len(ip) == net.IPv6len {
		if (ip[0] & 0xfe) == 0xfc {
			return false
		}
	}
	return true
}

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

	out := make([]Result, 0, len(hosts))
	for _, h := range hosts {
		h = NormalizeHost(h)
		if err := ValidatePublicHostname(h); err != nil {
			out = append(out, Result{
				Host:      h,
				CheckedAt: FormatCheckedAt(time.Now()),
				Method:    "go crypto/tls exclusive CurvePreferences",
				Error:     err.Error(),
				Note:      "rejected before dial",
			})
			continue
		}
		out = append(out, ProbeHost(h))
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"results": out,
		"ua":      UserAgent,
	})
}
