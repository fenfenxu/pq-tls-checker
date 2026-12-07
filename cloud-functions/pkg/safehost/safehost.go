package safehost

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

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
