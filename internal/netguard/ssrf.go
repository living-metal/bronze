// Package netguard keeps outbound HTTP requests away from internal and otherwise non-public addresses.
package netguard

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const maxDestinationURLLength = 2048

// ErrSSRFBlocked indicates a destination resolves to an address deliveries must never reach.
var ErrSSRFBlocked = errors.New("destination address blocked by SSRF policy")

// ErrInvalidDestinationURL indicates a destination URL is malformed or uses a forbidden URL feature.
var ErrInvalidDestinationURL = errors.New("invalid destination URL")

// publicIPv6 is the only IPv6 space IANA allocates for global unicast. Everything
// outside it is forbidden, which covers ::, ::1, IPv4-compatible (::/96), NAT64
// (64:ff9b::/96 and 64:ff9b:1::/48), unique local (fc00::/7, including the
// fd00:ec2::254 metadata address), link-local, site-local and multicast.
var publicIPv6 = netip.MustParsePrefix("2000::/3")

var forbiddenPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),        // "this network", unspecified
	netip.MustParsePrefix("10.0.0.0/8"),       // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),    // CGNAT, includes 100.100.100.200 metadata
	netip.MustParsePrefix("127.0.0.0/8"),      // loopback
	netip.MustParsePrefix("168.63.129.16/32"), // Azure platform endpoint, publicly numbered
	netip.MustParsePrefix("169.254.0.0/16"),   // link-local, includes 169.254.169.254 metadata
	netip.MustParsePrefix("172.16.0.0/12"),    // RFC 1918
	netip.MustParsePrefix("192.0.0.0/24"),     // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),     // TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),   // deprecated 6to4 relay anycast
	netip.MustParsePrefix("192.168.0.0/16"),   // RFC 1918
	netip.MustParsePrefix("198.18.0.0/15"),    // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),  // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),   // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),      // multicast
	netip.MustParsePrefix("240.0.0.0/4"),      // reserved, includes broadcast

	netip.MustParsePrefix("2001::/23"),     // IETF protocol assignments, includes Teredo
	netip.MustParsePrefix("2001:db8::/32"), // documentation
	netip.MustParsePrefix("2002::/16"),     // 6to4, embeds IPv4
	netip.MustParsePrefix("3fff::/20"),     // documentation
}

// IsForbiddenIP reports whether addr is anything other than a public global unicast address.
func IsForbiddenIP(addr netip.Addr) bool {
	// Prefix.Contains is always false for zoned addresses, so drop the zone first.
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || (addr.Is6() && !publicIPv6.Contains(addr)) {
		return true
	}
	for _, prefix := range forbiddenPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateDestinationURL parses a route destination and rejects malformed URLs
// (ErrInvalidDestinationURL) and obviously internal hosts (ErrSSRFBlocked). It does not
// resolve DNS: SafeDialControl is the authoritative check at connect time. Errors never
// echo the URL, which may hold credentials.
func ValidateDestinationURL(rawURL string) (*url.URL, error) {
	if len(rawURL) > maxDestinationURLLength {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrInvalidDestinationURL, maxDestinationURLLength)
	}
	if !utf8.ValidString(rawURL) {
		return nil, fmt.Errorf("%w: must be valid UTF-8", ErrInvalidDestinationURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed", ErrInvalidDestinationURL)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("%w: scheme must be https or http", ErrInvalidDestinationURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: must not contain credentials", ErrInvalidDestinationURL)
	}
	// url.Parse drops an empty fragment, so look for the delimiter itself.
	if strings.Contains(rawURL, "#") {
		return nil, fmt.Errorf("%w: must not contain a fragment", ErrInvalidDestinationURL)
	}
	if port := u.Port(); port != "" {
		if n, portErr := strconv.ParseUint(port, 10, 16); portErr != nil || n == 0 {
			return nil, fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidDestinationURL)
		}
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, fmt.Errorf("%w: must include a host", ErrInvalidDestinationURL)
	}
	if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
		if IsForbiddenIP(addr) {
			return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, addr)
		}
		return u, nil
	}
	switch host {
	case "localhost", "metadata.google.internal", "metadata.goog", "instance-data":
		return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, host)
	}
	if strings.HasSuffix(host, ".localhost") {
		return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, host)
	}
	return u, nil
}

// SafeDialControl is a net.Dialer.Control hook that rejects forbidden addresses after
// DNS resolution and before connect, so DNS rebinding cannot bypass the check.
func SafeDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: malformed dial address", ErrSSRFBlocked)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: unresolved dial address", ErrSSRFBlocked)
	}
	if IsForbiddenIP(addr) {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr)
	}
	return nil
}

// NewSafeTransport builds an HTTP transport that validates every resolved address.
// Share one transport per process so connections are pooled.
func NewSafeTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   SafeDialControl,
	}
	return &http.Transport{
		Proxy:                  nil, // a proxy would resolve and dial the destination itself, bypassing Control
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           200,
		MaxIdleConnsPerHost:    100, // Go defaults to 2, which re-dials on nearly every concurrent delivery to one host
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    5 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
}

// NewSafeHTTPClient builds a client that never follows redirects. A nil transport
// selects NewSafeTransport; an injected transport is responsible for its own SSRF checks.
func NewSafeHTTPClient(timeout time.Duration, transport http.RoundTripper) *http.Client {
	if transport == nil {
		transport = NewSafeTransport()
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ReadBoundedSnippet reads at most maxBytes and returns valid UTF-8 without NUL bytes,
// safe for a PostgreSQL text column. On a read error it also returns what arrived before it.
func ReadBoundedSnippet(r io.Reader, maxBytes int64) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes))
	// Drop invalid bytes instead of substituting U+FFFD, which could exceed maxBytes.
	snippet := strings.ToValidUTF8(strings.ReplaceAll(string(raw), "\x00", ""), "")
	if err != nil {
		return snippet, fmt.Errorf("read response snippet: %w", err)
	}
	return snippet, nil
}
