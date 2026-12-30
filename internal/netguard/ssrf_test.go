package netguard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"
)

var forbiddenIPs = []string{
	"0.0.0.0", "0.1.2.3", "::",
	"127.0.0.1", "127.255.255.254", "::1",
	"10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255",
	"fc00::1", "fdff::1",
	"169.254.0.1", "169.254.169.254", "fe80::1", "fe80::1%en0", "febf::1", "fd00:ec2::254", "100.100.100.200", "168.63.129.16",
	"224.0.0.1", "239.255.255.255", "ff02::1",
	"100.64.0.1", "100.127.255.255",
	"64:ff9b::10.0.0.1", "64:ff9b::8.8.8.8", "64:ff9b:1::127.0.0.1", "64:ff9b:1:ffff::1",
	"255.255.255.255", "240.0.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "198.51.100.1", "203.0.113.1", "198.18.0.1", "198.19.255.255",
	"2001:db8::1", "3fff::1", "fec0::1", "2002:7f00:1::", "2001::1", "2001:0:7f00:1::",
	"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "::ffff:100.64.0.1", "::ffff:0.0.0.0",
	"::127.0.0.1", "2001:db8::1%en0",
}

var publicIPs = []string{
	"93.184.216.34", "1.1.1.1", "::ffff:1.1.1.1",
	"2606:2800:220:1:248:1893:25c8:1946", "2001:4860:4860::8888",
	// Neighbors of forbidden ranges.
	"9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.0",
	"169.253.255.255", "169.255.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0",
	"198.17.255.255", "198.20.0.0", "223.255.255.255", "2001:200::1", "2003::1",
}

func dialAddress(ip string) string {
	return netip.AddrPortFrom(netip.MustParseAddr(ip), 443).String()
}

func TestForbiddenIPs(t *testing.T) {
	t.Parallel()

	if !IsForbiddenIP(netip.Addr{}) {
		t.Error("IsForbiddenIP(zero Addr) = false, want true")
	}
	for _, ip := range forbiddenIPs {
		if !IsForbiddenIP(netip.MustParseAddr(ip)) {
			t.Errorf("IsForbiddenIP(%s) = false, want true", ip)
		}
		if err := SafeDialControl("tcp", dialAddress(ip), nil); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("SafeDialControl(%s) err = %v, want ErrSSRFBlocked", ip, err)
		}
	}
	for _, ip := range publicIPs {
		if IsForbiddenIP(netip.MustParseAddr(ip)) {
			t.Errorf("IsForbiddenIP(%s) = true, want false", ip)
		}
		if err := SafeDialControl("tcp", dialAddress(ip), nil); err != nil {
			t.Errorf("SafeDialControl(%s) err = %v, want nil", ip, err)
		}
	}
	for _, address := range []string{"", "1.1.1.1", "example.com:443", ":443"} {
		if err := SafeDialControl("tcp", address, nil); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("SafeDialControl(%q) err = %v, want ErrSSRFBlocked", address, err)
		}
	}
}

func TestValidateDestinationURL(t *testing.T) {
	t.Parallel()

	const base = "https://example.com/"
	for _, raw := range []string{
		"https://billing.example.com/hooks?team=a",
		"http://example.com:8080/hooks",
		"HTTPS://EXAMPLE.COM",
		"https://1.1.1.1/hooks",
		"https://[2606:2800:220:1:248:1893:25c8:1946]:8443/hooks",
		"https://localhost.example.com/",
		base + strings.Repeat("a", 2048-len(base)),
	} {
		if u, err := ValidateDestinationURL(raw); err != nil || u == nil {
			t.Errorf("ValidateDestinationURL(%.80q) = (%v, %v), want success", raw, u, err)
		}
	}

	for _, raw := range []string{
		"", "example.com", "/hooks", "//example.com/", "https:example.com", "https://", "https://:443/", "https://./",
		"file:///etc/passwd", "gopher://example.com/", "ftp://example.com/",
		"https://user:synthetic_pass@example.com/", "https://user@example.com/", "https://@example.com/",
		"https://example.com/#top", "https://example.com/#",
		"https://example.com:0/", "https://example.com:65536/", "https://example.com:abc/",
		"https://user:synthetic_pass@example.com:abc/",
		"https://example.com/\xff",
		base + strings.Repeat("a", 2049-len(base)),
	} {
		_, err := ValidateDestinationURL(raw)
		if !errors.Is(err, ErrInvalidDestinationURL) {
			t.Errorf("ValidateDestinationURL(%.80q) err = %v, want ErrInvalidDestinationURL", raw, err)
			continue
		}
		if strings.Contains(err.Error(), "synthetic_pass") {
			t.Errorf("error leaked URL credentials: %v", err)
		}
	}

	for _, raw := range []string{
		"https://localhost/", "https://LOCALHOST:8443/", "https://localhost./", "https://api.localhost/",
		"http://metadata.google.internal/", "http://metadata.goog/", "http://instance-data/",
		"http://127.0.0.1/", "http://127.0.0.1./", "http://169.254.169.254/latest/meta-data/",
		"http://[::1]/", "http://[::ffff:10.0.0.1]/", "http://[64:ff9b::10.0.0.1]/", "http://[fe80::1%25en0]/",
	} {
		if _, err := ValidateDestinationURL(raw); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ValidateDestinationURL(%q) err = %v, want ErrSSRFBlocked", raw, err)
		}
	}
}

func get(t *testing.T, client *http.Client, target string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext() error = %v", err)
	}
	return client.Do(req)
}

func TestSafeClientBlocksLoopback(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("loopback server received a request")
	}))
	defer server.Close()

	// The localhost name proves the check runs on the resolved address, not the URL text.
	for _, target := range []string{server.URL, strings.Replace(server.URL, "127.0.0.1", "localhost", 1)} {
		resp, err := get(t, NewSafeHTTPClient(5*time.Second, nil), target)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("GET %s err = %v, want ErrSSRFBlocked", target, err)
		}
	}
}

func TestNewSafeTransport(t *testing.T) {
	t.Parallel()

	transport := NewSafeTransport()
	if transport.Proxy != nil {
		t.Error("Proxy is set, want nil")
	}
	if transport.MaxIdleConns != 200 || transport.MaxIdleConnsPerHost != 100 {
		t.Errorf("(MaxIdleConns, MaxIdleConnsPerHost) = (%d, %d), want (200, 100)", transport.MaxIdleConns, transport.MaxIdleConnsPerHost)
	}
}

func TestSafeClientDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.RedirectHandler("https://example.com", http.StatusFound))
	defer server.Close()

	resp, err := get(t, NewSafeHTTPClient(5*time.Second, server.Client().Transport), server.URL)
	if err != nil {
		t.Fatalf("GET error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://example.com" {
		t.Fatalf("response = (%d, %q), want the original 302", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestReadBoundedSnippet(t *testing.T) {
	t.Parallel()

	big := strings.NewReader(strings.Repeat("a", 1<<20))
	got, err := ReadBoundedSnippet(big, 4096)
	if err != nil || got != strings.Repeat("a", 4096) {
		t.Fatalf("ReadBoundedSnippet(1 MiB) = (%d bytes, %v), want 4096 bytes", len(got), err)
	}
	if consumed := 1<<20 - big.Len(); consumed != 4096 {
		t.Fatalf("consumed %d bytes, want 4096", consumed)
	}

	for _, tc := range []struct {
		name, in, want string
		limit          int64
	}{
		{name: "empty", in: "", want: "", limit: 10},
		{name: "NUL and invalid UTF-8 dropped", in: "a\x00b\xff\xfec", want: "abc", limit: 10},
		{name: "rune split by the cap dropped", in: "abé", want: "ab", limit: 3},
		{name: "invalid bytes never grow past the cap", in: strings.Repeat("\xffa", 8), want: "aaaa", limit: 8},
	} {
		got, err = ReadBoundedSnippet(strings.NewReader(tc.in), tc.limit)
		if err != nil || got != tc.want || !utf8.ValidString(got) {
			t.Errorf("%s: ReadBoundedSnippet() = (%q, %v), want %q", tc.name, got, err, tc.want)
		}
	}

	got, err = ReadBoundedSnippet(iotest.TimeoutReader(iotest.OneByteReader(strings.NewReader("abc"))), 10)
	if !errors.Is(err, iotest.ErrTimeout) || got != "a" {
		t.Errorf("ReadBoundedSnippet(failing reader) = (%q, %v), want partial body and ErrTimeout", got, err)
	}
}
