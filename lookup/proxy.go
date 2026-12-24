// Native zero-dependency proxy dialer & HTTP transport for Go:
// supports socks4://, socks4a://, socks5://, socks5h://, http://, and https://
// (including optional username/password authentication) for BOTH port-43 WHOIS
// TCP connections and RDAP HTTP/HTTPS requests.
package lookup

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProxyConfig represents a validated proxy endpoint.
type ProxyConfig struct {
	Scheme   string // socks4 | socks4a | socks5 | socks5h | http | https
	Host     string
	Port     int
	Username string
	Password string
	HasAuth  bool
	RawURL   string
	Parsed   *url.URL
}

// RedactedURL returns scheme://host:port with credentials stripped.
func (p *ProxyConfig) RedactedURL() string {
	host := p.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s://%s:%d", p.Scheme, host, p.Port)
}

func defaultProxyPort(scheme string) int {
	switch scheme {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 1080
	}
}

// ParseProxy strictly validates a proxy URL across socks4/4a/5/5h/http/https.
func ParseProxy(raw string) (*ProxyConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("proxy URL cannot be empty")
	}
	if !strings.Contains(trimmed, "://") {
		return nil, fmt.Errorf("invalid proxy URL %q: missing scheme (expected socks4://, socks4a://, socks5://, socks5h://, http://, or https://)", raw)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks4", "socks4a", "socks5", "socks5h", "http", "https":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (expected socks4, socks4a, socks5, socks5h, http, https)", scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q: missing host", raw)
	}
	port := defaultProxyPort(scheme)
	if pStr := u.Port(); pStr != "" {
		n, err := strconv.Atoi(pStr)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid proxy port %q in %q (must be 1..65535)", pStr, raw)
		}
		port = n
	}
	var user, pass string
	hasAuth := false
	if u.User != nil {
		user = u.User.Username()
		p, set := u.User.Password()
		pass = p
		hasAuth = user != "" || set
	}
	return &ProxyConfig{
		Scheme:   scheme,
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
		HasAuth:  hasAuth,
		RawURL:   trimmed,
		Parsed:   u,
	}, nil
}

var (
	proxyMu     sync.RWMutex
	globalProxy *ProxyConfig
)

// SetProxy configures the process-wide proxy URL used by all RDAP & WHOIS lookups.
// Pass "" to clear and revert to direct connections.
func SetProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		proxyMu.Lock()
		globalProxy = nil
		proxyMu.Unlock()
		return nil
	}
	cfg, err := ParseProxy(raw)
	if err != nil {
		return err
	}
	proxyMu.Lock()
	globalProxy = cfg
	proxyMu.Unlock()
	return nil
}

// GetProxy returns the configured proxy URL (or "" if direct).
func GetProxy() string {
	proxyMu.RLock()
	defer proxyMu.RUnlock()
	if globalProxy == nil {
		return ""
	}
	return globalProxy.RawURL
}

// GetParsedProxy returns the configured ProxyConfig (or nil if direct).
func GetParsedProxy() *ProxyConfig {
	proxyMu.RLock()
	defer proxyMu.RUnlock()
	return globalProxy
}

// bufferedConn wraps a net.Conn with a bufio.Reader so any bytes buffered during
// an HTTP CONNECT response are not lost when handing off the tunnel.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func splitTargetHostPort(addr string, defaultPort int) (string, int, error) {
	if h, pStr, err := net.SplitHostPort(addr); err == nil {
		p, perr := strconv.Atoi(pStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", addr)
		}
		return h, p, nil
	}
	return strings.Trim(addr, "[]"), defaultPort, nil
}

// DialViaProxy establishes a TCP tunnel to targetAddr ("host:port") through any
// supported proxy scheme (socks4, socks4a, socks5, socks5h, http, https).
func DialViaProxy(ctx context.Context, p *ProxyConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
	destHost, destPort, err := splitTargetHostPort(targetAddr, 43)
	if err != nil {
		return nil, err
	}
	proxyAddr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	dialer := &net.Dialer{Timeout: timeout}

	var conn net.Conn
	if p.Scheme == "https" {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: p.Host}
		rawConn, derr := dialer.DialContext(ctx, "tcp", proxyAddr)
		if derr != nil {
			return nil, derr
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if herr := tlsConn.HandshakeContext(ctx); herr != nil {
			rawConn.Close()
			return nil, herr
		}
		conn = tlsConn
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, err
		}
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))

	var finalConn net.Conn = conn
	switch p.Scheme {
	case "socks4", "socks4a":
		err = handshakeSocks4(conn, p, destHost, destPort)
	case "socks5", "socks5h":
		err = handshakeSocks5(conn, p, destHost, destPort)
	case "http", "https":
		finalConn, err = handshakeHTTPConnect(conn, p, destHost, destPort)
	default:
		err = fmt.Errorf("unsupported proxy scheme: %s", p.Scheme)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = finalConn.SetDeadline(time.Time{})
	return finalConn, nil
}

func handshakeSocks4(conn net.Conn, p *ProxyConfig, destHost string, destPort int) error {
	use4a := p.Scheme == "socks4a"
	var ip4 net.IP
	if parsed := net.ParseIP(destHost); parsed != nil && parsed.To4() != nil {
		ip4 = parsed.To4()
		use4a = false
	} else if !use4a {
		addrs, err := net.LookupIP(destHost)
		if err == nil {
			for _, a := range addrs {
				if v4 := a.To4(); v4 != nil {
					ip4 = v4
					break
				}
			}
		}
		if ip4 == nil {
			use4a = true
		}
	}

	req := make([]byte, 0, 16+len(p.Username)+len(destHost))
	req = append(req, 0x04, 0x01)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(destPort))
	req = append(req, portBuf...)
	if use4a || ip4 == nil {
		req = append(req, 0, 0, 0, 1)
	} else {
		req = append(req, ip4[0], ip4[1], ip4[2], ip4[3])
	}
	req = append(req, []byte(p.Username)...)
	req = append(req, 0x00)
	if use4a || ip4 == nil {
		req = append(req, []byte(destHost)...)
		req = append(req, 0x00)
	}

	if _, err := conn.Write(req); err != nil {
		return err
	}
	resp := make([]byte, 8)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x00 || resp[1] != 0x5a {
		return fmt.Errorf("SOCKS4 proxy rejected connection (code 0x%02x)", resp[1])
	}
	return nil
}

func handshakeSocks5(conn net.Conn, p *ProxyConfig, destHost string, destPort int) error {
	var methods []byte
	if p.HasAuth {
		methods = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		methods = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(methods); err != nil {
		return err
	}
	mresp := make([]byte, 2)
	if _, err := io.ReadFull(conn, mresp); err != nil {
		return err
	}
	if mresp[0] != 0x05 {
		return fmt.Errorf("invalid SOCKS5 version reply: %d", mresp[0])
	}
	switch mresp[1] {
	case 0x00:
	case 0x02:
		if len(p.Username) > 255 || len(p.Password) > 255 {
			return fmt.Errorf("SOCKS5 credentials exceed 255 bytes")
		}
		auth := make([]byte, 0, 3+len(p.Username)+len(p.Password))
		auth = append(auth, 0x01, byte(len(p.Username)))
		auth = append(auth, []byte(p.Username)...)
		auth = append(auth, byte(len(p.Password)))
		auth = append(auth, []byte(p.Password)...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		aresp := make([]byte, 2)
		if _, err := io.ReadFull(conn, aresp); err != nil {
			return err
		}
		if aresp[1] != 0x00 {
			return fmt.Errorf("SOCKS5 authentication failed")
		}
	case 0xff:
		return fmt.Errorf("SOCKS5 proxy rejected authentication methods")
	default:
		return fmt.Errorf("unsupported SOCKS5 auth method: 0x%02x", mresp[1])
	}

	req := make([]byte, 0, 10+len(destHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(destHost); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(destHost) > 255 {
			return fmt.Errorf("SOCKS5 hostname exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(destHost)))
		req = append(req, []byte(destHost)...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(destPort))
	req = append(req, portBuf...)

	if _, err := conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 0x05 {
		return fmt.Errorf("invalid SOCKS5 reply version: %d", head[0])
	}
	if head[1] != 0x00 {
		return fmt.Errorf("SOCKS5 CONNECT failed (reply code 0x%02x)", head[1])
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		lbuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lbuf); err != nil {
			return err
		}
		skip = int(lbuf[0]) + 2
	default:
		return fmt.Errorf("unsupported SOCKS5 reply ATYP: 0x%02x", head[3])
	}
	discard := make([]byte, skip)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return err
	}
	return nil
}

func handshakeHTTPConnect(conn net.Conn, p *ProxyConfig, destHost string, destPort int) (net.Conn, error) {
	authority := net.JoinHostPort(destHost, strconv.Itoa(destPort))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n", authority, authority)
	if p.HasAuth {
		token := base64.StdEncoding.EncodeToString([]byte(p.Username + ":" + p.Password))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", token)
	}
	b.WriteString("\r\n")
	if _, err := conn.Write([]byte(b.String())); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("HTTP CONNECT response error: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP CONNECT proxy rejected tunnel (%s)", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func newHTTPClient(timeout time.Duration) *http.Client {
	p := GetParsedProxy()
	if p == nil {
		return &http.Client{Timeout: timeout}
	}
	tr := &http.Transport{
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	if p.Scheme == "http" || p.Scheme == "https" {
		tr.Proxy = http.ProxyURL(p.Parsed)
	} else {
		tr.DialContext = func(ctx context.Context, _network, addr string) (net.Conn, error) {
			return DialViaProxy(ctx, p, addr, timeout)
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}
