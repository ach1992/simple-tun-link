package masque

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ValidateWebOrigin admits only an explicitly selected, same-host HTTP(S)
// service. It is local protected config, never a destination supplied by
// the requesting client or the remote Link handoff.
func ValidateWebOrigin(raw string) error {
	_, err := webOriginURL(raw)
	return err
}
func webOriginURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, errors.New("web origin must be an explicit local HTTP(S) origin URL, without credentials, path or query")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, errors.New("web origin requires an explicit loopback address and port")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || ip.Is4In6() {
		return nil, errors.New("web origin must be a numeric IPv4 or IPv6 loopback address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return nil, errors.New("web origin port is invalid")
	}
	return u, nil
}

type webOriginProxy struct {
	handler   *httputil.ReverseProxy
	transport *http.Transport
}

func newWebOriginProxy(raw string) (*webOriginProxy, error) {
	target, err := webOriginURL(raw)
	if err != nil {
		return nil, err
	}
	// No environment proxy or arbitrary client-selected destination; standard
	// transport performs verified HTTPS and streams with cancellation.
	tr := &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2: true, ResponseHeaderTimeout: 12 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second,
		MaxIdleConns: 64, MaxIdleConnsPerHost: 16,
	}
	proxy := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			// Preserve the explicitly admitted first-party authority for virtual
			// hosting. The network destination is always target, never this Host.
			r.Out.Host = r.In.Host
			r.SetXForwarded()
			r.Out.Header.Del("Capsule-Protocol")
			r.Out.Header.Del("Proxy-Authorization")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// No request URL, header or raw origin body is reflected in errors.
			reason := "upstream_transport_error"
			var ne net.Error
			switch {
			case errors.Is(err, context.Canceled):
				reason = "request_cancelled"
			case errors.As(err, &ne) && ne.Timeout():
				reason = "upstream_timeout"
			}
			log.Printf("MASQUE web origin request failed: %s", reason)
			http.Error(w, "Web origin unavailable", http.StatusBadGateway)
		},
	}
	return &webOriginProxy{handler: proxy, transport: tr}, nil
}

// A normal site's own Authorization may be legitimate. Never deliver the
// exact tunnel bearer (even in a differently cased Bearer scheme) to it.
func containsTunnelBearer(h http.Header, secret []byte) bool {
	for _, value := range h.Values("Authorization") {
		fields := strings.Fields(value)
		if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") &&
			subtle.ConstantTimeCompare([]byte(fields[1]), secret) == 1 {
			return true
		}
	}
	return false
}
