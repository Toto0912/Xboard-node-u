package logevent

import (
	"strings"
	"time"
)

// Known module names only. Native tags can include user-defined names, IPs
// or a server address. Never copy their suffix or use them for ownership.
func moduleName(tag string) string {
	tag, _, _ = strings.Cut(tag, "[")
	switch tag {
	case "inbound/vless", "inbound/vmess", "inbound/trojan", "inbound/hysteria2", "inbound/hysteria", "inbound/tuic", "inbound/shadowsocks", "inbound/anytls", "inbound/naive", "inbound/http", "inbound/socks", "inbound/mieru",
		"outbound/direct", "outbound/block", "outbound/dns", "outbound/vless", "outbound/vmess", "outbound/trojan", "outbound/shadowsocks", "outbound/selector",
		"protocol/vless", "router", "dns", "connection", "network", "tls", "core", "log", "route", "transport/internet/tcp", "transport/internet/udp", "transport/internet", "transport/internet/tls", "transport/internet/reality", "transport/internet/websocket", "transport/internet/splithttp",
		"app/router", "app/dispatcher", "app/dns", "app/proxyman/inbound", "app/proxyman/outbound", "proxy/vless/inbound", "proxy/vless/outbound", "proxy/vmess/inbound", "proxy/trojan", "proxy/freedom", "proxy/shadowsocks", "proxy/blackhole", "proxy/dns", "common/errors":
		return tag
	}
	prefix, _, _ := strings.Cut(tag, "/")
	switch prefix {
	case "dns", "inbound", "outbound", "router", "app", "proxy", "transport", "route", "network", "service", "endpoint", "connection":
		return prefix
	}
	return "core"
}

func EmitNative(sink Sink, id Identity, level, native, tag, text string) {
	switch level {
	case "debug", "info", "warn", "error", "panic", "fatal":
	default:
		return
	}
	module := moduleName(tag)
	code, message := nativeReason(module, text)
	if code == "" {
		return
	}
	sink.TryEmit(Event{Identity: id, Time: time.Now().UTC(), Source: "kernel", Level: level, NativeLevel: native, Module: module, Code: code, Message: message, Truncated: len(text) > 8192})
}

// Free-form native errors may be arbitrarily nested. Project only known
// diagnostic phrases. Never forward unmatched fragments, including prefixes.
func nativeReason(module, text string) (string, string) {
	if len(text) > 16384 {
		text = text[:16384]
	}
	t := strings.ToLower(text)
	// Access and DNS traces can be GeneralMessage too (not only AccessMessage).
	for _, v := range []string{"firstlen =", "dialing tcp to", "dialing udp to", "establishing new connection for", "connection opened to", "received request to", "sniffed domain", "inbound connection from", "inbound connection to", "outbound connection to", "inbound packet connection", "outbound packet connection", "received request for", "received packet from", "accepted tcp:", "accepted udp:", "accepted connection from", "tunneling request to", "dispatching request to", "taking detour", "routing request", "default route for", "proxying request", "dns query", "querying dns", "dns response", "exchanged ", "exchange response", "cached response", "user details", "user email", "user: ", "email: ", "authenticated user", "clienthello:", "client hello:", "request headers:"} {
		if strings.Contains(t, v) {
			return "", ""
		}
	}
	switch {
	case strings.Contains(t, "missing default interface"):
		return "missing_interface", "missing default interface"
	case strings.Contains(t, "processed invalid connection"):
		return "tls_handshake_failed", "TLS handshake: REALITY: processed invalid connection"
	case strings.Contains(t, "reality handshake failed"):
		return "tls_handshake_failed", "REALITY handshake failed"
	case strings.Contains(t, "tls handshake") || strings.Contains(t, "tls:") || strings.Contains(t, "first record does not look like a tls handshake"):
		return "tls_handshake_failed", "TLS handshake failed"
	case strings.Contains(t, "failed to verify certificate") || strings.Contains(t, "x509:"):
		return "certificate_error", "certificate verification failed"
	case strings.Contains(t, "non existing outtag") || strings.Contains(t, "failed to pick route") || strings.Contains(t, "outbound not found"):
		return "route_error", "outbound route unavailable"
	case strings.Contains(t, "nxdomain") || strings.Contains(t, "failed to get ip address for domain") || strings.Contains(t, "rcode: 3") || strings.Contains(t, "no such host") || strings.Contains(t, "failed to exchange") || strings.Contains(t, "failed to lookup") || strings.Contains(t, "failed to resolve") || strings.Contains(t, "dns lookup failed") || strings.Contains(t, "server misbehaving"):
		return "dns_error", "DNS resolution failed"
	case strings.Contains(t, "connection refused"):
		return "connection_refused", "connection refused"
	case strings.Contains(t, "connection reset"):
		return "connection_reset", "connection reset"
	case strings.Contains(t, "address already in use"):
		return "bind_failed", "address already in use"
	case strings.Contains(t, "too many open files"):
		return "open_files", "too many open files"
	case strings.Contains(t, "deadline exceeded") || strings.Contains(t, "timeout"):
		return "timeout", "operation timed out"
	case strings.Contains(t, "network is unreachable"):
		return "unreachable", "network is unreachable"
	case strings.Contains(t, "no route to host"):
		return "unreachable", "no route to host"
	case strings.Contains(t, "failed to dial") || strings.Contains(t, "failed to open connection") || strings.Contains(t, "failed to find an available destination"):
		return "dial_failed", "outbound dial failed"
	case strings.Contains(t, "unknown version:") || strings.Contains(t, "invalid user") || strings.Contains(t, "authentication failed") || strings.Contains(t, "invalid request") || strings.Contains(t, "rejected invalid"):
		return "request_rejected", "inbound request rejected"
	case strings.Contains(t, "unexpected eof"):
		return "unexpected_eof", "unexpected EOF"
	case strings.Contains(t, "route rejected") || strings.Contains(t, "failed to route") || strings.Contains(t, "connection rejected"):
		return "route_rejected", "route rejected"
	case strings.Contains(t, "listening tcp") || strings.Contains(t, "listening udp") || strings.Contains(t, "server started at"):
		return "listening", "listener started"
	case strings.Contains(t, " started") || strings.HasPrefix(t, "started"):
		return "started", "started"
	case strings.Contains(t, "closing") || strings.Contains(t, " stopped"):
		return "stopping", "stopping"
	case module == "dns" || module == "app/dns":
		return "", ""
	case strings.Contains(t, "panic"):
		return "panic", "kernel panic"
	case strings.Contains(t, "fatal"):
		return "fatal", "fatal kernel error"
	case strings.Contains(t, "user") || strings.Contains(t, "uuid") || strings.Contains(t, "access ") || strings.Contains(t, "request to ") || strings.Contains(t, "connection to ") || strings.Contains(t, "connection from ") || strings.Contains(t, "packet to "):
		return "", ""
	}
	return "kernel_message", "kernel message"
}
