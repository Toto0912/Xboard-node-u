// Package testutil provides fixtures used only by test binaries.
package testutil

import (
	"math/rand/v2"
	"net"
	"testing"
)

// TCPPort selects a loopback port for a kernel that cannot accept an
// existing listener. Stay below Linux's default ephemeral range so that
// unrelated outbound connections cannot claim the port before Start.
// Keep a UDP reservation across the TCP handoff and subsequent restarts
// to prevent other test processes using this helper from picking it.
func TCPPort(t testing.TB) int {
	t.Helper()
	for range 64 {
		port := 15000 + rand.IntN(14000)
		ip := net.IPv4(127, 0, 0, 1)
		lease, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
		if err != nil {
			continue
		}
		probe, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: port})
		if err != nil {
			lease.Close()
			continue
		}
		probe.Close()
		t.Cleanup(func() { lease.Close() })
		return port
	}
	t.Fatal("no free loopback port for the test listener")
	return 0
}
