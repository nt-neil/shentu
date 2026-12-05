//go:build windows

package hostenv

import (
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// tcpTableOwnerPIDConnections is TCP_TABLE_OWNER_PID_CONNECTIONS: every
// TCP row but the listeners.
const tcpTableOwnerPIDConnections = 4

// WinTCPConnections lists the TCP connections (not the listeners), each
// with its peer in Remote. Read only: block_ip asks it which addresses
// hold an SSH or RDP session to this host.
func WinTCPConnections() ([]WinSocket, error) {
	var out []WinSocket
	for _, t := range []struct {
		proto string
		af    uintptr
	}{{"tcp", afInet}, {"tcp6", afInet6}} {
		b, err := socketTable(procGetExtendedTcpTable, t.af, tcpTableOwnerPIDConnections)
		if err != nil {
			return out, winErr(procGetExtendedTcpTable.Name, t.proto, err)
		}
		rows, err := ParseSocketTable(t.proto, b)
		if err != nil {
			return out, winErr(procGetExtendedTcpTable.Name, t.proto, err)
		}
		out = append(out, rows...)
	}
	return out, nil
}

// WinGatewaysDNS returns the default gateways and DNS servers of the
// adapters that are up (GetAdaptersAddresses). Read only.
func WinGatewaysDNS() (map[string]bool, error) {
	size := uint32(16 << 10)
	for i := 0; i < maxSocketTableAttempts; i++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue // size now holds what it needs
		}
		if err != nil {
			return nil, winErr("GetAdaptersAddresses", "adapters", err)
		}
		m := map[string]bool{}
		add := func(ip net.IP) {
			if ip == nil {
				return
			}
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			m[ip.String()] = true
		}
		for a := first; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp {
				continue
			}
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				add(g.Address.IP())
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				add(d.Address.IP())
			}
		}
		return m, nil
	}
	return nil, winErr("GetAdaptersAddresses", "adapters", windows.ERROR_BUFFER_OVERFLOW)
}
