//go:build !windows

package hostenv

import "errors"

var errNotWindows = errors.New("hostenv: only on Windows")

// WinTCPConnections is Windows only.
func WinTCPConnections() ([]WinSocket, error) { return nil, errNotWindows }

// WinGatewaysDNS is Windows only.
func WinGatewaysDNS() (map[string]bool, error) { return nil, errNotWindows }
