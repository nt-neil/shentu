package tools

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
)

// vncServers are VNC servers by process name (the kernel's, at most 15
// characters: RealVNC's vncserver-x11-core is "vncserver-x11-c").
var vncServers = map[string]bool{
	"Xvnc": true, "Xtigervnc": true, "Xtightvnc": true, "x11vnc": true, "wayvnc": true,
	"vino-server": true, "Xvnc-core": true, "vncserver-x11-c": true,
	"Xkasmvnc": true, "krfb": true,
}

const (
	vncClassic = "VNC's classic password authentication uses at most 8 characters"
	vncTunnel  = "bind it to 127.0.0.1 and reach it through an SSH tunnel: "
	// krfb's and gnome-remote-desktop's settings have no address to listen on.
	vncNoBind = "turn its VNC sharing off or let only trusted addresses reach the port in the firewall: it has no setting to listen on 127.0.0.1 only, and " + vncClassic
)

// vncServer says whether p is a VNC server's port: its key's last part, how
// it is called and what to do. unseen: it may be one, but what tells (the
// program, or its command line) could not be read.
func vncServer(p Port, cmdline func(pid int) string) (key, label, fix string, ok, unseen bool) {
	exe := path.Base(strings.TrimSuffix(p.Exe, " (deleted)"))
	switch {
	case p.Process == "Xkasmvnc" || p.Process == "Xvnc" && exe == "Xkasmvnc":
		// KasmVNC 1.5.2: a web server on 8443 plus the display (unix/vncserver,
		// kasmvnc_defaults.yaml), its Xvnc a link to Xkasmvnc.
		return "KasmVNC", "KasmVNC (a remote desktop in the browser)",
			"set network.interface to 127.0.0.1 in kasmvnc.yaml and reach it through an SSH tunnel: whoever has a KasmVNC user's password has this desktop", true, false
	case p.Process == "krfb": // KDE: 5900 by default, always on 0.0.0.0 (rfbservermanager.cpp)
		return p.Process, "krfb (KDE's desktop sharing, VNC)", vncNoBind, true, false
	case vncServers[p.Process]:
		return p.Process, p.Process + " (VNC remote desktop)", vncTunnel + vncClassic, true, false
	case p.Process == "gnome-remote-de" || p.Process == "gnome-remote-desktop-daemon":
		// RDP (3389) unless its VNC backend was built in and turned on: both
		// off by default; VNC is on 5900 then (meson_options.txt, the gschema).
		return "gnome-remote-desktop", "gnome-remote-desktop (VNC)", vncNoBind, vncPort(p.Port), false
	case strings.HasPrefix(p.Process, "qemu-system-") || p.Process == "qemu-kvm" || p.Process == "kvm" || strings.HasPrefix(exe, "qemu-system-") || exe == "qemu-kvm":
		c := ""
		if p.PID != 0 {
			c = cmdline(p.PID)
		}
		return "qemu", "QEMU, showing a virtual machine's screen over VNC,",
			"start it with -vnc 127.0.0.1:<display> (libvirt: listen='127.0.0.1') and reach it through an SSH tunnel: QEMU's VNC asks for no password unless told to",
			qemuVNC(c, p.Port), c == "" && vncPort(p.Port)
	case p.Process == "docker-proxy":
		c := ""
		if p.PID != 0 {
			c = cmdline(p.PID)
		}
		cp := dockerContainerPort(c)
		return "docker", "Docker, publishing a container's VNC port " + strconv.Itoa(cp) + ",",
			"publish it on 127.0.0.1 only (\"127.0.0.1:5900:5900\" in docker run -p or compose) and reach it through an SSH tunnel: " +
				vncClassic + ", and some images set a fixed one (Khoj's computer container before 2.0.0, CVE-2026-156964)", vncPort(cp), cp == 0
	}
	return "", "", "", false, p.Process == "" && vncPort(p.Port)
}

// qemuVNC reports whether a QEMU command line has its VNC server listen on
// port: -vnc [host]:d or -display vnc=[host]:d is 5900+d, or up to 5900+L
// with to=L (qemu-options.hx). QEMU's other ports, and a QEMU without VNC
// or with it on a socket file, are not VNC.
func qemuVNC(cmdline string, port int) bool {
	f := strings.Fields(cmdline)
	for i := 0; i+1 < len(f); i++ {
		v, ok := f[i+1], f[i] == "-vnc" || f[i] == "--vnc"
		if !ok && (f[i] == "-display" || f[i] == "--display") {
			v, ok = strings.CutPrefix(v, "vnc=")
		}
		opts := strings.Split(v, ",")
		c := strings.LastIndex(opts[0], ":")
		if !ok || c < 0 || strings.HasPrefix(opts[0], "unix:") {
			continue
		}
		lo, err := strconv.Atoi(opts[0][c+1:])
		if err != nil {
			continue
		}
		hi := lo
		for _, o := range opts[1:] {
			if n, err := strconv.Atoi(strings.TrimPrefix(o, "to=")); err == nil && strings.HasPrefix(o, "to=") {
				hi = max(hi, n)
			}
		}
		if port >= 5900+lo && port <= 5900+hi {
			return true
		}
	}
	return false
}

// vncPort reports whether a port is in VNC's range (display :0 to :99).
func vncPort(p int) bool { return p >= 5900 && p <= 5999 }

// dockerContainerPort is the -container-port of a docker-proxy command line
// (0 when none).
func dockerContainerPort(cmdline string) int {
	f := strings.Fields(cmdline)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "-container-port" || f[i] == "--container-port" {
			n, _ := strconv.Atoi(f[i+1])
			return n
		}
	}
	return 0
}

// reach says from where an address a server listens on can be reached:
// "" for loopback (this machine only); wide when that is more than one
// network.
func reach(addr string) (where string, wide bool) {
	bare, _, _ := strings.Cut(addr, "%") // an IPv6 zone: fe80::1%eth0
	ip := net.ParseIP(bare)
	switch {
	case ip == nil:
		return "the address " + addr, true
	case ip.IsLoopback():
		return "", false
	case ip.IsUnspecified():
		return "all interfaces", true
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return "the local network address " + addr, false
	}
	why := internalAddr(ip)
	if why == "" {
		return "the public address " + addr, true
	}
	if a, ok := netip.AddrFromSlice(ip); ok && cgnat.Contains(a.Unmap()) {
		why += ", which Tailscale and carriers' own networks use"
	}
	return addr + ", " + why, false
}

// vncRisks are the VNC servers, and the containers' VNC ports Docker
// publishes, that listen on more than loopback. cmdline gives a process's
// command line (docker-proxy's names the container's port); firewall is
// the survey's firewall summary. Whether a firewall blocks the port is not
// looked at: it is said, not assumed either way. A port that may be VNC's,
// but whose program or its command line cannot be read, is said to be
// unchecked.
func vncRisks(ports []Port, cmdline func(pid int) string, firewall string) []Risk {
	type server struct {
		label, fix string
		where      []string
		wide       bool
	}
	by := map[string]*server{}
	var unread []string
	for _, p := range ports {
		if !strings.HasPrefix(p.Proto, "tcp") {
			continue
		}
		key, label, fix, ok, unseen := vncServer(p, cmdline)
		where, wide := reach(p.Addr)
		if where == "" || !ok && !unseen {
			continue
		}
		where = fmt.Sprintf("%s (%s/%d)", where, p.Proto, p.Port)
		if unseen {
			unread = append(unread, where)
			continue
		}
		s := by[key]
		if s == nil {
			s = &server{label: label, fix: fix}
			by[key] = s
		}
		s.where = append(s.where, where)
		s.wide = s.wide || wide
	}
	names := make([]string, 0, len(by))
	for n := range by {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Risk
	for _, n := range names {
		s := by[n]
		sort.Strings(s.where)
		s.where = dedupe(s.where)
		fw := "unless a firewall blocks it, which this check does not look at"
		if firewall == "none detected" {
			fw = "no host firewall was detected, so only a firewall outside this server (the cloud's) can block it"
		}
		if n == "docker" {
			fw += "; Docker's published ports are not filtered by INPUT rules such as ufw's"
		}
		sev, who := "warning", "other machines can reach it"
		if !s.wide {
			sev, who = "info", "machines on that network can reach it"
		}
		out = append(out, Risk{"exposed:vnc:" + n, sev,
			fmt.Sprintf("%s listens on %s; %s %s. To close it, %s", s.label, strings.Join(s.where, ", "), who, fw, s.fix)})
	}
	if len(unread) > 0 {
		sort.Strings(unread)
		out = append(out, Risk{uncheckedPrefix + "exposed:vnc", "info", "whether a VNC remote desktop listens on " + strings.Join(dedupe(unread), ", ") +
			" was not checked: the program, or its command line, could not be read. If this did not run as root (sudo), run it so to see it"})
	}
	return out
}
