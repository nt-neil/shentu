package tools

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// vncServers are VNC servers by process name (the kernel's, at most 15
// characters: RealVNC's vncserver-x11-core is "vncserver-x11-c").
var vncServers = map[string]bool{
	"Xvnc": true, "Xtigervnc": true, "Xtightvnc": true, "x11vnc": true, "wayvnc": true,
	"vino-server": true, "Xvnc-core": true, "vncserver-x11-c": true,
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
// "" for loopback (this machine only).
func reach(addr string) (where string, wide bool) {
	ip := net.ParseIP(addr)
	switch {
	case ip == nil:
		return "the address " + addr, true
	case ip.IsLoopback():
		return "", false
	case ip.IsUnspecified():
		return "all interfaces", true
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return "the local network address " + addr, false
	default:
		return "the public address " + addr, true
	}
}

// vncRisks are the VNC servers, and the containers' VNC ports Docker
// publishes, that listen on more than loopback. cmdline gives a process's
// command line (docker-proxy's names the container's port); firewall is
// the survey's firewall summary. Whether a firewall blocks the port is not
// looked at: it is said, not assumed either way.
func vncRisks(ports []Port, cmdline func(pid int) string, firewall string) []Risk {
	type server struct {
		name, label string
		where       []string
		wide        bool
		docker      bool
	}
	by := map[string]*server{}
	for _, p := range ports {
		if !strings.HasPrefix(p.Proto, "tcp") {
			continue
		}
		name, label, docker := p.Process, p.Process+" (VNC remote desktop)", false
		switch {
		case vncServers[p.Process]:
		case p.Process == "docker-proxy" && p.PID != 0:
			cp := dockerContainerPort(cmdline(p.PID))
			if !vncPort(cp) {
				continue
			}
			name, docker = "docker", true
			label = "Docker, publishing a container's VNC port " + strconv.Itoa(cp) + ","
		default:
			continue
		}
		where, wide := reach(p.Addr)
		if where == "" {
			continue
		}
		s := by[name]
		if s == nil {
			s = &server{name: name, label: label, docker: docker}
			by[name] = s
		}
		s.where = append(s.where, fmt.Sprintf("%s (%s/%d)", where, p.Proto, p.Port))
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
		if s.docker {
			fw += "; Docker's published ports are not filtered by INPUT rules such as ufw's"
		}
		who := "other machines can reach it"
		if !s.wide {
			who = "machines on that network can reach it"
		}
		fix := "bind it to 127.0.0.1 and reach it through an SSH tunnel: VNC's classic password authentication uses at most 8 characters"
		if s.docker {
			fix = "publish it on 127.0.0.1 only (\"127.0.0.1:5900:5900\" in docker run -p or compose) and reach it through an SSH tunnel: " +
				"VNC's classic password authentication uses at most 8 characters, and some images set a fixed one " +
				"(Khoj's computer container before 2.0.0, CVE-2026-156964)"
		}
		sev := "warning"
		if !s.wide {
			sev = "info"
		}
		out = append(out, Risk{"exposed:vnc:" + s.name, sev,
			fmt.Sprintf("%s listens on %s; %s %s. To close it, %s", s.label, strings.Join(s.where, ", "), who, fw, fix)})
	}
	return out
}
