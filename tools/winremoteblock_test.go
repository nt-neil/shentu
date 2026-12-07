package tools

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/detect"
)

// 1d: the button path on Windows (a proposal from detection, pressed in
// Telegram) runs the gates block_ip runs from a chat channel, unchanged:
// a verified L2 group listing the address is blocked with a Shentu rule
// for 24 h; L1, unverified, overflow and an admin network are refused,
// and nothing is written for them.
func TestWinRemoteBlockPath(t *testing.T) {
	ip := "203.0.113.77"
	for _, c := range []struct {
		name   string
		groups []*detect.Group
		admin  []string
		want   BlockCode
	}{
		{"verified L2", []*detect.Group{grp("a", "203.0.113.0/24", "L2", true, ip)}, nil, BlockOK},
		{"verified L3", []*detect.Group{grp("a", "203.0.113.0/24", "L3", true, ip)}, nil, BlockOK},
		{"L1", []*detect.Group{grp("a", "203.0.113.0/24", "L1", true, ip)}, nil, BlockWeak},
		{"unverified L3", []*detect.Group{grp("a", "203.0.113.0/24", "L3", false, ip)}, nil, BlockUnverified},
		{"overflow", []*detect.Group{grp("o", detect.PrefixOverflow, "L3", true, ip)}, nil, BlockOverflow},
		{"admin network", []*detect.Group{grp("a", "203.0.113.0/24", "L3", true, ip)}, []string{"203.0.113.64/26"}, BlockLockout},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := onWinFirewall(t)
			gateState(t, c.groups...)
			remoteLogins(t, ip, 0)
			withAdminNets(t, c.admin...)
			_, code, err := RemoteBlockCheck(context.Background(), &Env{}, net.ParseIP(ip))
			if code != c.want {
				t.Fatalf("check: %q (%v), want %q", code, err, c.want)
			}
			_, err = blockIP.Run(context.Background(), &Env{Remote: true}, ProposalBlockArgs(net.ParseIP(ip)))
			if (err == nil) != (c.want == BlockOK) {
				t.Fatalf("block from the button: %v, want %q", err, c.want)
			}
			if c.want != BlockOK {
				if len(f.rules) != 0 || len(f.scripts) != 0 {
					t.Errorf("refused, yet the firewall changed: %v", f.scripts)
				}
				return
			}
			if len(f.rules) != 1 || len(f.tasks) != 1 {
				t.Errorf("rules %v, tasks %v", f.rules, f.tasks)
			}
			for _, r := range f.rules {
				if !strings.Contains(r, "RA4="+ip) || !strings.Contains(r, "EmbedCtxt=Shentu") {
					t.Errorf("rule %q", r)
				}
			}
		})
	}
}
