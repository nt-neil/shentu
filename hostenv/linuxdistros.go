package hostenv

// Where each Linux distribution's security fixes are published, and the
// pieces needed to match installed packages against them: OSV for the
// distributions it covers (Debian, Ubuntu, Alpine, Rocky, Alma, SUSE,
// openSUSE), ALAS updateinfo for Amazon Linux, which OSV does not carry.

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// PatchFeed says how a host's packages are matched to security fixes.
type PatchFeed struct {
	Kind       string   `json:"kind"`                  // osv, alas, elsa (Oracle Linux); "" when none is known
	Ecosystems []string `json:"ecosystems,omitempty"`  // OSV ecosystems to query (SLES: one per module)
	Release    string   `json:"release,omitempty"`     // alas: "2" or "2023"
	Repos      []string `json:"repos,omitempty"`       // alas 2: the amazon-linux-extras topics enabled (kernel-5.10, php8.2); elsa: the enabled repositories on Oracle's yum, base first
	NoSource   string   `json:"no_source,omitempty"`   // elsa: why the host's advisories cannot be read from Oracle's yum
	Upgrade    string   `json:"upgrade,omitempty"`     // the command that installs the fixes
	VersionFmt string   `json:"version_fmt,omitempty"` // how OSV spells versions: "evr" (epoch:version-release) or "vr" (no epoch when 0)
	NotQueried []string `json:"not_queried,omitempty"` // ecosystems the host has that OSV does not carry, so their packages are not checked
	Note       string   `json:"note,omitempty"`        // how the ecosystems were chosen, when that needs saying
}

// slesModules are the SLE 15 modules whose packages OSV lists under their
// own ecosystem ("SUSE:Linux Enterprise Module for Basesystem 15 SP5").
// The Python 3, HPC and Package Hub names were checked against OSV
// (2026-11-13: python311, slurm and chromium have advisories there); a
// module the host does not have only matches no package.
var slesModules = []string{
	"Linux Enterprise Server", "Linux Enterprise Module for Basesystem", "Linux Enterprise Module for Server Applications",
	"Linux Enterprise Module for Development Tools", "Linux Enterprise Module for Web and Scripting",
	"Linux Enterprise Module for Public Cloud", "Linux Enterprise Module for Containers", "Linux Enterprise Module for Legacy",
	"Linux Enterprise Module for Desktop Applications", "Linux Enterprise Module for Python 3",
	"Linux Enterprise Module for HPC", "Package Hub", "Linux Enterprise Live Patching",
	"Linux Enterprise High Availability Extension",
}

// slesNotInOSV are SLE 15 products a host may have that OSV does not carry
// under any name tried (kernel-rt has no advisory under "Real Time"); each
// with the product file or package that shows the host has it.
var slesNotInOSV = []string{"Linux Enterprise Real Time"}

var sleProductSigns = map[string]struct{ prod, pkg string }{
	"Linux Enterprise Real Time": {"/etc/products.d/SLE_RT.prod", "kernel-rt"},
}

// DropAbsentSLEProducts keeps the not-queried SLE products the host has:
// its products.d file, or the package that comes with it, installed.
func DropAbsentSLEProducts(f *PatchFeed, src Source, items []Package) {
	var keep []string
	for _, nq := range f.NotQueried {
		present := true
		for name, sign := range sleProductSigns {
			if !strings.Contains(nq, name) {
				continue
			}
			// Present unless shown absent: a products.d file that cannot be
			// looked at (EACCES, or any other error) leaves the product possible.
			_, err := Stat(src, sign.prod)
			if errors.Is(err, ErrNoStat) { // a source that cannot stat: try reading it
				_, err = src.ReadFile(sign.prod)
			}
			present = err == nil || !missing(err)
			for _, p := range items {
				present = present || p.Name == sign.pkg
			}
		}
		if present {
			keep = append(keep, nq)
		}
	}
	f.NotQueried = keep
}

// sledModules are where SLED 15's packages are in OSV: "Linux Enterprise
// Desktop" itself is no OSV ecosystem, and the server modules do not apply.
// Workstation Extension was checked (libreoffice has advisories there).
var sledModules = []string{
	"Linux Enterprise Module for Basesystem", "Linux Enterprise Module for Desktop Applications",
	"Linux Enterprise Module for Development Tools", "Linux Enterprise Module for Python 3",
	"Linux Enterprise Workstation Extension", "Package Hub",
}

// RHELELS7 is Red Hat's Extended Life Cycle Support for RHEL 7: the
// advisories published after its maintenance support ended (2024-06-30),
// under the same package names. Whether the host has that subscription is
// not read: its advisories are asked always, and those found only there
// are said to have their fix only with it.
const RHELELS7 = "Red Hat:rhel_els:7"

// rhel7Products are RHEL 7's products, by os-release VARIANT_ID, each its
// own set of advisories (checked 2026-12-12: openssl in each).
var rhel7Products = []string{"server", "workstation", "client", "computenode"}

// rhel7Feed is RHEL 7's: its product's advisories (Server's when the
// product is not read, said in Note) and ELS's.
func rhel7Feed(osr map[string]string) PatchFeed {
	f := PatchFeed{Kind: "osv", Upgrade: "yum update --security", VersionFmt: "evr"}
	p := strings.ToLower(osr["VARIANT_ID"])
	if !slices.Contains(rhel7Products, p) {
		f.Note = fmt.Sprintf("the RHEL 7 product (os-release VARIANT_ID %.40q) is not one of %s: Server's advisories were asked", osr["VARIANT_ID"], strings.Join(rhel7Products, ", "))
		p = "server"
	}
	f.Ecosystems = []string{"Red Hat:enterprise_linux:7::" + p, RHELELS7}
	return f
}

// rhel10LastMinor is the last minor release Red Hat plans for RHEL 10
// (https://access.redhat.com/support/policy/updates/errata, read 2026-12-24);
// OSV answers for one not out yet as for one without advisories.
const rhel10LastMinor = 10

// RHEL10EUSNote is RHEL 10's Note, on every host: whether it has the
// extended support is not read. The daily report says it in its own words.
const RHEL10EUSNote = "a host kept on an earlier minor release with Red Hat's extended support (EUS): its fixes are not looked up, so packages already fixed may still be listed, and updating does not remove them"

// rhel10Feed is RHEL 10's: OSV has its advisories by minor release
// ("Red Hat:enterprise_linux:10.2", checked 2026-12-24: 10.0 to 10.3), not
// by repository as RHEL 8's and 9's. All are asked, the host's own first: a
// package not updated since 10.0 misses 10.0's fixes on any of them, and
// what 10.3 fixes, a host of 10.2 has not until it is updated.
func rhel10Feed(ver string) PatchFeed {
	f := PatchFeed{Kind: "osv", Upgrade: "dnf upgrade --security", VersionFmt: "evr", Note: RHEL10EUSNote}
	for m := 0; m <= rhel10LastMinor; m++ {
		if e := fmt.Sprintf("Red Hat:enterprise_linux:10.%d", m); ver == fmt.Sprintf("10.%d", m) {
			f.Ecosystems = append([]string{e}, f.Ecosystems...)
		} else {
			f.Ecosystems = append(f.Ecosystems, e)
		}
	}
	return f
}

// NoModuleStreams: the feed is of a RHEL without module streams (7, 10).
func (f PatchFeed) NoModuleStreams() bool {
	return slices.Contains(f.Ecosystems, RHELELS7) || slices.Contains(f.Ecosystems, "Red Hat:enterprise_linux:10.0")
}

// PatchFeedFor names the feed for a parsed os-release.
func PatchFeedFor(osr map[string]string) PatchFeed {
	id, ver := osr["ID"], osr["VERSION_ID"]
	major := strings.Split(ver, ".")[0]
	switch id {
	case "debian", "ubuntu":
		return PatchFeed{Kind: "osv", Ecosystems: []string{OSVEcosystem(osr)}, Upgrade: "apt-get update && apt-get upgrade", VersionFmt: "evr"}
	case "rocky", "almalinux":
		return PatchFeed{Kind: "osv", Ecosystems: []string{OSVEcosystem(osr)}, Upgrade: "dnf upgrade --security", VersionFmt: "evr"}
	case "alpine":
		return PatchFeed{Kind: "osv", Ecosystems: []string{OSVEcosystem(osr)}, Upgrade: "apk upgrade", VersionFmt: "evr"}
	case "rhel":
		// OSV has Red Hat's advisories by repository: a package is asked in
		// each and the answers joined (which repository it came from is not
		// read). Not EUS's streams.
		if major == "7" {
			return rhel7Feed(osr)
		}
		if major == "10" {
			return rhel10Feed(ver)
		}
		if major != "8" && major != "9" {
			return PatchFeed{}
		}
		var ecos []string
		for _, r := range []string{"baseos", "appstream", "crb"} {
			ecos = append(ecos, "Red Hat:enterprise_linux:"+major+"::"+r)
		}
		return PatchFeed{Kind: "osv", Ecosystems: ecos, Upgrade: "dnf upgrade --security", VersionFmt: "evr"}
	case "opensuse-leap":
		return PatchFeed{Kind: "osv", Ecosystems: []string{"openSUSE:Leap " + ver}, Upgrade: "zypper patch --category security", VersionFmt: "vr"}
	case "opensuse-tumbleweed", "opensuse-slowroll":
		return PatchFeed{Kind: "osv", Ecosystems: []string{"openSUSE:Tumbleweed"}, Upgrade: "zypper dup", VersionFmt: "vr"}
	case "sles", "sled", "sles_sap":
		sp := slesRelease(ver)
		f := PatchFeed{Kind: "osv", Upgrade: "zypper patch --category security", VersionFmt: "vr"}
		mods := slesModules
		switch {
		case major != "15":
			mods = []string{"Linux Enterprise Server"}
			if id == "sled" {
				mods = []string{"Linux Enterprise Desktop"}
			}
			if id == "sles_sap" { // not confirmed in OSV for SLE 12
				f.NotQueried = []string{"SUSE:Linux Enterprise Server for SAP Applications " + sp + " (not confirmed in OSV)"}
			}
		case id == "sled":
			mods = sledModules
			// Not a gap: SLED's packages are all in its modules' ecosystems.
			f.Note = "SUSE:Linux Enterprise Desktop " + sp + " is no OSV ecosystem; its modules are queried"
		case id == "sles_sap":
			// The product carries the SAP packages; OSV has no "Module for SAP Applications".
			mods = append(append([]string(nil), slesModules...), "Linux Enterprise Server for SAP Applications")
			f.NotQueried = []string{"SUSE:Linux Enterprise Module for SAP Applications " + sp + " (no such OSV ecosystem)"}
		}
		for _, m := range mods {
			f.Ecosystems = append(f.Ecosystems, "SUSE:"+m+" "+sp)
		}
		if major == "15" && id != "sled" {
			for _, m := range slesNotInOSV {
				f.NotQueried = append(f.NotQueried, "SUSE:"+m+" "+sp+" (no such OSV ecosystem)")
			}
		}
		// slesNotInOSV entries stay unless the host is shown not to have the
		// product: LinuxCollector.packages drops them (DropAbsentSLEProducts).
		return f
	case "amzn":
		switch ver {
		case "2":
			return PatchFeed{Kind: "alas", Release: ver, Upgrade: "yum update --security"}
		case "2023":
			return PatchFeed{Kind: "alas", Release: ver, Upgrade: "dnf upgrade --security"}
		}
		// Amazon Linux 1 (2018.03) is past its end of life: no feed, so
		// its packages cannot be told vulnerable or not.
	case "ol":
		// Oracle's public yum: each enabled repository's updateinfo
		// (ELSA), read as Amazon Linux's is (LinuxCollector sets Repos).
		switch major {
		case "7":
			return PatchFeed{Kind: "elsa", Release: major, Upgrade: "yum update --security"}
		case "8", "9", "10":
			return PatchFeed{Kind: "elsa", Release: major, Upgrade: "dnf upgrade --security"}
		}
	}
	return PatchFeed{}
}

// slesRelease turns VERSION_ID "15.5" into "15 SP5" and "15" into "15".
func slesRelease(ver string) string {
	major, minor, ok := strings.Cut(ver, ".")
	if !ok || minor == "0" {
		return major
	}
	return major + " SP" + minor
}

// FeedVersion spells an rpm "epoch:version-release" the way the feed's
// OSV records do.
func (f PatchFeed) FeedVersion(evr string) string {
	if f.VersionFmt == "vr" {
		return strings.TrimPrefix(evr, "0:")
	}
	return evr
}

// ALASMirrorList is where Amazon Linux publishes the repository for a
// release and architecture (aarch64, x86_64); public, outside AWS too.
func ALASMirrorList(release, arch string) string {
	if release == "2" {
		return "https://cdn.amazonlinux.com/2/core/latest/" + arch + "/mirror.list"
	}
	return "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/" + arch + "/mirror.list"
}

// AL2ExtrasRepo is where amazon-linux-extras keeps its repositories.
const AL2ExtrasRepo = "/etc/yum.repos.d/amzn2-extras.repo"

var extrasTopic = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// ParseAL2Extras returns the topics amzn2-extras.repo enables: sections
// [amzn2extra-<topic>] with enabled=1, sorted.
func ParseAL2Extras(b []byte) []string {
	var out []string
	topic, enabled := "", false
	flush := func() {
		if topic != "" && enabled && extrasTopic.MatchString(topic) {
			out = append(out, topic)
		}
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]"):
			flush()
			name := strings.Trim(l, "[]")
			topic, enabled = strings.TrimPrefix(name, "amzn2extra-"), false
			if topic == name { // not an extras section
				topic = ""
			}
		default: // "enabled=1" exactly: enabled_metadata and the like are other keys
			if k, v, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == "enabled" {
				enabled = strings.TrimSpace(v) == "1"
			}
		}
	}
	flush()
	sort.Strings(out)
	return out
}

// ALASExtrasMirrorList is where an amazon-linux-extras topic's repository
// is published (Amazon Linux 2 only); "" for a name that is not a topic.
func ALASExtrasMirrorList(topic, arch string) string {
	if !extrasTopic.MatchString(topic) {
		return ""
	}
	return "https://cdn.amazonlinux.com/2/extras/" + topic + "/latest/" + arch + "/mirror.list"
}

// RPMArch is the rpm name of a GOARCH.
func RPMArch(goarch string) string {
	switch goarch {
	case "arm64":
		return "aarch64"
	case "amd64":
		return "x86_64"
	}
	return goarch
}

// Advisory is one security update of an updateinfo.xml, reduced to the
// packages a host has installed.
type Advisory struct {
	ID       string
	Severity string
	CVEs     []string
	Fixed    map[string]string // package name -> fixed epoch:version-release (highest of any arch)
	// FixedArch is the fix per package and architecture (FixedKey):
	// an advisory may fix one architecture only.
	FixedArch map[string]string
	// FixedModule is a module stream's fix (Oracle Linux 8 on), keyed
	// FixedKey and the stream ("\x00nodejs:20"): kept out of Fixed and
	// FixedArch, it counts for a package from that stream only.
	FixedModule map[string]string
}

// Names is the set of packages a fixes, of any stream.
func (a Advisory) Names() map[string]bool {
	out := map[string]bool{}
	for n := range a.Fixed {
		out[n] = true
	}
	for k := range a.FixedModule {
		n, _, _ := strings.Cut(k, "\x00")
		out[n] = true
	}
	return out
}

// FixedKey is the FixedArch key of a package and architecture.
func FixedKey(name, arch string) string { return name + "\x00" + arch }

// ScanUpdateInfo reads an updateinfo.xml stream and calls fn for each
// security advisory that names one of the installed packages, holding one
// advisory at a time: memory does not grow with the file.
func ScanUpdateInfo(r io.Reader, installed map[string]bool, fn func(Advisory)) error {
	dec := xml.NewDecoder(r)
	var adv *Advisory
	security := false
	var field string
	module := "" // the collection's module stream (name:stream), "" for none
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "update":
				adv, security = &Advisory{Fixed: map[string]string{}, FixedArch: map[string]string{}}, attr(t, "type") == "security"
			case "collection":
				module = ""
			case "module":
				if attr(t, "name") != "" {
					module = attr(t, "name") + ":" + attr(t, "stream")
				}
			case "id", "severity":
				field = t.Name.Local
			case "reference":
				if adv != nil && attr(t, "type") == "cve" {
					if id := attr(t, "id"); id != "" {
						adv.CVEs = append(adv.CVEs, id)
					}
				}
			case "package":
				if adv != nil && installed[attr(t, "name")] {
					e := attr(t, "epoch")
					if e == "" {
						e = "0"
					}
					evr := e + ":" + attr(t, "version") + "-" + attr(t, "release")
					name := attr(t, "name")
					if module != "" {
						k := FixedKey(name, attr(t, "arch")) + "\x00" + module
						if adv.FixedModule == nil { // nil unless a module's: Amazon Linux's as before
							adv.FixedModule = map[string]string{}
						}
						if old, ok := adv.FixedModule[k]; !ok || CompareEVR(evr, old) > 0 {
							adv.FixedModule[k] = evr
						}
						break
					}
					// An advisory lists every architecture: keep the highest fix.
					if old, ok := adv.Fixed[name]; !ok || CompareEVR(evr, old) > 0 {
						adv.Fixed[name] = evr
					}
					k := FixedKey(name, attr(t, "arch"))
					if old, ok := adv.FixedArch[k]; !ok || CompareEVR(evr, old) > 0 {
						adv.FixedArch[k] = evr
					}
				}
			}
		case xml.CharData:
			if adv != nil && field != "" {
				s := strings.TrimSpace(string(t))
				switch field {
				case "id":
					adv.ID += s
				case "severity":
					adv.Severity += s
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "id", "severity":
				field = ""
			case "collection":
				module = ""
			case "update":
				if adv != nil && security && (len(adv.Fixed) > 0 || len(adv.FixedModule) > 0) {
					fn(*adv)
				}
				adv = nil
			}
		}
	}
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// CompareEVR compares two rpm "epoch:version-release" strings (a missing
// epoch is 0), as rpm does: -1, 0 or 1.
func CompareEVR(a, b string) int {
	ea, va, ra := splitEVR(a)
	eb, vb, rb := splitEVR(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := RPMVerCmp(va, vb); c != 0 {
		return c
	}
	return RPMVerCmp(ra, rb)
}

func splitEVR(s string) (epoch int, version, release string) {
	if e, rest, ok := strings.Cut(s, ":"); ok {
		epoch, _ = strconv.Atoi(e)
		s = rest
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

// RPMVerCmp is rpm's rpmvercmp: segments of digits compare as numbers,
// segments of letters as strings, digits beat letters, "~" sorts before
// anything (even the end), "^" after the end but before anything else.
func RPMVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	isSep := func(r byte) bool {
		return !(r < 128 && (unicode.IsLetter(rune(r)) || unicode.IsDigit(rune(r)))) && r != '~' && r != '^'
	}
	for len(a) > 0 || len(b) > 0 {
		for len(a) > 0 && isSep(a[0]) {
			a = a[1:]
		}
		for len(b) > 0 && isSep(b[0]) {
			b = b[1:]
		}
		// Tilde: sorts before everything.
		if strings.HasPrefix(a, "~") || strings.HasPrefix(b, "~") {
			if !strings.HasPrefix(a, "~") {
				return 1
			}
			if !strings.HasPrefix(b, "~") {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		// Caret: sorts after the end, before anything else.
		if strings.HasPrefix(a, "^") || strings.HasPrefix(b, "^") {
			if a == "" {
				return -1
			}
			if b == "" {
				return 1
			}
			if !strings.HasPrefix(a, "^") {
				return 1
			}
			if !strings.HasPrefix(b, "^") {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		digit := a[0] >= '0' && a[0] <= '9'
		seg := func(s string) (string, string) {
			i := 0
			for i < len(s) && ((digit && s[i] >= '0' && s[i] <= '9') || (!digit && s[i] < 128 && unicode.IsLetter(rune(s[i])))) {
				i++
			}
			return s[:i], s[i:]
		}
		sa, ra := seg(a)
		sb, rb := seg(b)
		if sb == "" { // different kinds: a number beats letters
			if digit {
				return 1
			}
			return -1
		}
		if digit {
			sa, sb = strings.TrimLeft(sa, "0"), strings.TrimLeft(sb, "0")
			if len(sa) != len(sb) {
				if len(sa) > len(sb) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
		a, b = ra, rb
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	}
	return 1
}
