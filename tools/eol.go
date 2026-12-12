package tools

import (
	"strings"
	"time"
)

// EndOfSupport is a release past its vendor's support: the security feed
// may lack every advisory published since, so finding none there is not
// "no vulnerabilities". Each date is the vendor's own, with its page.
type EndOfSupport struct {
	Release string `json:"release"` // as said to the operator, "Debian 11"
	Ended   string `json:"ended"`   // the last day of support, YYYY-MM-DD
	What    string `json:"what"`    // which support ended
	Source  string `json:"source"`  // the vendor's announcement
	// Extended is the paid support whose fixes continue past Ended (RHEL 7's
	// ELS), "" when none is counted on here.
	Extended string `json:"extended,omitempty"`
}

// endOfSupport by os-release ID and VERSION_ID, or ID and the major
// version for a release whose minor versions all end together (RHEL 7.0 to
// 7.9). Debian 11's date is the end
// of its LTS, not of the security team's support (2024-08-14): LTS kept
// publishing fixes (DLAs) into the feed until then.
var endOfSupport = map[[2]string]EndOfSupport{
	{"debian", "11"}: {"Debian 11", "2026-08-31", "Debian's long-term support (LTS)",
		"https://www.debian.org/News/2026/20260831", ""},
	{"ubuntu", "20.04"}: {"Ubuntu 20.04 LTS", "2025-05-31", "standard support (security fixes continue only for Ubuntu Pro subscribers, ESM)",
		"https://ubuntu.com/20-04", ""},
	{"amzn", "2018.03"}: {"Amazon Linux AMI 2018.03 (Amazon Linux 1)", "2023-12-31", "all support",
		"https://aws.amazon.com/amazon-linux-ami/", ""},
	{"rhel", "7"}: {"Red Hat Enterprise Linux 7", "2024-06-30", "maintenance support",
		"https://access.redhat.com/support/policy/updates/errata", "Red Hat's Extended Life Cycle Support (ELS)"},
	{"centos", "7"}: {"CentOS Linux 7", "2024-06-30", "all support",
		"https://blog.centos.org/2023/04/end-dates-are-coming-for-centos-stream-8-and-centos-linux-7/", ""},
}

// eolNow is the clock endOfSupportFor reads (the tests set it).
var eolNow = time.Now

// endOfSupportFor is the release's end of support once it is past, else
// nil. The date is read in UTC: the end date is supported all day, and from
// 00:00:00 UTC the next day on it is past (a host east of UTC says so some
// hours later in its own day, one west some hours earlier: under a day).
func endOfSupportFor(osr map[string]string) *EndOfSupport {
	e, ok := endOfSupport[[2]string{osr["ID"], osr["VERSION_ID"]}]
	if !ok && (osr["ID"] == "rhel" || osr["ID"] == "centos") {
		major, _, _ := strings.Cut(osr["VERSION_ID"], ".")
		e, ok = endOfSupport[[2]string{osr["ID"], major}]
	}
	if !ok {
		return nil
	}
	end, err := time.Parse(time.DateOnly, e.Ended)
	if err != nil || !eolNow().UTC().After(end.AddDate(0, 0, 1)) {
		return nil
	}
	return &e
}
