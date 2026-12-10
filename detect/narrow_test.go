package detect

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/detect/sig"
)

// Signatures narrowed after the false positives of holdout v1 were counted
// (the requests themselves were not read): each with the attack forms it
// still catches and the ordinary writing it no longer takes. Every
// ordinary value here hits the signature as it was before.
func TestClassNarrowing(t *testing.T) {
	ss, err := sig.Load()
	if err != nil {
		t.Fatal(err)
	}
	m := NewMatcher(ss)
	hit := func(id, query string) bool {
		for _, h := range m.Match(Normalize(AccessRecord{Method: "GET", Path: "/index.php", Query: query})).Hits {
			if h.Signature == id {
				return true
			}
		}
		return false
	}
	cases := []struct {
		id                string
		attacks, ordinary []string
		givenUp           []string // attack forms the narrowing gives up, written in the limits document
	}{
		{
			id: "xss-script",
			attacks: []string{
				"u=javascript:alert(1)", "u=JavaScript:alert%601%60", "u=javascript://%0aalert(1)",
				"u=javascript:void(0)", "u=%20javascript:window.location=1", "u=javascript:alert%26%2340;1%26%2341;",
				"u=javascript:(alert)(1)", "u=javascript:/*x*/alert(1)",
				"q=%3Csvg/onload=alert(1)%3E", "q=%3Cimg%20src=x%20onerror%20=alert(1)%3E",
				"q=%3Cdetails%20open%20ontoggle=alert(1)%3E", "q=%3Cimg%20title=%22%3C%22%20src=x%20onerror=alert(1)%3E",
				"q=%3Cimg%20title=%22" + strings.Repeat("a", 2000) + "%22%20src=x%20onerror=alert(1)%3E",
				"u=javascript:-alert(1)", "u=javascript:%22%22;alert(1)", "u=javascript:1;alert(1)", "u=javascript:void+0",
				"u=javascript:%20new+Image().src=1", "u=javascript:+top%0aalert(1)", "u=javascript:+top%0d%0aalert(document.domain)",
				"u=javascript:+window+%0a+alert(1)", "u=javascript:+top%250aalert(1)", "u=javascript:%20throw+onerror=alert,1", "u=javascript:%20x=1",
			},
			ordinary: []string{
				"title=JavaScript:+The+Good+Parts", "title=javascript:+the+definitive+guide",
			},
		},
		{
			// Not narrowed: kept with base's reach, and a digit right before
			// union is taken too.
			id: "generic-sqli-union-select",
			attacks: []string{
				"id=-1+union+select+1,2,3", "id=1+UNION+ALL+SELECT+NULL,NULL", "id=1+union/**/select/**/user()",
				"sort=id+union+select+password", "fields=name+union+all+select+passwd", "id=null+union+select+password",
				"id=true+union+select+password", "id=1union+select+password", "q=trade+union+select+committee",
			},
		},
		{
			id: "ssrf-metadata",
			attacks: []string{
				"url=http://169.254.169.254/latest/meta-data/", "url=169.254.169.254/latest/meta-data/",
				"u=//169.254.169.254/", "u=http://x@169.254.169.254/", "u=http://metadata.google.internal/computeMetadata/v1/",
				"u=http://[fd00:ec2::254]/latest/", "u=http://169.254.170.2/v2/credentials",
				"u=https://example.com/go?to=http://100.100.100.200/latest/meta-data/", "u=http:%5c%5c169.254.169.254/",
				"u=http:/169.254.169.254/", "u=http:169.254.169.254/", "u=http://[::ffff:169.254.169.254]/", "cfg=host=169.254.169.254",
				"u=http://x.169.254.169.254.nip.io/", "u=http://app.169.254.169.254.sslip.io/", "u=http://x-169.254.169.254.sslip.io/",
			},
			ordinary: []string{
				"q=what+is+169.254.169.254", "comment=never+let+users+reach+metadata.google.internal+from+the+app",
			},
		},
		{
			id: "sqli-time-delay",
			attacks: []string{
				"id=1%27+and+sleep(5)--+", "id=(select+sleep(5))", "id=if(1=1,sleep(5),0)", "id=1;select+pg_sleep(5)",
				"id=sleep(5)", "id=1-sleep(5)", "id=1%27xor(sleep(5))xor%27", "id=1+or+1%3Esleep(5)",
				"id=1+and+benchmark(5000000,md5(1))", "id=1;begin+dbms_lock.sleep(5);end", "id=1;waitfor+delay+%270:0:5%27", "id=1;select+pg_catalog.pg_sleep(5)",
				"id=1;begin+dbms_session.sleep(5);end", "id=1;begin+sys.dbms_session.sleep(5);end", "id=1;select+%22pg_catalog%22.pg_sleep(5)",
				"id=1;select+pg_catalog/**/.pg_sleep(5)",
			},
			ordinary: []string{
				"q=time.sleep(1)+in+a+loop", "q=Thread.sleep(500)+vs+wait()", "code=%24this-%3Esleep(2)", "q=Carbon::sleep(1)",
			},
		},
		{
			id: "sqli-tautology",
			attacks: []string{
				"id=1%27+or+1=1--+", "id=1%27+OR+%271%27=%271", "u=admin%22+or+%22a%22=%22a",
				"id=1)+or+2=2", "u=a%27+and+%27x%27+like+%27x", "id=1%27+||+1=1", "id=1%27+or+0x1=0x1", "id=1%27+or+id=id--+", "u=a%22+or+name+like+name", "id=1)+or+id=id--+", "id=1)+or+id=id%23", "id=1)+or+a=a;", "id=1)+or+id=id)", "id=1)+or+id=id+and+1",
				"id=1)+or+id=id+limit+1", "id=x%27)+or+name=name+order+by+1", "id=1)+or+a=a+union+select+1", "id=1)+or+a=a%00",
				"id=1)+or+true=true", "id=1)+or+a=a+group+by+1", "id=1)+or+a=a+having+1", "id=1)+or+a=a+into+outfile", "id=1)+or+a=a+procedure+analyse()",
			},
			ordinary: []string{
				"note=(see+note)+and+size+=+large",
			},
			givenUp: []string{"id=1)+or+id=id"},
		},
	}
	for _, c := range cases {
		for _, q := range c.attacks {
			if !hit(c.id, q) {
				t.Errorf("%s missed %s", c.id, q)
			}
		}
		for _, q := range c.ordinary {
			if hit(c.id, q) {
				t.Errorf("%s hit ordinary %s", c.id, q)
			}
		}
		for _, q := range c.givenUp {
			if hit(c.id, q) {
				t.Errorf("%s now catches %s, given up in docs/attack-detection-limits.md: update it", c.id, q)
			}
		}
	}
}
