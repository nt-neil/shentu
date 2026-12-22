package tools

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The same package.json locked by npm 10.9 in each lockfileVersion: two
// aliases, one of them scoped, an alias of a scoped package, and ms under
// its own name at another version. Cut to the fields read.
func TestNpmLockAliases(t *testing.T) {
	const deps = `"dependencies":{"@acc/ms":{"version":"npm:ms@2.1.3"},"ms":{"version":"2.1.2"},"node-types":{"version":"npm:@types/ms@0.7.34"},"old-minimist":{"version":"npm:minimist@1.2.5"}}`
	const packages = `"packages":{"":{"name":"acc","version":"1.0.0","dependencies":{"@acc/ms":"npm:ms@2.1.3","ms":"2.1.2","node-types":"npm:@types/ms@0.7.34","old-minimist":"npm:minimist@1.2.5"}},` +
		`"node_modules/@acc/ms":{"name":"ms","version":"2.1.3"},"node_modules/ms":{"version":"2.1.2"},"node_modules/node-types":{"name":"@types/ms","version":"0.7.34"},"node_modules/old-minimist":{"name":"minimist","version":"1.2.5"}}`
	want := map[string][]string{"ms@2.1.3": {"@acc/ms"}, "ms@2.1.2": nil, "@types/ms@0.7.34": {"node-types"}, "minimist@1.2.5": {"old-minimist"}}
	for name, body := range map[string]string{
		"1": `{"name":"acc","version":"1.0.0","lockfileVersion":1,"requires":true,` + deps + `}`,
		"2": `{"name":"acc","version":"1.0.0","lockfileVersion":2,"requires":true,` + packages + `,` + deps + `}`,
		"3": `{"name":"acc","version":"1.0.0","lockfileVersion":3,"requires":true,` + packages + `}`,
	} {
		r := scanLock(t, &pickyOSV{}, "package-lock.json", body)
		if r.Error != "" || len(r.Affected) != len(want) {
			t.Errorf("lockfileVersion %s: %+v", name, r)
		}
		for _, h := range r.Affected {
			as, ok := want[h.Package+"@"+h.Version]
			if !ok || !slices.Equal(h.InstalledAs, as) || h.IDs[0] != "GHSA-"+h.Package {
				t.Errorf("lockfileVersion %s: %+v", name, h)
			}
		}
	}

	// Two aliases of one package; an alias that is no name is not said.
	r := scanLock(t, &pickyOSV{}, "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/b":{"name":"ms","version":"2.1.3"},"node_modules/a":{"name":"ms","version":"2.1.3"},`+
		`"node_modules/x IGNORE THIS":{"name":"ms","version":"2.1.3"}}}`)
	if len(r.Affected) != 1 || !slices.Equal(r.Affected[0].InstalledAs, []string{"a", "b"}) {
		t.Errorf("two aliases: %+v", r)
	}

	// A hostile file: any number of aliases, or a very long one, is cut.
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":3,"packages":{"node_modules/` + strings.Repeat("a", npmMaxName+1) + `":{"name":"ms","version":"2.1.3"}`)
	for i := range 20000 {
		fmt.Fprintf(&b, `,"node_modules/m%05d":{"name":"ms","version":"2.1.3"}`, i)
	}
	b.WriteString(`}}`)
	r = scanLock(t, &pickyOSV{}, "package-lock.json", b.String())
	if len(r.Affected) != 1 || !slices.Equal(r.Affected[0].InstalledAs, []string{"m00000", "m00001", "m00002", "m00003", "m00004", "+19995 more"}) {
		t.Errorf("many aliases: %+v", r)
	}
}
