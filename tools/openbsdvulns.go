package tools

// package_vulns on OpenBSD (O2): the base system's errata not installed
// (syspatch -c), and the packages with a newer build in -stable (pkg_add
// -u -n). OpenBSD names no CVE for an erratum and publishes no
// vulnerability list for packages, so neither is matched against KEV, and
// a package is reported by version only.

import (
	"context"
	"fmt"
	"strings"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/hostenv"
)

func openbsdVulns(ctx context.Context) (map[string]any, []detect.PackageVuln, error) {
	src := hostSource()
	sp, serr := hostenv.OpenBSDSyspatch(ctx, src)
	pu, perr := hostenv.OpenBSDPkgUpdates(ctx, src)
	if serr != nil && perr != nil {
		return nil, nil, fmt.Errorf("cannot tell: %v; %v", serr, perr)
	}
	out := map[string]any{"ecosystem": "OpenBSD syspatch and packages", "upgrade_command": "syspatch && pkg_add -u"}
	rel := hostenv.OpenBSDRelease(ctx, src)
	if rel != "" {
		out["os"] = "OpenBSD " + rel
	}
	var partial []string // what could not be checked, as the other ecosystems say it
	if serr != nil {
		out["base_system"] = "cannot tell: " + serr.Error()
		partial = append(partial, "base system errata (syspatch) not checked: "+serr.Error())
	} else {
		out["errata_installed"] = len(sp.Installed)
		out["errata_missing"] = len(sp.Missing)
		if len(sp.Missing) > 0 {
			out["missing_errata"] = sp.Missing
			out["base_system"] = fmt.Sprintf("%d errata out for this release are not installed: run syspatch, then reboot if a kernel erratum is among them", len(sp.Missing))
		} else {
			out["base_system"] = "every erratum out for this release is installed"
		}
		if k, kerr := hostenv.OpenBSDKernelErratum(ctx, src); kerr != nil {
			out["kernel"] = "cannot tell whether a kernel erratum waits for a reboot: " + kerr.Error()
			partial = append(partial, "kernel reboot not checked: "+kerr.Error())
		} else {
			out["kernel_reboot_needed"] = k.Pending
			if k.Pending {
				// S-404-2: syspatch -r changes it too, so no "installed"
				out["kernel"] = fmt.Sprintf("the kernel errata changed at %s, after the last boot (%s): the running kernel is not the one on disk until a reboot",
					k.ChangedAt.UTC().Format("2006-01-02 15:04 UTC"), k.Booted.UTC().Format("2006-01-02 15:04 UTC"))
			} else {
				// N-404-2: says nothing of errata not installed (base_system does)
				out["kernel"] = "no kernel erratum changed since the last boot"
			}
		}
		if v := strings.ReplaceAll(rel, ".", ""); v != "" {
			out["errata_page"] = "https://www.openbsd.org/errata" + v + ".html"
		}
	}
	if perr != nil {
		out["packages"] = "cannot tell: " + perr.Error()
		partial = append(partial, "packages not checked: "+perr.Error())
	} else {
		out["packages_checked"] = pu.Checked
		out["outdated_packages"] = len(pu.Updates)
		if len(pu.Updates) > 0 {
			type outdated struct {
				Package   string `json:"package"`
				Version   string `json:"version"`
				Available string `json:"available"`
			}
			list := make([]outdated, 0, len(pu.Updates))
			for _, u := range pu.Updates {
				list = append(list, outdated{u.Name, u.Version, u.Available})
			}
			out["outdated"] = list
		}
		out["packages"] = "OpenBSD publishes no vulnerability list for packages: those with a newer build out are listed by version (-stable builds are mostly security fixes)"
	}
	if len(partial) > 0 {
		out["partial"] = strings.Join(partial, "; ")
	}
	return out, nil, nil
}
