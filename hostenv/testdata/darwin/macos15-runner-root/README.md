# macos15-runner-root: recorded on a GitHub-hosted macos-15 runner, as root

Recorded by the `macos-facts` workflow (`sudo ./hostfacts -record fixture`) on a
throwaway GitHub macos-15 runner (arm64, macOS 15.8.2 build 24H232), at the head
of PR #380 (7c7ce45b, the same code as integ c7390d05), run 47618952206. Before
recording, the job started sshd and made one failed login (`nosuchuser` from
127.0.0.1), so `auth_events` has something to count.

Masked by the recorder: the runner's account (`user1`), its own scripts and logs
(`/Users/user1/redactedN`), every address but loopback (the runner's own as
10.0.0.1, remotes in 198.51.100.0/24), UUIDs (boot, build, images). Every blob
was read before it was added; none holds an account, host name, internal
address or token of ours or GitHub's.

What is on the host and not ours: the image's tooling (Veertu Anka add-ons and
the `anka` sudoers entry, GitHub's hosted-compute-agent, the AWS session
manager plugin), Xcode 16.0–26.3, Chrome, Chrome for Testing, Edge, Firefox,
Safari and PowerShell. SIP, FileVault, the application firewall and pf are off
on this image.

Known recorder artefact: in Firefox's Info.plist two code-signing OIDs read
as `1.2.840.113635.198.51.100.12` (`1.2.840.113635.100.6.2.6`, the
intermediate) and `1.2.840.113635.198.51.100.13` (`1.2.840.113635.100.6.1.13`,
the leaf): their tails were taken for IPv4 addresses. No fact reads them.

One change after recording: `log show`'s `--start` was recorded as the
runner's local time, `2026-12-05 05:39:40`; the runner's zone is UTC (it is
`recorded_at` less 25 hours), and shentu now asks it in UTC with the zone
written out, so the manifest has it as `2026-12-05 05:39:40+0000`, the same
time. Without the zone, a replay on a Mac in another time zone asked another
command and read `auth_events` as not recorded.
