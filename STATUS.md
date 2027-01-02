# Corbett’s Hardened Linux XFCE 1.10 Alpha RC1

**RC1 is the official candidate tracking branch.** It carries forward the internal RC4 baseline. This is a source checkpoint. There is no validated RC1 ISO or installed-target result yet.

## What changed

- The builder now defaults to `1.10-alpha-rc1`. Its embedded notice and the installer text identify RC1. Existing `rc4` source paths, internal identifiers and historical verification records identify the original development series.
- The branch includes the Qt installer source, package selections and desktop ownership records, three desktop packaging inputs and the local verification tools. The [desktop licensing record](Packaging/rc4/DESKTOP-LICENSING.md) covers the signed release 1.2 revisions and explains how to reproduce their payloads from the tracked files.
- The two [Wayland recipes](Packaging/wayland/README.md) are separate packaging work. Neither is added to the current desktop selection.

## Verification and open work

From the repository root run `python3 workflow/check-candidate.py` with Python 3 and Bash. This checks source consistency without importing the builder or running an installer. See [workflow operations](workflow/README.md) for local package checks.

1. Resolve the missing SELinux context on the reference policy file-context database in isolated staging. The last internal build stopped during label lookup. Preserve enforcement, PAM checks and the existing policy.
2. Verify package signatures, dependency resolution, installed file ownership, policy labels and the signed kernel and matching initramfs again before building. Keep the two-job limit.
3. Complete a fresh isolated build. Test live desktop startup and a separate persistent installation with authenticated login, accessibility, updates and rollback. Neither environment is accepted on source checks alone.
4. Review the draft installation notice before release. Preserve the desktop license notices, project branding and upstream attribution in future revisions.

Do not treat the repository as an installation channel. The branch carries no new signed package set, release tag or ISO.
