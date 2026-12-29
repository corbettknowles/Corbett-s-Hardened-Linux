# CHL local development handoff

Use the repository root as the working directory. Run `workflow/chl-status`, `workflow/chl-next` and `workflow/chl-storage` first. The internal RC4 record for RC1 is under `engineering/private`. A fresh clone will need its own verified inputs and private workflow configuration. No AI service, credential or network connection is required to inspect this workstation's queue.

## Resume limits

`workflow/chl-resume` runs pending, approved local checks sequentially. A hold exits with status 2. The runner cannot sign packages, change policy, recover storage, build an ISO or install a VM. Those stages deliberately have no executable commands until their prerequisites are reviewed. A passing package digest check alone does not establish signature trust, bootability or login functionality.

Keep independent repositories, Git worktrees and their build trees in their existing locations. Consult the private directory map before using older scripts. Never run an old builder against a moved directory without verifying its resolved paths, privileges and output location.

## Development record

- The source baselines under `builder/rc4`, `installer/rc4`, `configs/rc4` and `Packaging/rc4` are review copies. The RC1 label and default version are applied to the internal RC4 sources. Review workstation paths before use. They are not a release or a self-contained build kit.
- Current packaging recipes consume exact local payload archives. Review file manifests and preserve those archives in the existing private staging area. Do not regenerate them from a checkout and assume byte identity.
- Keep the existing branch and commit history. Use branch `RC1` for the 1.10 Alpha candidate. Reserve a signed release tag for an accepted build. Review and sign locally before any publication. Never stage a whole checkout without reviewing the file list.
- Local notes and logs are private. See [workflow operations](workflow/README.md).
