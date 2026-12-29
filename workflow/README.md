# CHL RC1 workflow operations

Run `python3 workflow/check-candidate.py` from a fresh checkout for offline source checks. The local queue below uses the original internal RC4 job identifiers.

Run from the project root as the development user. The tools use standard Python and a private local job file in `workflow/state/rc4.json`. Review its explicit argument vectors and working directories before running. Do not execute a configuration from an unknown source. Tasks run without a shell, elevation or interactive input. The worker never edits shell startup files.

| Command | Result |
| --- | --- |
| `workflow/chl-status` | Current worker, holds and prior outcomes |
| `workflow/chl-queue` | Ordered stages with descriptions and prerequisites |
| `workflow/chl-next` | First incomplete stage or manual hold |
| `workflow/chl-run baseline native` | Validate pinned sources and all current package file digests. Skip unchanged successful checks |
| `workflow/chl-resume` | Clear a pause, recheck changed inputs and continue to the next hold |
| `workflow/chl-pause` | Request a pause between stages without disrupting the current stage |
| `workflow/chl-verify baseline` | Force the baseline check. Omit the name to repeat all checks including archive reads |
| `workflow/chl-logs` | Display dated record locations. An optional job name filters results |
| `workflow/chl-handoff` | Display the handoff guide and current status |
| `workflow/chl-paths` | Show local roots and private inventory locations |
| `workflow/chl-storage` | Read free space for the WSL root, C and B. A low or missing mount exits 2 |

Each stage stores a unique event with UTC time, job definition, input fingerprint, log path and completion status. The worker fsyncs and atomically publishes event files. A file lock prevents concurrent workers. If interrupted, a running job without its worker is treated as interrupted. Review logs and use resume. Only the read-only checks defined here are safe to retry. A changed input fingerprint or altered log invalidates a checkpoint. Changing file content in place with spoofed metadata is outside the incremental check. Use full verification before building.

Source downloads belong under `cache/sources` with verified immutable digests. Keep mutable outputs in separate package and run directories. Require space preflight immediately before extraction or any build. The workstation uses a conservative C floor of 25 GiB, B floor of 24 billion bytes and WSL floor of 19.5 billion bytes. Check actual peak demand separately. These floors do not reserve space or guarantee sufficient room. Keep total intensive jobs at two or fewer.

## Retention

Review by calendar date three months after generation. A date is only an eligibility check. Retain releases, known-good recovery images, source revisions, recipes, patches, package signatures, configurations, licensing, diagnostic records and signing material. Keep active and unidentified materials. For expired staging, temporary outputs, old download caches and superseded candidates, compare the full archive and its required metadata with the development backup, check readability and references and record the result before any authorized removal. Failed newer candidates require separate evidence of obsolescence. One-time exceptions never become automatic cleanup rules. No removal command is included.

## Returning space to Windows

Deleting Linux files does not establish a change in the host VHDX allocation. Measure both systems. Before a separate authorized compaction, confirm a recoverable backup and the exact registered Arch VHDX path, stop jobs and close all Arch sessions. From a separate Windows session stop the intended distribution and confirm that its VHDX is offline and unlocked. If any client reopens it, stop. Use Windows DiskPart in an elevated terminal to select only that verified VHDX file, inspect the selected virtual disk, then compact the detached dynamic VHDX. Never select a physical disk. Record the exit status, before and after allocation and C free space. Reopen Arch and verify mounts, development paths and checks. Do not compact a live disk, unregister or reformat a distribution, or force-stop unrelated sessions.
