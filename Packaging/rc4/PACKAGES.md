# RC1 package additions

The [verification table](PACKAGE-EVIDENCE.tsv) covers the six CHL package pairs added to [Packages](../../Packages/). The December 25 records at repository root describe the earlier distribution set.

Each adjacent PKGBUILD matches its signed archive's .BUILDINFO. The [desktop revisions](DESKTOP-LICENSING.md) can be packaged from tracked files. The following three recipes use existing compiled payloads. They require the exact payload tarballs identified by the recipe checksums. They do not rebuild the software from source. Corresponding source and reproducibility review remain open.

* sudo 1.9.17.p2-6.1 includes PAM login support, Linux audit, SELinux and OpenSSL 4. The sudo and sudo-i PAM services use the same reviewed system-auth stack. The package ships root-owned sudo at 4755 and sudoers at 0440.
* Nano 9.4-1.1 includes the console editor, rnano and the reviewed Arch nanorc defaults.
* selinux-refpolicy 2.20260922-1.1 contains the December 22 RC3 policy output packaged on December 27. The package version retains the source date. The compiled format is policy.35. The builder verifies the CHL signer, archive SHA-256, policy binary and three context files for both live and installed systems. A different archive with the same version is rejected.

The login mappings remain root to root and the default to user_u. These packages introduce no role grants. Enforcing desktop login and authenticated administrative transitions require separate VM validation.

## Desktop license revisions

Release 1.2 adds the full GPLv3 text and a package-specific attribution notice to each desktop package. The 166 previous payload files are unchanged. The signed revisions use chl-desktop-theme 1.10-1.2, chl-sddm-deep-explorer 1.0-1.2 and chl-xfce-defaults 1.10-1.2. Install the theme and XFCE defaults together to satisfy the exact dependency.
