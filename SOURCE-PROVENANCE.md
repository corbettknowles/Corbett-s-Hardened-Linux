# CHL package provenance · 25 December 2026

The distribution set contains **59 packages and 59 detached signatures**, covering 50 project trees and 24 PKGBUILDs. This record covers this set only. The unsigned kernel is excluded. **Corresponding-source review remains open.** The principal gaps are the original compile revisions for 11 packages, the relation between 28 KDE snapshots and release labels, and reconstruction of binary staging inputs.

## What was checked

* [PACKAGE-EVIDENCE.tsv](PACKAGE-EVIDENCE.tsv) binds each archive and its adjacent .sig to SHA-512 values and the verified signer fingerprint. Each of the 59 signatures verified against the local public key. Each recipe matched the SHA-256 in its package's .BUILDINFO. Package name, version, release, architecture and declared licenses came from .PKGINFO. The earlier two-host distribution record was compared with the retained archive bytes.
* [UPSTREAM.tsv](UPSTREAM.tsv) records the official repository pages checked against local origins and project records. Xfce links point to upstream GitLab. [SOURCE-MANIFEST.tsv](SOURCE-MANIFEST.tsv) distinguishes the revision supported by records from the selected Git object. A reachable project page alone cannot attest what was compiled.
* Each project snapshot was exported from the selected commit's tracked tree, checking blob identifiers and retaining links and executable bits. Tracked changes are supplied separately. The support archive records nested Xfce protocol revisions and D-Bus Broker wrap checkouts in support/nested.tsv. The latter are local candidates. The separate Fish archive supplies 165 registry crates checked against Cargo.lock and four Git source inputs. See support/fish-crates.tsv.
* The package labels in [LICENSES/REVIEW.tsv](LICENSES/REVIEW.tsv) were compared with upstream notice filenames and SPDX headers. A literal match is only a lead. An absent match can indicate a prose license, a different version qualifier or a genuine discrepancy. [LICENSES/INDEX.tsv](LICENSES/INDEX.tsv) indexes 650 source and package records. Consult the original headers even when the same project contains multiple licenses.

## Evidence by package family

| Group | Available evidence and limits |
|---|---|
| 15 native recipes | Each contains the selected commit in a comment covered by the recipe hash. This includes Konsole v26.12.0, KPty v6.29.0 and the three Xfce records identified by abbreviated Git IDs. For JetBrains Mono v2.304 all 32 packaged fonts matched tracked Git blobs. A recipe comment documents intent, not an independent compile attestation. |
| Dolphin, GDM and libgdm, both Shiboken packages | Source records resolve to the selected Git objects. Shiboken runtime and generator use the Qt for Python v6.12.1 tree. Dolphin is a 27.03.70 development snapshot. GDM uses the 51.2 tree. |
| 28 split KDE Frameworks packages | The packaging and separate build inventory agree on all 28 July revisions. All differ from the local v6.29.0 tag commits. Source comparisons for the isolated KConfig, KCrash, KFileMetaData, KIO and Sonnet builds found no tracked content differences. Confirm each remaining binary's origin and version label before citing an exact upstream release. KPty has a separate recipe. |
| D-Bus, D-Bus Broker, systemd and Pacman families | 11 records lack independent compile pins. The supplied commits are candidate source, including local systemd v263 and Pacman v7.1.0 tags. D-Bus and Broker checkouts are later than dbus-1.16.0 and v37 respectively. Recover original build revisions and patch records before treating them as exact. dbus-units is a dependency-only package. dbus-broker-units adds service aliases. |

## Build inputs and modifications

Download the archive and PKGBUILD named in the manifest, then [CHL-build-materials.tar.zst](Sources/CHL-build-materials.tar.zst). In an isolated work directory unpack each with tar --zstd -xf followed by its filename. Compare support/configuration.tsv, support/configuration, support/environment and support/Packaging with the selected recipe. The records contain selected CMake or Meson options, build-environment package lists, retained packaging helpers, payload maps and hook inputs. JetBrains Mono is a font payload. The separate KDE configuration variants share a project name.

Use the recorded build tool and target options for each source. Stage outputs in an isolated installation root before packaging. The original recipes consume retained installation trees or prebuilt payload tar files. The recipes alone cannot regenerate those inputs. Packaging/Methods preserves selected staging and packaging scripts as text for review, including ELF path adjustment, payload selection and recipe generation. Local prefixes are replaced by neutral markers such as @WORKSPACE@ and @KF_PREFIX@. These records need the corresponding directory layout and intermediate manifests. The binary payload tar files and complete historic environments are not included. No rebuild or reproducibility test was performed.

* [Xfce Session](Patches/xfce4-session.patch) sets the installed iceauth executable path. [GDM](Patches/gdm.patch) removes automatic SSH agent startup. [D-Bus](Patches/dbus.patch) records local legacy-configuration, runtime-directory and bus UID changes. Its use in the older distributed binaries remains unconfirmed. Review each patch at the listed revision using git apply --check before applying it in a separate tree. “None identified” means no separate patch was found in the examined records.
* The KDE file map, exclusions and rebuild excerpts are under support/kf6. Staging adjusted development paths and excluded optional bindings and a Flatpak provider. These packaging choices differ from source patches. Fish and Konsole retain inactive upstream Flatpak-related code.
* [OMISSIONS.tsv](OMISSIONS.tsv) lists one KIO and six systemd upstream test files withheld under the publication privacy filter. All seven direct upstream responses matched the original Git blobs by SHA-512. For a complete upstream test tree, obtain those individual files and verify their hashes at the listed relative paths, or retrieve the listed commit from upstream Git and check out its tree. The included archives omit those fixtures.

## Signing and verification

The maintainer signs completed pacman archives separately. The audit used GnuPG detached verification with automatic key retrieval disabled. Independently verify fingerprint **0E5194BE7FA32170FF43B481DE49BCEA33F64DB6** with the maintainer. With a trusted public key, run the following from the package directory, replacing ARCHIVE with its full filename.

    gpg --verify ARCHIVE.sig ARCHIVE
    sha512sum ARCHIVE ARCHIVE.sig

Compare both hashes with PACKAGE-EVIDENCE.tsv. From the documentation root, use the following after downloading the complete set.

    sha512sum -c SHA512SUMS

The checksum list covers the shared publication files other than itself. It is an integrity record, not a package signature. The 13 original **Unknown Packager** values remain in dbus, dbus-broker, dbus-broker-units, dbus-daemon-units, dbus-docs, dbus-units, gdm, libgdm, pacman, systemd, systemd-libs, systemd-sysvcompat, systemd-ukify. These archives still have valid detached signatures. No package was edited or re-signed.

## Outstanding redistribution review

Obtain any missing compile records, staging scripts and exact matching source for the affected binaries. Check that recipients can obtain the complete preferred form for modification and all necessary build, installation and relinking materials under each applicable license. Where necessary, provide missing materials alongside the packages. Keep exact snapshots available for the required period. A general repository link alone cannot establish correspondence.

Review the shared KDE license labels against individual file terms, the Qt generator exception and runtime terms separately, Fish's bundled dependencies, documentation, icons, branding and license exceptions. The inclusion of a license text does not establish that it governs every file. Commercial terms require separate authorization where applicable. This inventory makes no assertion of complete license compliance.

See [third-party notices and source retrieval](THIRD-PARTY-NOTICES.md) for access instructions and the project contact route.
