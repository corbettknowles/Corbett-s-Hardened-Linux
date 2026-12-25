# Corbett Hardened Linux · third-party notices

This inventory covers the 59 signed CHL package archives listed in [the source manifest](SOURCE-MANIFEST.tsv). It excludes the withheld kernel. CHL is independently developed and has no affiliation with the upstream projects named here. Their authors and other rights holders retain their copyrights. Names and marks belong to their respective owners. CHL's project license does not supersede the licenses that accompany third-party software.

A verified CHL signature authenticates a package to the signing key. It implies no endorsement or certification by the upstream developers. Check the key fingerprint through an independent maintainer channel before trusting a signature.

## Obtaining source and notices

1. Find the package and version below. In [SOURCE-MANIFEST.tsv](SOURCE-MANIFEST.tsv), follow its source archive and PKGBUILD paths relative to this directory. The [SourceForge distribution](https://sourceforge.net/projects/hardened-arch/files/Packages/Licensing-and-Source-Provenance/) and [GitHub repository](https://github.com/corbettknowles/Corbett-s-Hardened-Linux) are the distribution locations. Use SourceForge if the signed GitHub update is pending.
2. Download the listed source snapshot, its patch where present and [the shared build materials](Sources/CHL-build-materials.tar.zst). Fish also has [Cargo inputs](Sources/Fish-Cargo-inputs.tar.zst). Packaging/Methods preserves staging scripts as reference text. Keep the internal paths when checking [SHA512SUMS](SHA512SUMS).
3. Consult [source provenance and open issues](SOURCE-PROVENANCE.md) before relying on any snapshot as corresponding source. [OMISSIONS.tsv](OMISSIONS.tsv) provides individual verified upstream links and hashes for seven omitted test files. Report missing materials through the [project issue tracker](https://github.com/corbettknowles/Corbett-s-Hardened-Linux/issues) with the archive name, version and missing input. Do not include private records.

## Package and project index

License labels reproduce the package declarations. Commas separate fields. These labels do not determine the terms of every file or grant a commercial license. Consult the individual copyrights, licensing headers and exceptions in the sources, the linked notice collections and the [license comparison](LICENSES/REVIEW.tsv). The [notice index](LICENSES/INDEX.tsv) associates each original record with a SHA-512 digest. Supplemental reference copies in LICENSES/Reference come from the Arch SPDX license collection.

| Package | Version and release | Official project repository | Declared license labels | Text and attribution |
|---|---|---|---|---|
| attica | 6.29.0-1.1 | [attica](https://invent.kde.org/frameworks/attica) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/attica.txt) |
| dbus | 1.16.99.alpha-1.1 | [dbus](https://gitlab.freedesktop.org/dbus/dbus) | AFL-2.1 OR GPL-2.0-or-later | [Notices](LICENSES/dbus.txt) |
| dbus-broker | 37-3.1 | [dbus-broker](https://github.com/bus1/dbus-broker) | GPL-3.0-or-later | [Notices](LICENSES/dbus-broker.txt) |
| dbus-broker-units | 37-3.1 | [dbus-broker](https://github.com/bus1/dbus-broker) | GPL-3.0-or-later | [Notices](LICENSES/dbus-broker.txt) |
| dbus-daemon-units | 1.16.99.alpha-1.1 | [dbus](https://gitlab.freedesktop.org/dbus/dbus) | AFL-2.1 OR GPL-2.0-or-later | [Notices](LICENSES/dbus.txt) |
| dbus-docs | 1.16.99.alpha-1.1 | [dbus](https://gitlab.freedesktop.org/dbus/dbus) | AFL-2.1 OR GPL-2.0-or-later | [Notices](LICENSES/dbus.txt) |
| dbus-units | 37-3.1 | [dbus-broker](https://github.com/bus1/dbus-broker) | CC0-1.0 | [Notices](LICENSES/dbus-broker.txt) |
| dolphin | 27.03.70-1.1 | [dolphin](https://invent.kde.org/system/dolphin) | GPL-2.0-or-later, LGPL-2.0-or-later | [Notices](LICENSES/dolphin.txt) |
| fish | 4.10.0-1.1 | [fish-shell](https://github.com/fish-shell/fish-shell) | GPL-2.0-only, BSD-3-Clause, ISC, MIT, PSF-2.0 | [Notices](LICENSES/fish-shell.txt) |
| gdm | 51.2-1.1 | [gdm](https://gitlab.gnome.org/GNOME/gdm) | GPL-2.0-or-later | [Notices](LICENSES/gdm.txt) |
| gtk-layer-shell | 0.8.2-1.1 | [gtk-layer-shell](https://github.com/wmww/gtk-layer-shell) | LGPL-3.0-or-later, MIT | [Notices](LICENSES/gtk-layer-shell.txt) |
| kbookmarks | 6.29.0-1.1 | [kbookmarks](https://invent.kde.org/frameworks/kbookmarks) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kbookmarks.txt) |
| kcmutils | 6.29.0-1.1 | [kcmutils](https://invent.kde.org/frameworks/kcmutils) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kcmutils.txt) |
| kcodecs | 6.29.0-1.1 | [kcodecs](https://invent.kde.org/frameworks/kcodecs) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kcodecs.txt) |
| kcolorscheme | 6.29.0-1.1 | [kcolorscheme](https://invent.kde.org/frameworks/kcolorscheme) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kcolorscheme.txt) |
| kcompletion | 6.29.0-1.1 | [kcompletion](https://invent.kde.org/frameworks/kcompletion) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kcompletion.txt) |
| kconfig | 6.29.0-1.1 | [kconfig](https://invent.kde.org/frameworks/kconfig) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kconfig.txt) |
| kconfigwidgets | 6.29.0-1.1 | [kconfigwidgets](https://invent.kde.org/frameworks/kconfigwidgets) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kconfigwidgets.txt) |
| kcoreaddons | 6.29.0-1.1 | [kcoreaddons](https://invent.kde.org/frameworks/kcoreaddons) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kcoreaddons.txt) |
| kcrash | 6.29.0-1.1 | [kcrash](https://invent.kde.org/frameworks/kcrash) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kcrash.txt) |
| kdbusaddons | 6.29.0-1.1 | [kdbusaddons](https://invent.kde.org/frameworks/kdbusaddons) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kdbusaddons.txt) |
| kfilemetadata | 6.29.0-1.1 | [kfilemetadata](https://invent.kde.org/frameworks/kfilemetadata) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kfilemetadata.txt) |
| kguiaddons | 6.29.0-1.1 | [kguiaddons](https://invent.kde.org/frameworks/kguiaddons) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kguiaddons.txt) |
| ki18n | 6.29.0-1.1 | [ki18n](https://invent.kde.org/frameworks/ki18n) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/ki18n.txt) |
| kiconthemes | 6.29.0-1.1 | [kiconthemes](https://invent.kde.org/frameworks/kiconthemes) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kiconthemes.txt) |
| kio | 6.29.0-1.1 | [kio](https://invent.kde.org/frameworks/kio) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kio.txt) |
| kitemviews | 6.29.0-1.1 | [kitemviews](https://invent.kde.org/frameworks/kitemviews) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kitemviews.txt) |
| kjobwidgets | 6.29.0-1.1 | [kjobwidgets](https://invent.kde.org/frameworks/kjobwidgets) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kjobwidgets.txt) |
| knewstuff | 6.29.0-1.1 | [knewstuff](https://invent.kde.org/frameworks/knewstuff) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/knewstuff.txt) |
| knotifications | 6.29.0-1.1 | [knotifications](https://invent.kde.org/frameworks/knotifications) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/knotifications.txt) |
| konsole | 26.12.0-1.1 | [konsole](https://invent.kde.org/utilities/konsole) | GPL-2.0-or-later, LGPL-2.0-only, MIT | [Notices](LICENSES/konsole.txt) |
| kparts | 6.29.0-1.1 | [kparts](https://invent.kde.org/frameworks/kparts) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kparts.txt) |
| kpty | 6.29.0-1.1 | [kpty](https://invent.kde.org/frameworks/kpty) | LGPL-2.0-or-later | [Notices](LICENSES/kpty.txt) |
| kservice | 6.29.0-1.1 | [kservice](https://invent.kde.org/frameworks/kservice) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kservice.txt) |
| ktextwidgets | 6.29.0-1.1 | [ktextwidgets](https://invent.kde.org/frameworks/ktextwidgets) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/ktextwidgets.txt) |
| kwidgetsaddons | 6.29.0-1.1 | [kwidgetsaddons](https://invent.kde.org/frameworks/kwidgetsaddons) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kwidgetsaddons.txt) |
| kwindowsystem | 6.29.0-1.1 | [kwindowsystem](https://invent.kde.org/frameworks/kwindowsystem) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kwindowsystem.txt) |
| kxmlgui | 6.29.0-1.1 | [kxmlgui](https://invent.kde.org/frameworks/kxmlgui) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/kxmlgui.txt) |
| libgdm | 51.2-1.1 | [gdm](https://gitlab.gnome.org/GNOME/gdm) | GPL-2.0-or-later | [Notices](LICENSES/gdm.txt) |
| libxfce4ui | 4.21.11.dev.r26.g5b1ccb4a14-1.1 | [libxfce4ui](https://gitlab.xfce.org/xfce/libxfce4ui) | LGPL-2.0-or-later, GPL-2.0-or-later | [Notices](LICENSES/libxfce4ui.txt) |
| libxfce4util | 4.21.2.dev.r3.g820114d816-1.1 | [libxfce4util](https://gitlab.xfce.org/xfce/libxfce4util) | LGPL-2.0-or-later, GPL-2.0-or-later | [Notices](LICENSES/libxfce4util.txt) |
| libxfce4windowing | 4.21.0.dev.r9.ge405357240-1.1 | [libxfce4windowing](https://gitlab.xfce.org/xfce/libxfce4windowing) | LGPL-2.1-or-later | [Notices](LICENSES/libxfce4windowing.txt) |
| pacman | 7.1.0-1.1 | [pacman](https://gitlab.archlinux.org/pacman/pacman) | GPL-2.0-or-later | [Notices](LICENSES/pacman.txt) |
| shiboken6 | 6.12.1-2.1 | [pyside-setup](https://code.qt.io/cgit/pyside/pyside-setup.git) | GPL-3.0-only, LGPL-3.0-only, LicenseRef-Qt-Commercial, Qt-GPL-exception-1.0 | [Notices](LICENSES/pyside-setup.txt) |
| shiboken6-generator | 6.12.1-2.1 | [pyside-setup](https://code.qt.io/cgit/pyside/pyside-setup.git) | GPL-3.0-only, LGPL-3.0-only, LicenseRef-Qt-Commercial, Qt-GPL-exception-1.0 | [Notices](LICENSES/pyside-setup.txt) |
| solid | 6.29.0-1.1 | [solid](https://invent.kde.org/frameworks/solid) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/solid.txt) |
| sonnet | 6.29.0-1.1 | [sonnet](https://invent.kde.org/frameworks/sonnet) | LGPL-2.0-only, LGPL-3.0-only | [Notices](LICENSES/sonnet.txt) |
| systemd | 263-1.1 | [systemd](https://github.com/systemd/systemd) | LGPL-2.1-or-later, CC0-1.0, GPL-2.0-or-later, MIT-0 | [Notices](LICENSES/systemd.txt) |
| systemd-libs | 263-1.1 | [systemd](https://github.com/systemd/systemd) | LGPL-2.1-or-later, CC0-1.0, GPL-2.0-or-later WITH Linux-syscall-note | [Notices](LICENSES/systemd.txt) |
| systemd-sysvcompat | 263-1.1 | [systemd](https://github.com/systemd/systemd) | LGPL-2.1-or-later | [Notices](LICENSES/systemd.txt) |
| systemd-ukify | 263-1.1 | [systemd](https://github.com/systemd/systemd) | LGPL-2.1-or-later | [Notices](LICENSES/systemd.txt) |
| ttf-jetbrains-mono | 2.304-1.1 | [JetBrainsMono](https://github.com/JetBrains/JetBrainsMono) | OFL-1.1 | [Notices](LICENSES/JetBrainsMono.txt) |
| xfce4-panel | 4.21.4.dev.r8.g50cc65dacb-1.1 | [xfce4-panel](https://gitlab.xfce.org/xfce/xfce4-panel) | GPL-2.0-or-later, LGPL-2.1-or-later | [Notices](LICENSES/xfce4-panel.txt) |
| xfce4-session | 4.21.3.dev.r5.g6e9f78ef82-1.1 | [xfce4-session](https://gitlab.xfce.org/xfce/xfce4-session) | GPL-2.0-or-later | [Notices](LICENSES/xfce4-session.txt) |
| xfce4-settings | 4.21.4.dev.r7.gbcc4144dc3-1.1 | [xfce4-settings](https://gitlab.xfce.org/xfce/xfce4-settings) | GPL-2.0-or-later, LGPL-2.0-or-later, MIT | [Notices](LICENSES/xfce4-settings.txt) |
| xfce4-whiskermenu-plugin | 2.10.0.dev.r65.g932bda9824-1.1 | [xfce4-whiskermenu-plugin](https://gitlab.xfce.org/panel-plugins/xfce4-whiskermenu-plugin) | GPL-2.0-or-later | [Notices](LICENSES/xfce4-whiskermenu-plugin.txt) |
| xfconf | 4.21.3.dev.r9.g363eabbcac-1.1 | [xfconf](https://gitlab.xfce.org/xfce/xfconf) | LGPL-2.0-or-later, GPL-2.0-or-later | [Notices](LICENSES/xfconf.txt) |
| xfdesktop | 4.21.2.dev.r13.gb335f056af-1.1 | [xfdesktop](https://gitlab.xfce.org/xfce/xfdesktop) | GPL-2.0-or-later | [Notices](LICENSES/xfdesktop.txt) |
| xfwm4 | 4.21.0.dev.r4.gd7812add5b-1.1 | [xfwm4](https://gitlab.xfce.org/xfce/xfwm4) | GPL-2.0-or-later | [Notices](LICENSES/xfwm4.txt) |
