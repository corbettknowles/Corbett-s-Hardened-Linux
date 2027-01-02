# CHL desktop licensing and artwork provenance

Corbett Knowles confirmed the following terms and design process on 2027-01-02 for Corbett’s Hardened Linux (CHL).

## Original code and configuration

Corbett Knowles licenses the original CHL code and configuration in the following packages under the GNU General Public License, version 3 only (`GPL-3.0-only`). The [full license](../../LICENSE) is included at the repository root.

| Package | CHL contributions covered by GPL-3.0-only |
| --- | --- |
| `chl-desktop-theme` | Original Graphite theme styles, settings and color schemes |
| `chl-sddm-deep-explorer` | Original QML login interface and SDDM configuration |
| `chl-xfce-defaults` | Original first-login and accessibility scripts, launchers, panel settings and desktop configuration |

## Artwork

Unless an individual asset is credited otherwise, Corbett Knowles drafts the designs for CHL artwork and wallpapers and directs AI tools to generate the images. This description applies to CHL artwork, including the following assets.

| Asset | Package | Installed paths |
| --- | --- | --- |
| Deep Space Explorer wallpaper | `chl-desktop-theme` | `/usr/share/backgrounds/chl/CHL-Deep-Space-Explorer.png` |
| Deep Space Explorer login background | `chl-sddm-deep-explorer` | `/usr/share/sddm/themes/chl-deep-explorer/assets/CHL-Deep-Space-Explorer.webp` |
| CHL start-menu logo | `chl-xfce-defaults` | `/usr/share/icons/hicolor/{48x48,64x64,128x128,256x256}/apps/hardened-start.png` and `/usr/share/pixmaps/hardened-start.png` |

Corbett Knowles licenses these wallpapers and the start-menu logo under `GPL-3.0-only` to the extent of the rights he can grant. The CHL name and logos identify the project. This copyright license grants no trademark rights.

## Upstream material

Existing third-party licenses and credits remain in effect. The Graphite window decorations include work by Olivier Fourdan and XFWM4 contributors. The desktop package declares `GPL-2.0-or-later` for this material and retains [the original credits](chl-desktop-theme/files/usr/share/licenses/chl-desktop-theme/xfwm4-AUTHORS) and [license text](chl-desktop-theme/files/usr/share/licenses/chl-desktop-theme/xfwm4-COPYING). The CHL design-process statement does not apply to those upstream assets or to third-party icons, fonts or themes.

## Recreating the package input

For release `1.2`, the signed archives contain the same original desktop files as release `1.1`, plus per-package `NOTICE` and `COPYING` files. The original declarations in release `1.1` remain part of the historical signed records.

From the repository root, supply a new output path in a separate build directory. For example, use `python3 -IBS Packaging/rc4/desktop-payload.py chl-desktop-theme /path/to/new/build/payload.tar`. The helper verifies every listed file and the resulting tarball against the selected package recipe. Use the matching PKGBUILD with that payload. The three original CHL package directories contain the editable source and distributed images.
