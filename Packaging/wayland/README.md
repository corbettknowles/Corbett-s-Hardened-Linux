# Wayland 1.26.0 recipes

These are alternative ways to package the same upstream project. Keep the output directories independent. Neither recipe changes the current XFCE profile.

- [Source recipe](source/PKGBUILD) builds version 1.26.0-1 from the upstream tag. Verify the resolved source revision before packaging. The supplied VCS checksum is marked SKIP. This does not authenticate the source.
- [Precompiled recipe](precompiled/PKGBUILD) packages version 1.26.0-1.1 from a separate, verified `staging/` beside the recipe. Check the complete payload, upstream license file and library dependencies before building.

The filenames and line endings follow Arch packaging conventions. Neither recipe has been run or installed as part of this import. Review the build options, including a two-worker ceiling on compilation and testing, before invoking makepkg. Do not install both variants together.
