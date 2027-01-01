# Core exploit source (JER-AN20 target)

This directory contains the target-specific core exploit source used to produce `prebuilt/cve_v2.so`.
It is derived from the ionhw project and the CVE-2026-43499 GhostLock research code.

Build (from this directory, with Android NDK installed):

```bash
export ANDROID_NDK_HOME=/d/AndroidSdk/ndk/28.2.13676358
export PATH="/d/msys64/usr/bin:/d/msys64/mingw64/bin:$PATH"
make PROJECT=JER-AN20 API=24 EXP_NOSTATICPIE=1
# output: build/JER-AN20/bin/cve-2026-43499
# copy to ../../prebuilt/cve_v2.so
```

The build also uses `build/embed/cve_exp64_arm64` and `build/embed/hu_arm64` for embedded payloads.
Note: the Makefile rule for the convenience symlink may fail on Windows/MSYS; the ELF binary itself is still produced.
