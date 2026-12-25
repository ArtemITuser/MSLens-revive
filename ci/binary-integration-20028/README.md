# MS Lens 16.0.20729.20028 — SwipeRefreshLayout binary candidate

This isolated build directory is intentionally separate from the 20027 pipeline.

- Baseline is the signed GitHub release 16.0.20729.20027 and is pinned by SHA-256.
- New D8 input is the Android-runtime dependency bundle produced by workflow run 51666523396.
- The overlay migrates 19 androidx.swiperefreshlayout.widget classes to the 1.2.0 implementation.
- The old CircleImageView and its nested helper are retained because the new AAR adds an R.styleable attr that is absent from the Lens resource table.
- The version marker is 1.2.0-partial; do not treat it as a complete upstream AAR replacement.
- Static DEX compatibility checks run before APK assembly.
- Output is unsigned. Runtime testing on a device is not performed by this pipeline.
