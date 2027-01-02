---
"herkos": patch
---

Security: bump launch-editor 2.14.1 → 2.14.2 (clears GHSA-698v-4r3x-3vcv, GHSA-r825-w8mm-5pxw and GHSA-587h-7wmj-h5pm, arbitrary command execution through editor CLI handling on Windows; dev-only chain via @changesets/cli, lockfile-only) and semver 7.8.5 → 7.8.6 (clears GHSA-rfgr-cjwv-66j6, ReDoS in range parsing; lockfile-only). tsup moves 8.3.5 → 8.5.1, and esbuild is pinned as a new exact devDependency at 0.27.2 — the version tsup's `^0.27.0` range admits that sits between both esbuild advisory bands, clearing GHSA-67mh-4wv8-2f99 and GHSA-g7r4-m6w7-qqqr for the build chain; the only esbuild copy still in range is vite's nested 0.21.5. The remaining audit items (the tinypool criticals GHSA-5gmw-xhrv-c9v3 / GHSA-85c8-ppgw-ccpr, the vite critical GHSA-p4f5-76q4-ffq7 and the @vitest/mocker, vite-node and nested-esbuild chains) all resolve through a vitest 2.1.9 → 5.1.2 semver-major upgrade, deliberately not taken in this patch.
