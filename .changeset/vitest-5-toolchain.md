---
"herkos": patch
---

Security: the test toolchain moves from vitest 2.1.9 to 5.1.2, which brings vite 8 and clears what the previous dependency note left open: the critical advisory against vite's network-exposed development server (GHSA-p4f5-76q4-ffq7), the two against tinypool and the @vitest/mocker, vite-node and nested esbuild ones. `@types/node` moves from 22.10.2 to 22.20.8, which vite 8 asks for. Development dependencies only: the published package and the enforcement path are unchanged.

The tests get 30 seconds each instead of 5: many start real shell and `grep` processes, and on a loaded machine those alone passed the old limit.
