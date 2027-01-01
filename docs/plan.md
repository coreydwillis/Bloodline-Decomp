# Recovery plan

## 1. Establish the baseline

Inventory legally obtained Polish, Czech and Russian executables and relevant modules. Record SHA-256, PE machine, image base, sections and version metadata where available. The Polish executable fingerprint is known from launcher research. Verify every other build independently. Keep inputs outside Git.

Capture a clean Windows baseline for startup, menu, loading, save and reload, focus changes and exit. Record environment, exact build and reproducible observations. Distinguish the original game from Sui hooks and optional text changes.

## 2. Identify the toolchain and boundaries

Inspect PE headers, imports, debug directory and compiler signatures. Treat compiler version and engine architecture as hypotheses until corroborated. Import the executable into a private Ghidra project. Annotate entry points, library code and module boundaries. Cross-reference Sui’s credited hooks as leads.

Inventory data formats and runtime dependencies. Prioritize non-gameplay infrastructure such as configuration, file paths, timing, window lifecycle and resource loading. Document offsets as build-specific until verified across editions.

## 3. Recover small modules

Start with pure utility functions and configuration parsing. Record original addresses, inputs, outputs, calling conventions, structure layouts and evidence. Review decompiler output against assembly and controlled observations. Write minimal source and synthetic unit tests.

If a compatible compiler can be established, trial function-level comparison with reccmp or a narrowly scoped comparator. Otherwise use behavioral equivalence tests and explicitly mark the work non-matching. Never count generated pseudocode as reviewed source.

## 4. Build a runnable boundary

Replace one verified subsystem at a time using the existing launcher or an isolated test harness. Compare behavior with the clean original. Preserve the original executable as the baseline and keep changes reversible. Measure regressions in loading, display, input, saves and audio.

## 5. Evaluate portability

Map platform dependencies and third-party middleware. Compare Wine/Proton testing, source-level ports and static recompilation. Prototype one host backend only after a viable route is measured. Native Linux and macOS are research goals. Windows x64 and ARM support require their own tests.

## 6. Integrate and maintain

Expose stable lifecycle and settings interfaces to the launcher. Keep original behavior as the default. Gate optional enhancements behind explicit settings and regression tests. Publish only evidence-backed coverage and platform results. Review redistribution rights before distributing any recovered material.

## First milestones

- Inventory the known Polish executable locally and confirm its fingerprint.
- Establish a private Ghidra analysis and a documented compiler hypothesis.
- Recover and test one small configuration or path-handling function.
- Document a reproducible comparison method and limitations.
