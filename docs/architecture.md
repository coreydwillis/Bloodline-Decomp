# Project architecture

## Lessons from related projects

[Brain Tumbler](https://github.com/coreydwillis/brain-tumbler) separates the engine adapter from shared UI and features. Its [architecture notes](https://github.com/coreydwillis/brain-tumbler/blob/main/docs/architecture.md) describe a retail hook path and a future source-built path. Follow that boundary so launcher features can work with either backend.

[Psychonauts decomp](https://github.com/coreydwillis/psychonauts-decomp) separates engine research, source, tests, matching tools and optional recompilation. Its matching figures distinguish function counts from code size and generated first-pass code. Its GPL code is a reference for workflow. No code from it is copied here.

[DCotE Recomp](https://github.com/coreydwillis/DCotE-Recomp) separates the translation runtime from game-specific replacements and records measured coverage and platform tests in [STATUS](https://github.com/coreydwillis/DCotE-Recomp/blob/main/CoC-Recomp/STATUS.md). Static translation is a possible later route if source recovery proves impractical. Its runtime and licensing must be evaluated independently.

## Proposed boundaries

- `tools/` holds reproducible inspection and comparison utilities.
- `targets/` records public metadata for each verified executable build.
- `src/` will hold reviewed, independently maintained source modules as they are recovered.
- `tests/` uses synthetic fixtures and behavioral tests.
- `docs/` records evidence, decisions, measured coverage and platform findings.
- `local/` holds private inputs, analysis databases, generated pseudocode and experiments.

Keep the retail launcher and experimental source backend separate. A future shared adapter can expose verified settings and lifecycle events to Psylaunch and PsyUI. Introduce native platform backends only when the engine interfaces are understood.
