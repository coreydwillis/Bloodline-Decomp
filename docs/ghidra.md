# Private Ghidra workflow

1. Inspect your executable with `tools/inspect_pe.py`. Confirm the hash against the target record.
2. Create a non-shared Ghidra project under `local/`. Import the executable and run auto-analysis. Record the Ghidra version and analysis options.
3. Inspect the entry point, imports and cross-references. Mark inferred names as hypotheses until verified.
4. Run `ghidra_scripts/ExportFunctionInventory.java` from Script Manager with a new CSV path under `local/`. The script exports discovered function metadata only. Discovery can miss functions.
5. Select a small function, record its calling convention and evidence, and write a minimal implementation and synthetic tests. Compare against the original in an isolated local experiment.

For headless use, consult the installed Ghidra version’s `analyzeHeadless` help. Pass the script directory with `-scriptPath` and the output file after `-postScript ExportFunctionInventory.java`. Run analysis against a private project and use a new output filename.

The export script has not yet been run against an installed Ghidra environment. Check compatibility with the installed version before relying on its results. Keep analysis databases and exports outside Git.
