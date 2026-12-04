# CodeGuard: AI Change Contract

CodeGuard protects a project baseline against accidental or unreviewed source loss. It is a local integrity and recovery tool; it does not prevent an AI process from writing files. The workflow must run the guard before accepting or committing AI-generated changes.

## Mandatory rules for an AI coding agent

1. Read the complete target file and its directly related headers, implementations, callers, and tests before editing.
2. Reuse existing classes, functions, helpers, data structures, and subsystem APIs. Search the repository before creating a new abstraction.
3. Prefer a minimal patch. Do not replace an entire file when a focused edit is sufficient.
4. Do not delete existing functions, tests, comments, configuration, or build integration unless the task explicitly requires it and the deletion is explained.
5. Do not replace working implementations with placeholders, stubs, empty methods, hard-coded success values, or reduced functionality.
6. Preserve existing public interfaces and behavior unless an intentional breaking change is approved.
7. Add tests for new behavior and retain all existing tests.
8. Before finishing, report every modified, added, and deleted path, explain each deletion, inspect the complete diff, and run the relevant build and tests.
9. Never claim that a build or test passed unless it was actually executed and its result was observed.
10. If the task cannot be completed without a destructive change, stop and request approval rather than silently removing code.

## Recommended guarded workflow

Keep the snapshot and its `.backup` directory outside the source tree. The snapshot is immutable; create a new snapshot for a new baseline.

PowerShell example:

```powershell
# Create a baseline before handing the project to an AI agent.
.\build\Release\lulz_codeguard.exe snapshot D:\LULZ-AI D:\LULZ-AI-guard\baseline.lzg

# After the AI has edited files, inspect all changes.
.\build\Release\lulz_codeguard.exe check D:\LULZ-AI D:\LULZ-AI-guard\baseline.lzg

# If a file was accidentally modified or deleted, restore its exact baseline copy.
.\build\Release\lulz_codeguard.exe restore D:\LULZ-AI D:\LULZ-AI-guard\baseline.lzg src\module\Example.cpp

# Replace an existing modified file only when intentional.
.\build\Release\lulz_codeguard.exe restore D:\LULZ-AI D:\LULZ-AI-guard\baseline.lzg src\module\Example.cpp --force
```

`check` exits with code `3` when it finds unapproved modifications or deletions. New files are reported as allowed by default; use the library API's `blockAddedFiles` option when a stricter policy is needed.

An intentional modification can be explicitly approved for a single check:

```powershell
.\build\Release\lulz_codeguard.exe check D:\LULZ-AI D:\LULZ-AI-guard\baseline.lzg --allow-modified src\module\Example.cpp
```

Approval is path-specific and does not prove the change is correct. Review the diff and run tests before accepting it.

## What this version protects

- SHA-256 hashes and file sizes for regular files in a project tree.
- Immutable baseline manifests and verified copies of every baseline file.
- Detection of added, modified, and deleted files.
- Default blocking of every modification and deletion until explicitly approved.
- Verified restoration of an original file, including deleted files.
- Rejection of symbolic links by default, unsafe relative paths, oversized files, malformed manifests, and project-root mismatches.
- Exclusion of common generated directories (`.git`, `build`, `dist`, `out`, `.vs`, and common CMake build directories).

## Current limitations

- CodeGuard is a guard/checkpoint utility, not an OS sandbox. It cannot stop a process from writing files; it detects changes when `check` is run.
- It does not yet parse C++ symbols or prove that every old function is still semantically used. A modified file is blocked by default, which forces review but is not semantic verification.
- It does not replace Git. Use Git branches and commits as the primary version history, and keep CodeGuard backups separately.
- A snapshot directory must be stored outside the scanned project. Do not edit or delete the `.backup` directory while relying on that snapshot.
- SHA-256 verifies integrity against the manifest; it does not authenticate who created the manifest. Store baseline files in a location the coding agent cannot modify.
