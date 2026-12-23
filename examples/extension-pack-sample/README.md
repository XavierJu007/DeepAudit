# ShadowLens External Extension Pack Sample

This directory is a 100% public, self-contained example demonstrating the
ShadowLens Data Plane extension pack layout for external prompt overrides and
custom SAST rule directories.

## Directory Structure

```text
extension-pack-sample/
├── pack.yaml
├── prompts/
│   └── architect.md
└── rules/
    ├── semgrep/
    │   └── demo-eval.yml
    └── ast_grep/
        └── demo-console.yml
```

## Enabling the Pack

Point `SHADOWLENS_PACK_DIR` at your pack directory (for example, via a read-only
volume mount in your deployment environment):

```bash
export SHADOWLENS_PACK_DIR="/path/to/extension-pack-sample"
# Optional: fail task initialization instead of falling back to built-in defaults
export SHADOWLENS_PACK_FAIL_CLOSED="false"
```

When `SHADOWLENS_PACK_DIR` is unset or empty, ShadowLens runs with zero behavior
change using its built-in prompts and bundled SAST rules.

## Supported Prompt Role Keys

In `pack.yaml`, `prompts` maps any of the following role keys to
`{file: <relative-path>, mode: "append" | "replace"}`:

- `architect`
- `hunter.sast_cluster`
- `hunter.entrypoint_module`
- `hunter.sink_family`
- `hunter.variant_expansion`
- `critic`
- `verifier`

## Security & Anti-Leak Invariants

1. **Strict path confinement**: All `file`, `semgrep_dirs`, and `ast_grep_dirs`
   references must remain inside `SHADOWLENS_PACK_DIR`; path traversal (`..`),
   absolute paths, and symlinks escaping the pack directory are rejected.
2. **Zero checkpoint persistence of external prompts**: External prompts are
   kept in memory only and replaced with `[EXTERNAL_PROMPT_REDACTED]` before any
   checkpoint is saved or synced, then re-injected from memory on resume.
3. **Ephemeral sandbox rule staging**: External Semgrep and ast-grep YAML files
   are staged under `/work/.ext-rules/<sha256>.yml` inside the task sandbox and
   deleted in a `finally` block even when a scan times out or raises.
4. **Opaque rule IDs**: When `rules.mask_rule_ids: true` (the default), external
   rule identifiers in `SastSignal` outputs are rewritten to
   `ext:<engine>:<sha256[:12]>`.
