# audit_artifacts

The audit records of proofbundle. Which folder or file belongs to which version, what it is for, and whether it is historical release evidence, a record the release gate still reads, or a historical development record: see [docs/audit/ARTIFACT_INDEX.md](../docs/audit/ARTIFACT_INDEX.md).

A folder name here is read by the release gate: `<token>/` is the version without its dots, so `700/` holds 7.0.0. Do not rename or move a numeric folder, or the files the index marks as read by exact path, without reading the section "Why the release folders stay where they are" in the index.
