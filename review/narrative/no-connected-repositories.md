### What the absent repository set leaves undetermined

Discovery executed all five admission rungs R1 to R5 and admitted zero
connected repositories. A repository is connected to this review if and only if
one of those rungs reaches it and yields recorded evidence of the connection; no
repository met that test, so the candidate set frozen at the as-of time stated
in §1 is empty. Nothing is concluded about the estate here, because no part of it
was admitted as evidence.

The table quotes the `rungs` array of `review/provenance/discovery.json`
verbatim: every outcome token and count below is the recorded value, not a
paraphrase. The individual commands behind each rung, with their exit statuses
and details, are logged row by row in `review/provenance/discovery-log.tsv`.

| rung | what it inspected | recorded outcome | candidates found |
| --- | --- | --- | --- |
| R1 | `git -C <workspace> rev-parse --is-inside-work-tree; git -C <workspace> remote -v; git -C <workspace> config --get-regexp '^url\.'; git -C <workspace> submodule status; .gitmodules; bounded walk depth=3 for nested checkouts` | `absent` | 0 |
| R2 | `bounded walk depth=3 over declared-relationship files; reference scan for git@host:, ssh://, https?://<host>/<path>.git and repository: <org>/<repo>` | `absent` | 0 |
| R3 | `findmnt -rno TARGET,FSTYPE; bounded listing of each admissible local mount root depth=3; scan of environment variable names for checkout-shaped names` | `absent` | 0 |
| R4 | `bounded search depth=3 of <workspace> and admissible local mount roots for .bundle, .tar.gz, .tgz, .zip` | `absent` | 0 |
| R5 | `scan of environment variable names for credential-shaped names; single read-only GET to the named host's repository listing endpoint` | `no_credential` | 0 |

Two recorded details bear on how the table is read. R1 found one remote
configured on this workspace checkout and excluded it as this workspace's own
repository rather than as a peer connection, so no peer remote was admitted; it
also recorded no `url.<base>.insteadOf` rewrite, no submodule and no nested
checkout inside the workspace. R5 found no credential-shaped environment
variable name and contacted no host.

Zero admitted candidates completes discovery rather than failing it. The
admission test was not loosened to produce a candidate, and no repository name,
remote, owner or count appears in this review that the provenance files do not
hold.

**What the absence leaves undetermined.** Every cross-repository question this
review exists to answer rests on repositories recorded in the manifest, and the
manifest records none. The four registers of §4 are each computed over zero
participating repositories and are rendered there as an explicit "not computed"
statement with its reason, rather than as an empty table that would read as "no
difference found":

- §4.1 Configuration Divergence: not computed;
- §4.2 Duplicated Source: not computed;
- §4.3 Dependency and Version Drift: not computed;
- §4.4 Ownership Coverage: not computed.

The gaps register in §5, generated from
`review/provenance/retrieval-attempts.tsv`, carries the missing repository set
as the single blocking gap: one row whose resource kind is `repository`, whose
resource is `estate`, whose reason is `not_discovered` and whose status is
`escalated`. No artefact class was gathered for any repository, because no
repository was admitted to gather from: neither source files, nor project
documents, nor configuration details were retrieved, the corpus holds no
repository directory, and `review/provenance/manifest.json` records no
repository, no artefact and no redaction.

**Boundaries held.** Credential variables were inspected by name only.
`credential_scope` in `review/provenance/discovery.json` records `present` as
`false`, `variable_names` as an empty list and `claimed_scope` as `none`, so no
credential-shaped variable name was present to consider. No credential was
created, requested, borrowed or escalated for this review. No secret value was
read, printed, logged or recorded, and no host was probed beyond the hosts
discovery named; R5 contacted no host at all. No access control was tested.
Of the retrieval ladder, no rung from L1 to L5 and none at L7 had a candidate
to run against: the single row in
`review/provenance/retrieval-attempts.tsv` is the recorded L6 request for the
missing repository set, with outcome `no_route`. L6 is therefore the only route
to closure still open, and it awaited nothing: the request is recorded and the
review continues.

### Conclusions and recommended actions

No conclusion about the estate follows from this review, and none is claimed:
the review has no admission-tested input to conclude from. The single conclusion
it does support is about its own coverage, namely that the four registers of §4
are uncomputed and that the gaps register of §5 is the finding. A review that
reached no repository is not evidence of an estate without problems; that the
estate was not seen is a different statement from its having been seen and
found clean.

**Recommended actions.** The owner of every action below is the requester who
commissioned this review: the evidence names no owning team, because no
repository was admitted that could have one. Each supply is stated with the rung
it unblocks and the evidence that would show it complete.

1. **Supply a remote URL for the peer repositories, or a workspace-local path or
   checkout of them.**
   - Owner: the requester who commissioned this review.
   - Rungs unblocked: R1 (configured-remote and local git evidence) and R2
     (declared-relationship files that reference a repository); retrieval rung
     L1 or L2 then has a candidate to run against.
   - Evidence of completion: `review/provenance/discovery.json` records at least
     one admitted candidate with `discovery_rung` `R1` or `R2` and a non-empty
     `connection_evidence` list.

2. **Supply a mounted volume or shared directory holding a checkout or an
   export.**
   - Owner: the requester who commissioned this review.
   - Rung unblocked: R3; retrieval rung L1 then has a local working copy to
     read.
   - Evidence of completion: `review/provenance/discovery.json` records an
     admitted candidate with `discovery_rung` `R3` and a non-empty
     `connection_evidence` list.

3. **Supply a team-supplied export placed under a workspace root**, as a git
   bundle (`.bundle`), a tar archive (`.tar.gz` or `.tgz`), a zip archive
   (`.zip`) or an exported directory.
   - Owner: the requester who commissioned this review.
   - Rung unblocked: R4; retrieval rung L4 then reads the container in its own
     format, listing before extraction.
   - Evidence of completion: `review/provenance/discovery.json` records an
     admitted candidate with `discovery_rung` `R4`, the export path in
     `remote_location` and a non-empty `connection_evidence` list.

4. **Supply a credential the environment already holds, named by its variable
   name together with its claimed scope.**
   - Owner: the requester who commissioned this review.
   - Rung unblocked: R5, the single read-only host listing; retrieval rung L2 or
     L3 then reaches that host.
   - Evidence of completion: `review/provenance/discovery.json` records an
     admitted candidate with `discovery_rung` `R5`, a `credential_scope` whose
     `present` is `true`, and the variable name and claimed scope recorded
     beside the result.

Action 4 is the requester's to make or to leave unmade: this review will not
create, request, borrow or escalate a credential, will not use one found in
gathered material, and will not probe a host that discovery did not name.
Actions 1 to 3 require no credential at all.

**Completion evidence for the review as a whole.** Whichever supplies are made,
the sequence is the same: re-run
`python3 tools/discover_connected_repositories.py` and confirm that
`review/provenance/discovery.json` records at least one admitted candidate
carrying a non-empty `connection_evidence`; then run, in order,
`python3 tools/collect_artefacts.py --all`, `python3 tools/build_review.py` and
`python3 tools/verify_deliverables.py --strict`. The review is complete when the
gate exits 0. Once a repository is admitted, §6 and §7 are no longer filled from
this file: a non-empty manifest is rendered from one narrative file per
repository plus `review/narrative/cross-repository-conclusions.md`.
