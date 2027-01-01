# Withdrawn releases

What to do when a release turns out to be bad: for people who run plung, how to
stay on a version or return to one, and for maintainers, how to take a release
back.

## Pin a version

| You use | This never changes |
| --- | --- |
| the image | `ghcr.io/plungware/plung@sha256:...`, the digest of a release |
| an archive | the file with the version in its name, and its checksum |
| the Python SDK | `plung==1.2.3` in the requirements, with `--require-hashes` |

The image tag `1.2.3` stays at its release as well, but `1.2`, `1` and `latest` move:
forward with a new release, and back if it is withdrawn. This prints the digest
behind a tag:

```sh
docker buildx imagetools inspect ghcr.io/plungware/plung:1.2.3 --format '{{.Manifest.Digest}}'
```

## Return to an older version

Stop the daemon, install the older version and start it. If the newer one has
changed the database, the older one refuses to start. Then you have to restore
the backup that plung made before the upgrade. This loses everything that was
written since; [Going back to an older version](upgrade.md#going-back-to-an-older-version)
has the steps.

A release says in its notes whether it changes the database.

## Withdraw a release

Withdraw a release when people should not install it any more: it loses data,
reveals something, or does not start. If a fix can be released within hours, do that
instead. A new release moves everything forward by itself.

A withdrawal deletes nothing. The image, the files and the tag of the bad release
stay, for those who have pinned it and for whoever looks for the cause. What moves
back are the things that people get without asking for a version: the shared image
tags, the release that GitHub shows as the latest, and the documentation site.

1. **Say so in the repository.** Add a line to
   [.github/withdrawn-releases](../.github/withdrawn-releases), in a pull request
   that somebody else reviews:

   ```text
   v1.2.3 loses the last row of a result
   ```

   As soon as this is on `main`, the release pipeline publishes nothing for
   `v1.2.3` any more, also if it is run again.
2. **Look at what would change.** Run the workflow *Rollback* from `main`: on the
   website under *Actions*, or with

   ```sh
   gh workflow run rollback.yml --ref main -f withdrawn=v1.2.3 -f target=v1.2.2
   ```

   This is a dry run. Its summary shows the image, the tags that would move and
   whether the documentation site moves, too.
3. **Do it.** Run it again with `-f dry-run=false`. Another maintainer approves it.
4. **Tell people.** Edit the notes of the bad release: first line, what is wrong,
   who is affected, and which version to use. If it is a security problem, publish
   an advisory. If the release changed the database, link
   [Going back to an older version](upgrade.md#going-back-to-an-older-version).
5. **Release a fix** with a higher version. It gets the shared tags, `latest` and
   the site again, without any further step. Leave the line in the list: it is about
   `v1.2.3` forever.

The Python SDK on the release page has no shared tag. If it is on PyPI, yank the
version there.

## What the workflow accepts

- The bad release has to be in the list on `main`, and the other one must be the
  newest that is left. Both are typed in by hand, so a slip in one of them stops it.
- It chooses only among releases that passed the release gate. The provenance of the
  image proves that: only the release pipeline can sign it, for one tag and one
  commit.
- It builds nothing. The tags are pointed at the image that was published, by its
  digest, and the site is the one that was attached to the older release.
- It runs from `main` only. It stops if the environment `rollback` has no required
  reviewers, because GitHub creates a missing environment without any.
- It waits for a release that is being published, and plans again before each
  change. If the plan is not the approved one any more, it stops.

If no other release of `1.2` is left, the tag `1.2` stays where it is, because there is
nothing that it could point at. The summary of the run says so.

[rollback.sh](../.github/scripts/rollback.sh) makes the decisions, and
`.github/scripts/test-rollback.sh` tests them.

## Set up once

The repository needs an environment `rollback` (*Settings* → *Environments*) with
required reviewers and `main` as the only branch. The environment `github-pages` has to
allow `main` as well as the tags `v*`.
