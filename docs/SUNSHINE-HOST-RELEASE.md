# Signed Sunshine host release

Fleet Update builds Sunshine on an SSH build host and copies the result to the other hosts. Root on
the build host can therefore change the program that every other host runs: the installer signs
whatever hashes the build host reports.

A host that must not trust the build host takes a signed release instead:

1. GitHub Actions builds Sunshine from one reviewed commit of this repository, on a hosted machine
   that is thrown away afterwards, and signs a statement of what was built from what.
2. `sds-installer fleet-install-release` installs that archive by its SHA-256 and refuses every
   other file.

## Where to build

| Place | For | Against |
| --- | --- | --- |
| **GitHub-hosted runner (chosen)** | Free for a public repository. No host of the fleet takes part. A new machine for every build. GitHub signs which commit, workflow and kind of machine made the file, and the installer checks it. | GitHub has to be trusted for the build. Every build starts from zero, so it takes longer than an incremental one. |
| Disposable virtual machine on the streaming host | Works without GitHub's machines. Isolated by a hypervisor. | Shares memory, disk and the one guest slot with other CI work on that host. Needs a runner registration there. Nothing outside that host can prove what it built. |
| Rootless Docker on the streaming host | The least new machinery. | Third-party build scripts (npm, Cargo, CMake downloads) run on the machine that needs the protection, behind a shared kernel. The build image and tree need several GB of disk. |

## Build

`.github/workflows/sunshine-host-release.yml` runs `tools/build-sunshine-host-release.sh`:

- **Pull request** that changes the Sunshine pin or the build: builds it as a check. Nothing is
  signed or kept.
- **Push to `main`** with such a change: builds, signs with `actions/attest-build-provenance`, keeps the workflow artifact for 90 days, and publishes an immutable **GitHub Release** (`sunshine-host-<sunshine-short>-<umbrella-short>`, marked `--prerelease --latest=false` so it never replaces `v*` installer releases as `Latest`) containing:
  - `sunshine-host-release.tar.gz`
  - `sunshine-host-release.json` (schema v1 metadata: umbrella commit, Sunshine commit, version, SHA-256, run URL)
  - `sunshine-host-release.intoto.jsonl` (Sigstore build-provenance bundle for offline/unauthenticated verification)
- **Manual run** (`gh workflow run sunshine-host-release.yml -f commit=<full commit>`): the same for
  the current `main` commit. Any other commit is refused.

The script accepts only a full 40-character commit id that matches a clean checkout with the pinned
Sunshine. It prints the SHA-256 of the archive; the run page shows it with the install command.

The build is not bit-for-bit reproducible, so a second run gives another SHA-256.

## Install

### Automatic / one-command install (for everyone)

Anyone can install the latest signed Sunshine host release without copying hashes or cloning the
repository (`gh` is only used locally to run `gh attestation verify --bundle` against Sigstore):

```bash
sds-installer fleet-install-release --host <ssh-alias> --latest --dry-run
sds-installer fleet-install-release --host <ssh-alias> --latest
```

`sds-installer fleet-update` (and Moonlight's **Update All** button) also automatically routes
hosts marked `REQUIRE-ATTESTED-RELEASE` (`signed_only=true`) to the matching signed GitHub Release
for `origin/main`'s pinned Sunshine commit, while still refusing to build for them on a local SSH
build host. If CI has not finished publishing that release yet, the host is cleanly skipped with an
explanation instead of falling back to an untrusted build.

For unattended updates, run `sds-installer fleet-install-release --host <ssh-alias> --latest` from
a periodic `systemd` timer (or cron job) on your controller machine.

> **Branch protection note:** `--latest` trusts the newest release signed from `refs/heads/main`.
> Enable GitHub branch protection requiring pull-request reviews on `main` if multiple people have
> push access; when strict manual commit pinning is required, pass `--commit` and `--sha256` below.

### Pinned install (manual commit and SHA-256)

The operator's machine needs:

- the [GitHub CLI](https://cli.github.com) 2.68 or newer, signed in;
- `sds-installer` 0.1.4 or newer;
- a clone of this repository with the `sunshine` submodule (`git submodule update --init sunshine`).
  Run the command there or pass `--repo-root`.

```bash
sds-installer fleet-install-release --host <ssh-alias> --commit <full commit> --sha256 <archive SHA-256> --dry-run
```

`--dry-run` makes every check below up to the host and installs nothing. The same command without it
installs.

`--commit` is the commit on `main` that the reviewed pull request was merged as ("merged commit … into
`main`" on its page), not the last commit of its branch. Do not take it from the list of runs:
anybody who can push to `main` can get a signed build of an unreviewed commit.

| Check | Refused when |
| --- | --- |
| Commit | It is not a full id, or it is not on `main`. |
| SHA-256 of the archive | The downloaded file has another hash. This comes before anything reads the file. |
| Build provenance | The signature does not say: this file, this commit, `refs/heads/main`, this workflow, a GitHub-hosted runner. |
| Archive content | It holds anything but `sunshine`, `assets/` and `SHA256SUMS`, or a link. |
| Hashes on the host | The archive differs after the upload, or the binary or the assets differ in the copy that root made. |
| Install directory | It or a directory above it does not belong to root, or others can write to it. |

After that it works like Fleet Update: root swaps the files, the Sunshine user service restarts, and
a failed restart or TLS check restores the previous build. The installed files belong to root, so
the user who runs Sunshine cannot change them.

The install runs `sudo -n` on the host, so the SSH user needs password-free `sudo`. That, like
Docker access, is as good as root: do not run unreviewed code as a user who has either.

## Hosts that take only signed releases

The first signed install writes `REQUIRE-ATTESTED-RELEASE` into the install directory. From then on:

- `fleet-update` (including Moonlight's **Update All**) downloads and verifies the matching signed GitHub Release instead of building on a local SSH build host; if no release is published yet for the target commit, it leaves the host as it is and reports why. The other hosts and the Mac client still update.
- The root step refuses a Fleet Update build even if the first check was skipped.
- `install-host` and `deploy-ssh` refuse to install Sunshine there from an archive or from source,
  before they build or write anything.
- `fleet-update` stops if this host is the build host for another one, because the build scripts must
  not run there. Set another one with `--build-ssh` or `build_host_ssh` in `fleet-hosts.json`.
- Moonlight still shows when `main` has a newer Sunshine.
- The file stays after a rollback. To go back to Fleet Update builds, remove it as root.

The file guards against mistakes, not against somebody who is root on the host. An `sds-installer`
older than this command does not know the file and would still replace the build, so update every
installed copy first. Moonlight runs the installed copy, not one of its own.

`BUILD-INFO.txt` on the host records the Sunshine commit, the release commit, the archive SHA-256 and
the workflow run.

## Rollback

- **Automatic:** a failed restart or TLS check restores the build that was running before.
- **To an earlier signed release:** run `fleet-install-release` with its commit and SHA-256 while the
  archive is still kept.
- **By hand:** the two newest replaced builds stay next to the new one as `*.bak-<commit>`. Restore
  `sunshine`, `assets`, `BUILD-INFO.txt` and `DO-NOT-OVERWRITE.md` of the same suffix as root, then
  restart the Sunshine user service. After the first signed install these backups still come from
  the old build host; delete them once the new build works.

## What the signature does not cover

- The packages that the build downloads. The base image, npm, Cargo and CMake packages and the
  prebuilt FFmpeg are pinned by hash or commit, but Ubuntu packages come from the current archive.
- The other files in the install directory, such as start scripts. They are text from this or the
  operator's own repository; compare them with Git.
