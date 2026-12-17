# ftpsrv

[![Build](https://github.com/nefarius/ftpsrv/actions/workflows/build-release.yml/badge.svg)](https://github.com/nefarius/ftpsrv/actions/workflows/build-release.yml)
[![Release](https://img.shields.io/github/v/release/nefarius/ftpsrv?include_prereleases)](https://github.com/nefarius/ftpsrv/releases)
[![License: GPL-3.0-or-later](https://img.shields.io/github/license/nefarius/ftpsrv)](LICENSE)

FTP server for a jailbroken PlayStation 5. It listens on port 2121.

> **This is a fork.** [nefarius/ftpsrv](https://github.com/nefarius/ftpsrv) is a modified edition of [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv) by John Törnblom and the [ps5-payload-dev](https://github.com/ps5-payload-dev) contributors. Modified 2026.
>
> The fork exists to ship bleeding-edge behaviour the maintainer needs on his own machines, in particular a fleet of PS5LM consoles driven by [PS5LM.Companion](https://github.com/nefarius/PS5LM.Companion), without waiting on upstream's merge and release cycle. Testing and the PS5 release payloads are the scope of this tree. There is no PS4 test hardware here; PS4 users should stay on upstream.
>
> Problems with this edition belong in [this repository's issues](https://github.com/nefarius/ftpsrv/issues). Do not ask the upstream project or its maintainers for support.

## What this edition adds

On top of upstream [v0.23](https://github.com/ps5-payload-dev/ftpsrv/releases/tag/v0.23):

- Faster uploads of an empty file onto the internal SSD, using BFS preallocation (upstream pull request [#34](https://github.com/ps5-payload-dev/ftpsrv/pull/34) by [owendswang](https://github.com/owendswang)), resolved at runtime so a missing export does not stop the server from starting.
- Durable internal-SSD writes: `STOR` and `APPE` flush the file and its parent directory, and `RNTO` flushes the directories it changes. A directory flush the filesystem rejects is still reported as success; see [docs/fork-changes.md](docs/fork-changes.md).
- A running `ftpsrv.elf` exits on `SIGTERM` when a replacement copy starts. A transfer still in progress can be cut off. The replacement takes over without a reboot.
- PS5 builds from the [`Dockerfile`](Dockerfile), which pins the payload SDK. Releases are tagged `v<upstream>-nefarius.N`. The banner includes the compile time, so two builds are not byte-for-byte identical.

Details are in [docs/fork-changes.md](docs/fork-changes.md).

## Install

Download `ftpsrv-ps5.elf` from [Releases](https://github.com/nefarius/ftpsrv/releases) and check it against `SHA256SUMS` in the same release. GitHub's "Latest" badge follows the newest stable tag and can lag a prerelease.

With an ELF loader listening on port 9021:

```sh
nc -q0 192.0.2.10 9021 < ftpsrv-ps5.elf
```

`-p PORT` changes the FTP port (default 2121). `-q` skips the on-screen notification.

`ftpsrv-ps5-install.elf` installs a home-screen item that launches the server while [websrv](https://github.com/ps5-payload-dev/websrv) is running. Send that ELF to the loader the same way. [PS5LM.Companion](https://github.com/nefarius/PS5LM.Companion) can install and replace this build through its `update` command; see its [ftpsrv fork build](https://github.com/nefarius/PS5LM.Companion/blob/master/docs/setup.md#ftpsrv-fork-build) notes.

## Build

The supported build is the container. It needs Docker with BuildKit and does not need a local copy of the payload SDK.

```sh
docker buildx build \
  --build-arg VERSION_TAG="$(git describe --abbrev=6 --always --tags)" \
  --output type=local,dest=dist .
```

`dist/` then contains `ftpsrv-ps5.elf`, `ftpsrv-ps5-install.elf`, and `SHA256SUMS`. The image pins [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) `v0.45` and checks its archive hash. Host SDK and Linux builds, and the untested PS4 makefile, are described in [docs/building.md](docs/building.md).

## Clients and custom commands

Tested clients include gFTP, FileZilla, curl, and Thunar. These commands are specific to the console. A leading `SITE` is optional:

- `KILL` stops the server.
- `MTRW` remounts `/preinst`, `/system`, and `/system_ex` writable.
- `SELF` toggles on-the-fly SELF-to-ELF decryption for that connection. It is on by default.
- `CHMOD <MODE> <PATH>` sets permission bits. `MODE` is octal.

Decryption is already on for a new connection. `-Q SELF` toggles it off, so this download keeps the original SELF:

```sh
curl -o libkernel.sprx -Q SELF ftp://192.0.2.10:2121/system/common/lib/libkernel.sprx
```

## Known issues

- On some PS5 firmware versions below 4, reading certain SELF files makes the read syscall stall. That is a kernel bug.
- PS5 SELF files in the root (for example `/SceSysAvControl.elf`) cannot be decrypted in place. Copy the encrypted file to `/data/` and download it from there.

## Reporting problems

File issues with this edition at [nefarius/ftpsrv](https://github.com/nefarius/ftpsrv/issues). Maintenance follows the maintainer's own use, including the PS5LM fleet. The tracker is the place for defects in this tree. It is not a general help desk, and there is no support commitment.

Leave [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv/issues) alone unless you reproduced the problem on an unmodified upstream build. Pull requests that change more than a few lines should start as an issue here so the approach can be agreed first.

## Credits and licence

ftpsrv was written by John Törnblom, with contributions from the [ps5-payload-dev](https://github.com/ps5-payload-dev) project. The console builds use the [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk). BFS upload acceleration comes from [owendswang](https://github.com/owendswang) in [ps5-payload-dev/ftpsrv#34](https://github.com/ps5-payload-dev/ftpsrv/pull/34). This fork is maintained by [Benjamin Höglinger-Stelzer](https://github.com/nefarius).

Licensed under the [GNU GPL version 3 or later](LICENSE).
