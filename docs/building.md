# Building

PS5 release builds of this fork are produced in a container. That is the build to use. A host install of the payload SDK is only a fallback. [`Makefile.ps4`](../Makefile.ps4) is still compiled by the inherited [PS4 workflow](../.github/workflows/ps4.yml), and that ELF is untested in this fork.

## Container

Requires Docker with BuildKit (`docker buildx`). The [build workflow](../.github/workflows/build-release.yml) runs the same command on `ubuntu-24.04`.

```sh
docker buildx build \
  --build-arg VERSION_TAG="$(git describe --abbrev=6 --always --tags)" \
  --output type=local,dest=dist .
```

`dist/` receives:

- `ftpsrv-ps5.elf`, the server payload
- `ftpsrv-ps5-install.elf`, the home-screen installer
- `SHA256SUMS`

[`.dockerignore`](../.dockerignore) excludes `.git`, so `git describe` inside the image has nothing to read. Pass `VERSION_TAG`. The [`Dockerfile`](../Dockerfile) defaults it to `dev` when the argument is omitted. The value is compiled into the banner (`-DVERSION_TAG=...` in [`Makefile.ps5`](../Makefile.ps5)). The banner also embeds `__DATE__` and `__TIME__`, so builds made at different times do not hash the same. On a tag push, CI sets `VERSION_TAG` to the tag name (`vMAJOR.MINOR[.PATCH][-prerelease]`, at most 64 characters) and publishes the three files as a GitHub release. A tag containing `-rc.` is marked as a prerelease.

The image downloads [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) `v0.45` and checks `SDK_SHA256` before unpacking it to `/opt/ps5-payload-sdk`. Both pins are `ARG`s at the top of the [`Dockerfile`](../Dockerfile). The build stage is Ubuntu 24.04 with `clang-18`, `lld-18`, and `llvm-18`.

## PS5 SDK on the host

With [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) installed:

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make -f Makefile.ps5
```

`make -f Makefile.ps5 install` and `make -f Makefile.ps5 test` send `ftpsrv-ps5-install.elf` and `ftpsrv-ps5.elf` to `PS5_HOST` (default `ps5`) on `PS5_PORT` (default `9021`).

## GNU/Linux

`Makefile.linux` builds a host binary for local experiments. It is not a console payload.

```sh
make -f Makefile.linux
```

The result is `ftpsrv-posix.elf`. `make -f Makefile.linux test` runs it. There is no `Makefile.posix`.

## PS4

[`Makefile.ps4`](../Makefile.ps4) is unchanged from upstream and expects `PS4_PAYLOAD_SDK`. This fork has no PS4 hardware and no PS4 tests, so a PS4 ELF produced here is not a supported build. PS4 users should use [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv).
