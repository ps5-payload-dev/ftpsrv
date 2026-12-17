# Changes in this fork

This tree tracks [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv) [v0.23](https://github.com/ps5-payload-dev/ftpsrv/releases/tag/v0.23) and adds the behaviour below. Upstream v0.23 already includes kernel offsets for firmware 14.00 through 14.23, active-mode transfers, `PASV`/`PORT` switching, FTP bounce rejection, `APPE` creating a missing file, and partial-transfer recovery. Releases of this fork are tagged `v<upstream>-nefarius.N` (for example `v0.23-nefarius.1`).

Uploads to the app sandbox, an M.2 drive, and USB still use ordinary writes. `MLSD`, `RETR`, and `DELE` match upstream.

## Internal SSD uploads

A `STOR` that starts at offset zero of an empty file on the internal SSD (`bfs` mounted at `/user` from `ssd0.user`, including the `/data` nullfs view of `/user/data`) preallocates with `sceFsBfsExtendFile` and receives from the network while another thread writes. That work is [ps5-payload-dev/ftpsrv#34](https://github.com/ps5-payload-dev/ftpsrv/pull/34) by [owendswang](https://github.com/owendswang).

`sceFsBfsExtendFile` is looked up with `dlopen` and `dlsym` from `libSceFsInternalForVsh.sprx`. Linking that library in would abort the process before `main` on firmware that does not export the symbol. When the lookup fails, the upload continues with ordinary writes. Preallocation stays enabled for a new empty file on the internal SSD.

## Durable internal SSD mutations

`STOR` and `APPE` on the internal SSD flush the file and its parent directory before the command reports success. `RNTO` flushes the source and destination directories. The directory descriptors used for the mutation and the flush are the same ones. A file `fsync` failure, and a directory `fsync` failure other than the three below, is reported as `451`.

A directory `fsync` that returns `EINVAL`, `EOPNOTSUPP`, or `ENOSYS` is treated as success. On a filesystem that rejects directory flushes, the command can still report success without the directory having been synced.

A `STOR` path that ends in `/` is rejected with `EISDIR`, including after a symlink component has been resolved. When either side of a rename ends in `/`, the source must be a directory; that check uses `fstatat` with `AT_SYMLINK_NOFOLLOW` after the path is split.

`APPE` reads the file size after the file is open and, on PS5, locked, so a missing file is not recorded as size zero before open. Error cleanup truncates a partial overwrite down to the bytes known to be on disk and does not extend a file (a `REST` past EOF that received no data keeps the existing length).

## Replacing a running server

On startup the PS5 payload asks any other `ftpsrv.elf` to exit with `SIGTERM`, waits, and sends `SIGKILL` if it is still there. The running process handles `SIGTERM` by stopping its listener and exiting. It does not wait for client threads, so a transfer still in progress can be cut off. A replacement can take over while a title is running, without a reboot.

The listener is non-blocking and shares a poll set with the stop pipe, so the accept loop notices the signal.
