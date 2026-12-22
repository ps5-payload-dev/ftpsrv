# ftpsrv
This is a simple FTP server that can be executed on a Playstation 4 or
Playstation 5 that has been jailbroken and is running an ELF loader.
The FTP server accepts connection on port 2121.

## Features
Client software that has been tested include gFTP, Filezilla, curl, and Thunar.
The payload supports a couple of custom SITE commands specifically for the
PS4 and PS5 (executed without prepending SITE). In particular:
 - KILL - kill the FTP server.
 - MTRW - remount /system and /system_ex with write permissions.
 - SELF - toggle on-the-fly SELF to ELF decryption (enabled by default).

SELF conversion starts enabled on each connection. The `SELF` command toggles
it for that connection, so a fresh connection can download a converted ELF
without sending `SELF`. For example:
```console
john@localhost:ftpsrv$ curl -o libkernel.elf ftp://ps5:2121/system/common/lib/libkernel.sprx
```

### PS5 firmware 14.23
The PS5 build supports SELF conversion on firmware 14.23 starting with v0.23.
When building from source, use a ps5-payload-sdk revision that recognizes
firmware `0x14230000`. A working ELF loader is still required to start ftpsrv.

## Building for the PS4
Assuming you have the [ps4-payload-sdk][sdk-ps4] installed on a POSIX machine,
the FTP server can be compiled using the following commands:
```console
john@localhost:ftpsrv$ export PS4_PAYLOAD_SDK=/opt/ps4-payload-sdk
john@localhost:ftpsrv$ $PS4_PAYLOAD_SDK/bin/orbis-cmake -B build
john@localhost:ftpsrv$ cmake --build build
```

## Building for the PS5
Assuming you have the [ps5-payload-sdk][sdk-ps5] installed on a POSIX machine,
the FTP server can be compiled using the following commands:
```console
john@localhost:ftpsrv$ export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
john@localhost:ftpsrv$ $PS5_PAYLOAD_SDK/bin/prospero-cmake -B build
john@localhost:ftpsrv$ cmake --build build
```

## Building for GNU/Linux systems
Assuming you have a compiler toolchain installed on your GNU/Linux system,
the FTP server can be compiled using the following commands:
```console
john@localhost:ftpsrv$ cmake -B build
john@localhost:ftpsrv$ cmake --build build
```

## Known issues
- Some PS5 firmwares below vesion 4 contains a kernel bug where reading from some SELF
  files causes the read syscall to stall.
- PS5 SELF files on the root (e.g., /SceSysAvControl.elf) cannot be decrypted.
  To work arround this, copy the encrypted file to /data/ first and download it
  from there instead and it should be decrypted.

## Reporting Bugs
If you encounter problems with ftpsrv, please [file a github issue][issues].
If you plan on sending pull requests which affect more than a few lines of code,
please file an issue before you start to work on you changes. This will allow us
to discuss the solution properly before you commit time and effort.

## License
ftpsrv is licensed under the GPLv3+.

[sdk-ps4]: https://github.com/ps4-payload-dev/sdk
[sdk-ps5]: https://github.com/ps5-payload-dev/sdk
[issues]: https://github.com/ps5-payload-dev/ftpsrv/issues/new
