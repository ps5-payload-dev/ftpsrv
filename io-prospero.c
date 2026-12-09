/* This program is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.  */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "io.h"


#define BFS_ALIGNMENT 0x10000

int sceFsBfsExtendFile(int fd, off_t size);


static int
io_bfs_is_internal(int fd) {
  struct statfs fs;

  if(fstatfs(fd, &fs)) {
    return 0;
  }

  // /data is a nullfs view of /user/data on the internal SSD.
  if(!strcmp(fs.f_fstypename, "nullfs") && !strcmp(fs.f_mntonname, "/data") &&
     !strcmp(fs.f_mntfromname, "/user/data")) {
    if(statfs("/user/data", &fs)) {
      return 0;
    }
  }

  return !strcmp(fs.f_fstypename, "bfs") && !strcmp(fs.f_mntonname, "/user") &&
    !strcmp(fs.f_mntfromname, "ssd0.user");
}


int
io_bfs_prepare(int fd, bool from_start) {
  struct stat st;

  if(fstat(fd, &st) || !S_ISREG(st.st_mode) || !io_bfs_is_internal(fd)) {
    return 0;
  }

  // Hold the lock until the upload descriptor is closed.
  while(flock(fd, LOCK_EX | LOCK_NB)) {
    if(errno == ENOSYS || errno == EOPNOTSUPP) {
      return 0;
    }
    if(errno != EINTR) {
      return -1;
    }
  }

  if(!from_start) {
    return 0;
  }
  if(fstat(fd, &st)) {
    return -1;
  }

  return st.st_size == 0;
}


int
io_bfs_upload_flush(io_bfs_upload_t *upload, int fd) {
  size_t size = upload->buffered;
  off_t off = upload->offset;
  off_t aligned = size - size % BFS_ALIGNMENT;
  off_t reserved = 0;
  bool fallback = false;

  if(!size) {
    return 0;
  }
  if(off > INT64_MAX - (off_t)size) {
    errno = EFBIG;
    return -1;
  }

  // Reserve only bytes that have already arrived on the data connection.
  if(aligned) {
    if(sceFsBfsExtendFile(fd, off + aligned)) {
      if(ftruncate(fd, off)) {
	return -1;
      }
      fallback = true;
    } else {
      reserved = off + aligned;
    }
  }

  if(io_nwrite(fd, upload->buffer, size)) {
    int err = errno;
    if(reserved) {
      off_t written = lseek(fd, 0, SEEK_CUR);
      if(written < 0 || (written < reserved && ftruncate(fd, written))) {
	return -1;
      }
    }
    errno = err;
    return -1;
  }

  upload->offset += size;
  upload->buffered = 0;
  if(fallback) {
    free(upload->buffer);
    upload->buffer = NULL;
  }

  return 0;
}


int
io_bfs_upload_write(io_bfs_upload_t *upload, int fd, const void *buf, size_t size) {
  const char *data = buf;

  while(upload->buffer && size) {
    size_t room = IO_BFS_WRITE_BATCH - upload->buffered;
    size_t len = size < room ? size : room;
    memcpy(upload->buffer + upload->buffered, data, len);
    upload->buffered += len;
    data += len;
    size -= len;

    if(upload->buffered == IO_BFS_WRITE_BATCH && io_bfs_upload_flush(upload, fd)) {
      return -1;
    }
  }

  return size ? io_nwrite(fd, data, size) : 0;
}
