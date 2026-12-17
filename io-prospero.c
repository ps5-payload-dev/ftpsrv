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

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "io.h"


#define BFS_ALIGNMENT 0x10000
#define BFS_WRITE_BATCH (4 * IO_COPY_BUFSIZE)

typedef int (*sceFsBfsExtendFile_fn)(int fd, off_t size);

static sceFsBfsExtendFile_fn sceFsBfsExtendFile;
static pthread_once_t bfs_extend_once = PTHREAD_ONCE_INIT;


static void
io_bfs_resolve_extend(void) {
  void *lib = dlopen("libSceFsInternalForVsh.sprx", RTLD_LAZY);
  if(!lib) {
    return;
  }

  sceFsBfsExtendFile = (sceFsBfsExtendFile_fn)dlsym(lib, "sceFsBfsExtendFile");
}


struct io_bfs_upload {
  int fd;
  int data_fd;
  pthread_t thread;
  pthread_mutex_t mutex;
  pthread_cond_t changed;
  char *buffer;
  size_t buffered;
  char *pending;
  size_t pending_size;
  bool input_done;
  int error;
  off_t offset;
  bool preallocate;
  char storage[];
};


static int
io_bfs_statfs_is_internal(const struct statfs *fs) {
  struct statfs target;

  // /data is a nullfs view of /user/data on the internal SSD.
  if(!strcmp(fs->f_fstypename, "nullfs") && !strcmp(fs->f_mntonname, "/data") &&
     !strcmp(fs->f_mntfromname, "/user/data")) {
    if(statfs("/user/data", &target)) {
      return -1;
    }
    fs = &target;
  }

  return !strcmp(fs->f_fstypename, "bfs") && !strcmp(fs->f_mntonname, "/user") &&
    !strcmp(fs->f_mntfromname, "ssd0.user");
}


static int
io_bfs_is_internal(int fd) {
  struct statfs fs;

  if(fstatfs(fd, &fs)) {
    return -1;
  }

  return io_bfs_statfs_is_internal(&fs);
}


int
io_bfs_prepare(int fd, bool from_start) {
  struct stat st;
  int internal;

  pthread_once(&bfs_extend_once, io_bfs_resolve_extend);

  if(fstat(fd, &st)) {
    return -1;
  }
  if(!S_ISREG(st.st_mode)) {
    return 0;
  }

  internal = io_bfs_is_internal(fd);
  if(internal <= 0) {
    return internal;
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


static int
io_bfs_write_batch(io_bfs_upload_t *upload) {
  int fd = upload->fd;
  size_t size = upload->pending_size;
  off_t off = upload->offset;
  off_t aligned = size - size % BFS_ALIGNMENT;
  off_t reserved = 0;

  if(off > INT64_MAX - (off_t)size) {
    errno = EFBIG;
    return -1;
  }

  // Reserve only bytes that have already arrived on the data connection.
  // Restore the write offset afterwards: sceFsBfsExtendFile can move it.
  if(upload->preallocate && aligned) {
    if(!sceFsBfsExtendFile || sceFsBfsExtendFile(fd, off + aligned)) {
      if(sceFsBfsExtendFile && ftruncate(fd, off)) {
	return -1;
      }
      upload->preallocate = false;
    } else {
      reserved = off + aligned;
    }
    if(lseek(fd, off, SEEK_SET) < 0) {
      return -1;
    }
  }

  if(io_nwrite(fd, upload->pending, size)) {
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
  return 0;
}


static void *
io_bfs_writer(void *arg) {
  io_bfs_upload_t *upload = arg;

  pthread_mutex_lock(&upload->mutex);
  for(;;) {
    while(!upload->pending_size && !upload->input_done) {
      pthread_cond_wait(&upload->changed, &upload->mutex);
    }
    if(!upload->pending_size) {
      break;
    }

    pthread_mutex_unlock(&upload->mutex);
    int error = io_bfs_write_batch(upload) ? errno : 0;
    pthread_mutex_lock(&upload->mutex);
    upload->error = error;
    upload->pending_size = 0;
    if(error) {
      // Wake a receive blocked on input so it can report the write failure.
      shutdown(upload->data_fd, SHUT_RD);
    }
    pthread_cond_signal(&upload->changed);
  }
  pthread_mutex_unlock(&upload->mutex);

  return NULL;
}


io_bfs_upload_t *
io_bfs_upload_start(int fd, int data_fd) {
  io_bfs_upload_t *upload = calloc(1, sizeof(*upload) + 2 * BFS_WRITE_BATCH);
  if(!upload) {
    return NULL;
  }

  pthread_once(&bfs_extend_once, io_bfs_resolve_extend);

  upload->fd = fd;
  upload->data_fd = data_fd;
  upload->buffer = upload->storage;
  upload->pending = upload->storage + BFS_WRITE_BATCH;
  upload->preallocate = sceFsBfsExtendFile != NULL;

  if(pthread_mutex_init(&upload->mutex, NULL)) {
    goto fail;
  }
  if(pthread_cond_init(&upload->changed, NULL)) {
    goto destroy_mutex;
  }
  if(pthread_create(&upload->thread, NULL, io_bfs_writer, upload)) {
    goto destroy_cond;
  }
  return upload;

destroy_cond:
  pthread_cond_destroy(&upload->changed);
destroy_mutex:
  pthread_mutex_destroy(&upload->mutex);
fail:
  free(upload);
  return NULL;
}


static int
io_bfs_submit(io_bfs_upload_t *upload) {
  pthread_mutex_lock(&upload->mutex);
  while(upload->pending_size) {
    pthread_cond_wait(&upload->changed, &upload->mutex);
  }

  int error = upload->error;
  if(!error) {
    // The writer owns the pending buffer until its entire batch is written.
    char *next = upload->pending;
    upload->pending = upload->buffer;
    upload->buffer = next;
    upload->pending_size = upload->buffered;
    upload->buffered = 0;
    pthread_cond_signal(&upload->changed);
  }
  pthread_mutex_unlock(&upload->mutex);

  if(error) {
    errno = error;
    return -1;
  }
  return 0;
}


int
io_bfs_upload_write(io_bfs_upload_t *upload, int fd, const void *buf, size_t size) {
  if(!upload) {
    return io_nwrite(fd, buf, size);
  }

  const char *data = buf;

  while(size) {
    size_t room = BFS_WRITE_BATCH - upload->buffered;
    size_t len = size < room ? size : room;
    memcpy(upload->buffer + upload->buffered, data, len);
    upload->buffered += len;
    data += len;
    size -= len;

    if(upload->buffered == BFS_WRITE_BATCH && io_bfs_submit(upload)) {
      return -1;
    }
  }

  return 0;
}


int
io_bfs_upload_finish(io_bfs_upload_t *upload, off_t expected, off_t *written) {
  if(!upload) {
    if(written) {
      *written = expected;
    }
    return 0;
  }

  if(upload->buffered) {
    io_bfs_submit(upload);
  }
  pthread_mutex_lock(&upload->mutex);
  upload->input_done = true;
  pthread_cond_signal(&upload->changed);
  pthread_mutex_unlock(&upload->mutex);

  pthread_join(upload->thread, NULL);
  int error = upload->error;
  if(written) {
    // Completed batches only. A failed batch may have been truncated back to
    // this offset, so it is safe to ftruncate() here without extending the file.
    *written = upload->offset;
  }
  if(!error && upload->offset != expected) {
    error = EIO;
  }
  pthread_cond_destroy(&upload->changed);
  pthread_mutex_destroy(&upload->mutex);
  free(upload);

  if(error) {
    errno = error;
    return -1;
  }
  return 0;
}


int
io_bfs_sync(int fd) {
  int internal;
  int err;

  internal = io_bfs_is_internal(fd);
  if(internal <= 0) {
    return internal;
  }

  do {
    err = fsync(fd);
  } while(err && errno == EINTR);

  return err;
}


static int
io_bfs_split_parent(const char *path, char *dir, size_t dir_cap,
		    char *base, size_t base_cap) {
  size_t end;
  size_t slash;
  size_t base_len;

  if(!path || !path[0]) {
    errno = EINVAL;
    return -1;
  }

  end = strlen(path);
  while(end > 1 && path[end - 1] == '/') {
    end--;
  }

  slash = end;
  while(slash > 0 && path[slash - 1] != '/') {
    slash--;
  }

  if(slash == 0) {
    errno = EINVAL;
    return -1;
  }

  base_len = end - slash;
  if(base_len == 0 || base_len >= base_cap) {
    errno = base_len == 0 ? EINVAL : ENAMETOOLONG;
    return -1;
  }

  memcpy(base, path + slash, base_len);
  base[base_len] = '\0';
  if(!strcmp(base, ".") || !strcmp(base, "..")) {
    errno = EINVAL;
    return -1;
  }

  if(slash == 1) {
    if(dir_cap < 2) {
      errno = ENAMETOOLONG;
      return -1;
    }
    dir[0] = '/';
    dir[1] = '\0';
  } else {
    size_t dir_len = slash - 1;
    if(dir_len >= dir_cap) {
      errno = ENAMETOOLONG;
      return -1;
    }
    memcpy(dir, path, dir_len);
    dir[dir_len] = '\0';
  }

  return 0;
}


int
io_bfs_sync_dirfd(int dirfd) {
  int internal;
  int err;

  if(dirfd < 0) {
    return 0;
  }

  internal = io_bfs_is_internal(dirfd);
  if(internal <= 0) {
    return internal;
  }

  do {
    err = fsync(dirfd);
  } while(err && errno == EINTR);
  if(err && (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOSYS)) {
    err = 0;
  }

  return err;
}


int
io_bfs_open_store(const char *path, int flags, mode_t mode, int *dirfd) {
  char cur[PATH_MAX];
  char dir[PATH_MAX];
  char base[NAME_MAX + 1];
  char linkbuf[PATH_MAX];
  char next[PATH_MAX];

  *dirfd = -1;
  if(strlen(path) >= sizeof(cur)) {
    errno = ENAMETOOLONG;
    return -1;
  }
  strcpy(cur, path);

  for(int depth = 0; depth < 16; depth++) {
    int parent;
    int fd;
    size_t curlen = strlen(cur);

    if(curlen > 0 && cur[curlen - 1] == '/') {
      errno = EISDIR;
      return -1;
    }

    if(io_bfs_split_parent(cur, dir, sizeof(dir), base, sizeof(base))) {
      return -1;
    }

    parent = open(dir, O_RDONLY | O_DIRECTORY);
    if(parent < 0) {
      return -1;
    }

    fd = openat(parent, base, flags | O_NOFOLLOW, mode);
    if(fd >= 0) {
      *dirfd = parent;
      return fd;
    }

    if(errno != ELOOP && errno != EMLINK) {
      int saved = errno;
      close(parent);
      errno = saved;
      return -1;
    }

    ssize_t n = readlinkat(parent, base, linkbuf, sizeof(linkbuf) - 1);
    int saved = errno;
    close(parent);
    if(n < 0) {
      errno = saved;
      return -1;
    }
    linkbuf[n] = '\0';

    if(linkbuf[0] == '/') {
      if((size_t)n >= sizeof(cur)) {
        errno = ENAMETOOLONG;
        return -1;
      }
      memcpy(cur, linkbuf, (size_t)n + 1);
    } else {
      size_t dlen = strlen(dir);
      bool need_slash = dlen > 0 && dir[dlen - 1] != '/';
      if(dlen + (need_slash ? 1 : 0) + (size_t)n >= sizeof(next)) {
        errno = ENAMETOOLONG;
        return -1;
      }
      memcpy(next, dir, dlen);
      if(need_slash) {
        next[dlen++] = '/';
      }
      memcpy(next + dlen, linkbuf, (size_t)n + 1);
      strcpy(cur, next);
    }
  }

  errno = ELOOP;
  return -1;
}


int
io_bfs_rename(const char *oldpath, const char *newpath, int *sync_failed) {
  char src_dir[PATH_MAX];
  char dst_dir[PATH_MAX];
  char src_base[NAME_MAX + 1];
  char dst_base[NAME_MAX + 1];
  int src_dirfd = -1;
  int dst_dirfd = -1;
  int err;
  int saved;

  *sync_failed = 0;

  bool src_dir_suffix = false;
  bool dst_dir_suffix = false;
  if(oldpath && oldpath[0]) {
    size_t len = strlen(oldpath);
    src_dir_suffix = len > 1 && oldpath[len - 1] == '/';
  }
  if(newpath && newpath[0]) {
    size_t len = strlen(newpath);
    dst_dir_suffix = len > 1 && newpath[len - 1] == '/';
  }

  if(io_bfs_split_parent(oldpath, src_dir, sizeof(src_dir), src_base, sizeof(src_base)) ||
     io_bfs_split_parent(newpath, dst_dir, sizeof(dst_dir), dst_base, sizeof(dst_base))) {
    return -1;
  }

  src_dirfd = open(src_dir, O_RDONLY | O_DIRECTORY);
  if(src_dirfd < 0) {
    return -1;
  }

  if(src_dir_suffix || dst_dir_suffix) {
    struct stat st;

    if(fstatat(src_dirfd, src_base, &st, AT_SYMLINK_NOFOLLOW)) {
      saved = errno;
      close(src_dirfd);
      errno = saved;
      return -1;
    }
    if(!S_ISDIR(st.st_mode)) {
      errno = ENOTDIR;
      close(src_dirfd);
      return -1;
    }
  }

  dst_dirfd = open(dst_dir, O_RDONLY | O_DIRECTORY);
  if(dst_dirfd < 0) {
    saved = errno;
    close(src_dirfd);
    errno = saved;
    return -1;
  }

  if(renameat(src_dirfd, src_base, dst_dirfd, dst_base)) {
    saved = errno;
    close(src_dirfd);
    close(dst_dirfd);
    errno = saved;
    return -1;
  }

  err = io_bfs_sync_dirfd(src_dirfd);
  saved = errno;
  if(!err) {
    err = io_bfs_sync_dirfd(dst_dirfd);
    saved = errno;
  }

  close(src_dirfd);
  close(dst_dirfd);

  if(err) {
    *sync_failed = 1;
    errno = saved;
    return -1;
  }

  return 0;
}
