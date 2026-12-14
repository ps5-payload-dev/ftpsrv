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


static int
io_bfs_path_is_internal(const char *path) {
  struct statfs fs;

  if(statfs(path, &fs)) {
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
io_bfs_upload_finish(io_bfs_upload_t *upload, off_t expected) {
  if(!upload) {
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


int
io_bfs_open_parent(const char *path, int *dirfd) {
  char dir[PATH_MAX];
  size_t len;
  int internal;
  int fd;

  *dirfd = -1;
  if(!path || !path[0]) {
    return 0;
  }

  len = strlen(path);
  while(len > 1 && path[len - 1] == '/') {
    len--;
  }

  while(len > 0 && path[len - 1] != '/') {
    len--;
  }

  if(len == 0) {
    return 0;
  }

  if(len == 1) {
    dir[0] = '/';
    dir[1] = '\0';
  } else {
    len--;
    if(len >= sizeof(dir)) {
      errno = ENAMETOOLONG;
      return -1;
    }
    memcpy(dir, path, len);
    dir[len] = '\0';
  }

  internal = io_bfs_path_is_internal(dir);
  if(internal <= 0) {
    return internal;
  }

  fd = open(dir, O_RDONLY | O_DIRECTORY);
  if(fd < 0) {
    return -1;
  }

  *dirfd = fd;
  return 0;
}


int
io_bfs_sync_dirfd(int dirfd) {
  int err;

  if(dirfd < 0) {
    return 0;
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
io_bfs_sync_parent(const char *path) {
  int dirfd = -1;
  int err;

  if(io_bfs_open_parent(path, &dirfd)) {
    return -1;
  }

  err = io_bfs_sync_dirfd(dirfd);
  int saved = errno;
  if(dirfd >= 0) {
    close(dirfd);
  }
  errno = saved;
  return err;
}
