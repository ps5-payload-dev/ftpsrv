/* Copyright (C) 2023 John Törnblom

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "cmd.h"
#include "io.h"
#include "log.h"
#include "self.h"


static void
ftp_copy_strerror(int errnum, char *buf, size_t buflen) {
  if(!buflen) {
    return;
  }
  buf[0] = '\0';
#if defined(__GLIBC__) && defined(_GNU_SOURCE)
  {
    const char *msg = strerror_r(errnum, buf, buflen);
    if(msg && msg != buf) {
      strncpy(buf, msg, buflen - 1);
      buf[buflen - 1] = '\0';
    }
  }
#else
  if(strerror_r(errnum, buf, buflen)) {
    strncpy(buf, "Unknown error", buflen - 1);
    buf[buflen - 1] = '\0';
  }
#endif
}


/**
 * Create a string representation of a file mode.
 **/
static void
ftp_mode_string(mode_t mode, char *buf) {
  char c, d;
  int i, bit;

  buf[10] = 0;
  for(i=0; i<9; i++) {
    bit = mode & (1<<i);
    c = i%3;
    if(!c && (mode & (1<<((d=i/3)+9)))) {
      c = "tss"[(int)d];
      if (!bit) c &= ~0x20;
    } else c = bit ? "xwr"[(int)c] : '-';
    buf[9-i] = c;
  }

  if (S_ISDIR(mode)) c = 'd';
  else if (S_ISBLK(mode)) c = 'b';
  else if (S_ISCHR(mode)) c = 'c';
  else if (S_ISLNK(mode)) c = 'l';
  else if (S_ISFIFO(mode)) c = 'p';
  else if (S_ISSOCK(mode)) c = 's';
  else c = '-';
  *buf = c;
}


static void
ftp_close_fd(int *fd) {
  if(*fd >= 0) {
    close(*fd);
    *fd = -1;
  }
}


static int
ftp_peer_addr(int fd, struct sockaddr_in *addr) {
  socklen_t len = sizeof(*addr);

  memset(addr, 0, sizeof(*addr));
  if(getpeername(fd, (struct sockaddr*)addr, &len)) {
    return -1;
  }
  if(addr->sin_family != AF_INET) {
    errno = EAFNOSUPPORT;
    return -1;
  }
  return 0;
}


/**
 * Open the data connection.
 */
int
ftp_data_open(ftp_env_t *env) {
  struct sockaddr_in data_addr;
  struct sockaddr_in peer_addr;
  struct sockaddr_in ctrl_addr;
  socklen_t addr_len = sizeof(data_addr);
  int opt;

  if(env->data_fd >= 0) {
    ftp_data_close(env);
  }

  if(env->data_addr.sin_port) {
    if((env->data_fd=socket(AF_INET, SOCK_STREAM, 0)) < 0) {
      return -1;
    }
    if(connect(env->data_fd, (struct sockaddr*)&env->data_addr,
	       sizeof(env->data_addr))) {
      ftp_close_fd(&env->data_fd);
      memset(&env->data_addr, 0, sizeof(env->data_addr));
      return -1;
    }
    memset(&env->data_addr, 0, sizeof(env->data_addr));
  } else {
    if(env->passive_fd < 0) {
      errno = ENOTCONN;
      return -1;
    }
    if((env->data_fd=accept(env->passive_fd, (struct sockaddr*)&data_addr,
			    &addr_len)) < 0) {
      ftp_close_fd(&env->passive_fd);
      return -1;
    }
    ftp_close_fd(&env->passive_fd);

    if(ftp_peer_addr(env->data_fd, &peer_addr) ||
       ftp_peer_addr(env->active_fd, &ctrl_addr) ||
       peer_addr.sin_addr.s_addr != ctrl_addr.sin_addr.s_addr) {
      ftp_close_fd(&env->data_fd);
      errno = EPERM;
      return -1;
    }
  }

  opt = 0x100000;
  if(setsockopt(env->data_fd, SOL_SOCKET, SO_SNDBUF, &opt, sizeof(opt)) < 0) {
    ftp_close_fd(&env->data_fd);
    return -1;
  }
  if(setsockopt(env->data_fd, SOL_SOCKET, SO_RCVBUF, &opt, sizeof(opt)) < 0) {
    ftp_close_fd(&env->data_fd);
    return -1;
  }

  return 0;
}


static int
ftp_data_unavailable(ftp_env_t *env) {
  return ftp_active_printf(env, "425 Can't open data connection.\r\n");
}


/**
 * Transmit a formatted string via an existing data connection.
 **/
static int
ftp_data_printf(ftp_env_t *env, const char *fmt, ...) {
  char buf[0x1000];
  int len;
  va_list args;

  va_start(args, fmt);
  len = vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);

  if(len < 0) {
    errno = EIO;
    return -1;
  }
  if((size_t)len >= sizeof(buf)) {
    len = (int)sizeof(buf) - 1;
  }

  if(io_nwrite(env->data_fd, buf, (size_t)len)) {
    return -1;
  }

  return 0;
}


/**
 * Read data from an existing data connection.
 **/
static ssize_t
ftp_data_read(ftp_env_t *env, void *buf, size_t count) {
  return recv(env->data_fd, buf, count, 0);
}


/**
 * Close the data connection.
 **/
int
ftp_data_close(ftp_env_t *env) {
  int fd = env->data_fd;

  env->data_fd = -1;
  if(fd < 0) {
    return 0;
  }
  if(close(fd)) {
    return -1;
  }

  return 0;
}


/**
 * Write a string to the active connection with printf semantics.
 **/
int
ftp_active_printf(ftp_env_t *env, const char *fmt, ...) {
  char buf[0x1000];
  int len;
  va_list args;

  va_start(args, fmt);
  len = vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);

  if(len < 0) {
    errno = EIO;
    return -1;
  }
  if((size_t)len >= sizeof(buf)) {
    len = (int)sizeof(buf) - 1;
  }

  if(io_nwrite(env->active_fd, buf, (size_t)len)) {
    return -1;
  }

  return 0;
}


/**
 * Write a string to the active connection with perror semantics.
 **/
int
ftp_perror(ftp_env_t *env) {
  char buf[255];

  ftp_copy_strerror(errno, buf, sizeof(buf));
  return ftp_active_printf(env, "550 %s\r\n", buf);
}


#ifdef __PROSPERO__
static int
ftp_sync_perror(ftp_env_t *env, const char *action) {
  char buf[255];

  ftp_copy_strerror(errno, buf, sizeof(buf));
  return ftp_active_printf(env, "451 %s, durability sync failed: %s\r\n", action, buf);
}
#endif


static int
ftp_push_component(char *out, size_t out_size, size_t *used, const char *comp, size_t len) {
  if(!len) {
    return 0;
  }
  if(*used > 1) {
    if(*used + 1 + len >= out_size) {
      errno = ENAMETOOLONG;
      return -1;
    }
    out[(*used)++] = '/';
  } else if(*used + len >= out_size) {
    errno = ENAMETOOLONG;
    return -1;
  }
  memcpy(out + *used, comp, len);
  *used += len;
  out[*used] = '\0';
  return 0;
}


static int
ftp_normalize_path(const char *path, char *out, size_t out_size) {
  const char *p = path;
  size_t used = 0;

  if(out_size < 2) {
    errno = ENAMETOOLONG;
    return -1;
  }

  out[0] = '/';
  out[1] = '\0';
  used = 1;

  while(*p) {
    const char *start;
    size_t len;

    while(*p == '/') {
      p++;
    }
    if(!*p) {
      break;
    }

    start = p;
    while(*p && *p != '/') {
      p++;
    }
    len = (size_t)(p - start);

    if(len == 1 && start[0] == '.') {
      continue;
    }
    if(len == 2 && start[0] == '.' && start[1] == '.') {
      if(used > 1) {
	while(used > 1 && out[used - 1] != '/') {
	  used--;
	}
	if(used > 1) {
	  used--;
	}
	out[used] = '\0';
      }
      continue;
    }

    if(ftp_push_component(out, out_size, &used, start, len)) {
      return -1;
    }
  }

  if(used == 0) {
    out[0] = '/';
    out[1] = '\0';
  }

  return 0;
}


/**
 * Create an absolute path from the current working directory.
 **/
int
ftp_abspath(ftp_env_t *env, char *abspath, size_t abspath_size, const char *path) {
  char joined[PATH_MAX];
  int n;

  if(!path || !path[0] || !abspath || abspath_size < 2) {
    errno = EINVAL;
    return -1;
  }

  if(path[0] != '/') {
    n = snprintf(joined, sizeof(joined), "%s/%s", env->cwd, path);
    if(n < 0 || (size_t)n >= sizeof(joined)) {
      errno = ENAMETOOLONG;
      return -1;
    }
  } else {
    if(strlen(path) >= sizeof(joined)) {
      errno = ENAMETOOLONG;
      return -1;
    }
    strcpy(joined, path);
  }

  return ftp_normalize_path(joined, abspath, abspath_size);
}


static int
ftp_path_error(ftp_env_t *env) {
  if(errno == ENAMETOOLONG) {
    return ftp_active_printf(env, "553 File name too long\r\n");
  }
  return ftp_perror(env);
}


static int
ftp_open_passive(ftp_env_t *env, uint16_t *port_out, uint32_t *addr_out) {
  socklen_t sockaddr_len = sizeof(struct sockaddr_in);
  struct sockaddr_in sockaddr;
  int ret_errno;

  memset(&env->data_addr, 0, sizeof(env->data_addr));

  if(getsockname(env->active_fd, (struct sockaddr*)&sockaddr, &sockaddr_len)) {
    return -1;
  }
  *addr_out = sockaddr.sin_addr.s_addr;

  if(env->passive_fd >= 0) {
    close(env->passive_fd);
    env->passive_fd = -1;
  }

  if((env->passive_fd=socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    return -1;
  }

  memset(&sockaddr, 0, sockaddr_len);
  sockaddr.sin_family = AF_INET;
  sockaddr.sin_addr.s_addr = htonl(INADDR_ANY);
  sockaddr.sin_port = htons(0);

  if(bind(env->passive_fd, (struct sockaddr*)&sockaddr, sockaddr_len) != 0) {
    ret_errno = errno;
    ftp_close_fd(&env->passive_fd);
    errno = ret_errno;
    return -1;
  }

  if(listen(env->passive_fd, 1) != 0) {
    ret_errno = errno;
    ftp_close_fd(&env->passive_fd);
    errno = ret_errno;
    return -1;
  }

  if(getsockname(env->passive_fd, (struct sockaddr*)&sockaddr, &sockaddr_len)) {
    ret_errno = errno;
    ftp_close_fd(&env->passive_fd);
    errno = ret_errno;
    return -1;
  }

  *port_out = ntohs(sockaddr.sin_port);
  return 0;
}


/**
 * Enter passive mode.
 **/
int
ftp_cmd_PASV(ftp_env_t *env, const char* arg) {
  uint32_t addr = 0;
  uint16_t port = 0;
  uint8_t *octets;

  (void)arg;

  if(ftp_open_passive(env, &port, &addr)) {
    return ftp_perror(env);
  }

  octets = (uint8_t*)&addr;
  return ftp_active_printf(env, "227 Entering Passive Mode (%u,%u,%u,%u,%u,%u).\r\n",
			   octets[0], octets[1], octets[2], octets[3],
			   (unsigned)(port >> 8), (unsigned)(port & 0xFF));
}


/**
 * Enter extended passive mode.
 **/
int
ftp_cmd_EPSV(ftp_env_t *env, const char* arg) {
  uint32_t addr = 0;
  uint16_t port = 0;

  (void)arg;

  if(ftp_open_passive(env, &port, &addr)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "229 Entering Extended Passive Mode (|||%u|)\r\n",
			   (unsigned)port);
}


/**
 * Change the working directory to its parent.
 **/
int
ftp_cmd_CDUP(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];

  (void)arg;

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), "..")) {
    return ftp_perror(env);
  }

  snprintf(env->cwd, sizeof(env->cwd), "%s", pathbuf);
  return ftp_active_printf(env, "250 OK\r\n");
}


static int
ftp_parse_octal_mode(const char *text, mode_t *mode) {
  unsigned long value = 0;
  size_t i;

  if(!text[0]) {
    return -1;
  }

  for(i=0; text[i]; i++) {
    if(text[i] < '0' || text[i] > '7') {
      return -1;
    }
    value = (value << 3) | (unsigned long)(text[i] - '0');
    if(value > 07777) {
      return -1;
    }
  }

  if(i < 3 || i > 4) {
    return -1;
  }

  *mode = (mode_t)value;
  return 0;
}


/**
 * Change the permission mode bits of a path.
 **/
int
ftp_cmd_CHMOD(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];
  char modebuf[8];
  mode_t mode = 0;
  const char* ptr;
  size_t modelen;

  if(!arg[0] || !(ptr=strchr(arg, ' '))) {
    return ftp_active_printf(env, "501 Usage: CHMOD <MODE> <PATH>\r\n");
  }

  modelen = (size_t)(ptr - arg);
  if(modelen == 0 || modelen >= sizeof(modebuf)) {
    return ftp_active_printf(env, "501 Invalid mode\r\n");
  }
  memcpy(modebuf, arg, modelen);
  modebuf[modelen] = '\0';

  if(ftp_parse_octal_mode(modebuf, &mode)) {
    return ftp_active_printf(env, "501 Invalid mode\r\n");
  }

  while(*ptr == ' ') {
    ptr++;
  }
  if(!*ptr) {
    return ftp_active_printf(env, "501 Usage: CHMOD <MODE> <PATH>\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), ptr)) {
    return ftp_path_error(env);
  }

  if(chmod(pathbuf, mode)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "200 OK\r\n");
}


/**
 * Change the working directory.
 **/
int
ftp_cmd_CWD(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];
  struct stat st;

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: CWD <PATH>\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
  if(stat(pathbuf, &st)) {
    return ftp_perror(env);
  }

  if(!S_ISDIR(st.st_mode)) {
    return ftp_active_printf(env, "550 No such directory\r\n");
  }

  snprintf(env->cwd, sizeof(env->cwd), "%s", pathbuf);

  return ftp_active_printf(env, "250 OK\r\n");
}


/**
 * Delete a given file.
 **/
int
ftp_cmd_DELE(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: DELE <FILENAME>\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
  if(unlink(pathbuf)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "226 File deleted\r\n");
}


/**
 * List supported FTP protocol extensions.
 **/
int
ftp_cmd_FEAT(ftp_env_t *env, const char *arg) {
  (void)arg;
  return ftp_active_printf(env,
                           "211-Features:\r\n"
                           " EPSV\r\n"
                           " MDTM\r\n"
                           " MLSD\r\n"
                           " MLST type*;size*;modify*;\r\n"
                           " PASV\r\n"
                           " REST STREAM\r\n"
                           " SIZE\r\n"
                           " UTF8\r\n"
                           " KILL\r\n"
                           " MTRW\r\n"
                           " SELF\r\n"
                           "211 End\r\n");
}


static const char *
ftp_list_path_arg(const char *arg) {
  const char *p = arg;

  while(*p == ' ') {
    p++;
  }

  // Skip LIST flags such as "-la".
  while(*p == '-') {
    while(*p && *p != ' ') {
      p++;
    }
    while(*p == ' ') {
      p++;
    }
  }

  return p;
}


static int
ftp_list_dir(ftp_env_t *env, const char *dirpath, int machine) {
  char pathbuf[PATH_MAX];
  struct dirent *ent;
  struct stat statbuf;
  char timebuf[20];
  char modebuf[20];
  struct tm tm;
  DIR *dir;
  int err;
  size_t elf_size;

  if(!(dir=opendir(dirpath))) {
    return ftp_perror(env);
  }

  if(ftp_data_open(env)) {
    err = ftp_data_unavailable(env);
    closedir(dir);
    return err;
  }

  if(ftp_active_printf(env, "150 Opening data transfer\r\n")) {
    ftp_data_close(env);
    closedir(dir);
    return -1;
  }

  while((ent=readdir(dir))) {
    int n = snprintf(pathbuf, sizeof(pathbuf), "%s/%s",
		     !strcmp(dirpath, "/") ? "" : dirpath, ent->d_name);
    if(n < 0 || (size_t)n >= sizeof(pathbuf)) {
      continue;
    }

    if(stat(pathbuf, &statbuf) != 0) {
      continue;
    }

    if(env->self2elf && S_ISREG(statbuf.st_mode) && self_is_valid(pathbuf) == 1) {
      if(!self_get_elfsize(pathbuf, &elf_size) && elf_size) {
	statbuf.st_size = (off_t)elf_size;
      }
    }

    gmtime_r(&statbuf.st_mtim.tv_sec, &tm);
    if(machine) {
      strftime(timebuf, sizeof(timebuf), "%Y%m%d%H%M%S", &tm);
      if(ftp_data_printf(env, "type=%s;size=%llu;modify=%s; %s\r\n",
			 S_ISDIR(statbuf.st_mode) ? "dir" : "file",
			 (unsigned long long)statbuf.st_size, timebuf, ent->d_name)) {
	ftp_data_close(env);
	closedir(dir);
	return -1;
      }
    } else {
      ftp_mode_string(statbuf.st_mode, modebuf);
      strftime(timebuf, sizeof(timebuf), "%b %d %H:%M", &tm);
      if(ftp_data_printf(env, "%s %ju %ju %ju %llu %s %s\r\n", modebuf,
			 (uintmax_t)statbuf.st_nlink, (uintmax_t)statbuf.st_uid,
			 (uintmax_t)statbuf.st_gid,
			 (unsigned long long)statbuf.st_size, timebuf, ent->d_name)) {
	ftp_data_close(env);
	closedir(dir);
	return -1;
      }
    }
  }

  if(ftp_data_close(env)) {
    err = ftp_perror(env);
    closedir(dir);
    return err;
  }

  if(closedir(dir)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "226 Transfer complete\r\n");
}


/**
 * Trasfer a list of files and folder.
 **/
int
ftp_cmd_LIST(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];
  const char *p = ftp_list_path_arg(arg);

  if(p[0]) {
    if(ftp_abspath(env, pathbuf, sizeof(pathbuf), p)) {
      return ftp_path_error(env);
    }
  } else {
    snprintf(pathbuf, sizeof(pathbuf), "%s", env->cwd);
  }

  return ftp_list_dir(env, pathbuf, 0);
}


/**
 * Create a new directory at a given path.
 **/
int
ftp_cmd_MKD(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: MKD <DIRNAME>\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
  if(mkdir(pathbuf, 0777)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "226 Directory created\r\n");
}


/**
 * Transfer a machine-readable directory listing.
 **/
int
ftp_cmd_MLSD(ftp_env_t *env, const char *arg) {
  char pathbuf[PATH_MAX];

  if(arg[0]) {
    if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
      return ftp_path_error(env);
    }
  } else {
    snprintf(pathbuf, sizeof(pathbuf), "%s", env->cwd);
  }

  return ftp_list_dir(env, pathbuf, 1);
}


static int
ftp_stat_path(ftp_env_t *env, const char *arg, char *pathbuf, size_t pathbuf_size,
	      struct stat *st) {
  if(!arg[0]) {
    ftp_active_printf(env, "501 Missing path\r\n");
    return -1;
  }
  if(ftp_abspath(env, pathbuf, pathbuf_size, arg)) {
    ftp_path_error(env);
    return -1;
  }
  if(stat(pathbuf, st)) {
    ftp_perror(env);
    return -1;
  }
  return 0;
}


/**
 * Return machine-readable metadata for a single path.
 **/
int
ftp_cmd_MLST(ftp_env_t *env, const char *arg) {
  char pathbuf[PATH_MAX];
  struct stat st;
  char timebuf[20];
  struct tm tm;
  size_t elf_size;
  const char *name;

  if(ftp_stat_path(env, arg, pathbuf, sizeof(pathbuf), &st)) {
    return 0;
  }

  if(env->self2elf && S_ISREG(st.st_mode) && self_is_valid(pathbuf) == 1) {
    if(!self_get_elfsize(pathbuf, &elf_size) && elf_size) {
      st.st_size = (off_t)elf_size;
    }
  }

  gmtime_r(&st.st_mtim.tv_sec, &tm);
  strftime(timebuf, sizeof(timebuf), "%Y%m%d%H%M%S", &tm);

  name = strrchr(pathbuf, '/');
  name = name ? name + 1 : pathbuf;
  if(!name[0]) {
    name = pathbuf;
  }

  if(ftp_active_printf(env, "250-Listing %s\r\n", pathbuf)) {
    return -1;
  }
  if(ftp_active_printf(env, " type=%s;size=%llu;modify=%s; %s\r\n",
		       S_ISDIR(st.st_mode) ? "dir" : "file",
		       (unsigned long long)st.st_size, timebuf, name)) {
    return -1;
  }
  return ftp_active_printf(env, "250 End\r\n");
}


/**
 * Return the modification time of a path.
 **/
int
ftp_cmd_MDTM(ftp_env_t *env, const char *arg) {
  char pathbuf[PATH_MAX];
  struct stat st;
  char timebuf[20];
  struct tm tm;

  if(ftp_stat_path(env, arg, pathbuf, sizeof(pathbuf), &st)) {
    return 0;
  }

  gmtime_r(&st.st_mtim.tv_sec, &tm);
  strftime(timebuf, sizeof(timebuf), "%Y%m%d%H%M%S", &tm);
  return ftp_active_printf(env, "213 %s\r\n", timebuf);
}


/**
 * No operation.
 **/
int
ftp_cmd_NOOP(ftp_env_t *env, const char* arg) {
  (void)arg;
  return ftp_active_printf(env, "200 NOOP OK\r\n");
}


/**
 * Negotiate UTF-8.
 **/
int
ftp_cmd_OPTS(ftp_env_t *env, const char* arg) {
  if(!strcasecmp(arg, "UTF8 ON") || !strcasecmp(arg, "UTF8")) {
    return ftp_active_printf(env, "200 UTF8 ON\r\n");
  }
  if(!strcasecmp(arg, "UTF8 OFF")) {
    return ftp_active_printf(env, "200 UTF8 OFF\r\n");
  }
  return ftp_active_printf(env, "501 Option not understood\r\n");
}


static int
ftp_parse_port_arg(const char *arg, uint8_t addr[6]) {
  unsigned int vals[6];
  int n;

  n = sscanf(arg, "%u,%u,%u,%u,%u,%u",
	     &vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5]);
  if(n != 6) {
    return -1;
  }
  for(int i=0; i<6; i++) {
    if(vals[i] > 255) {
      return -1;
    }
    addr[i] = (uint8_t)vals[i];
  }
  if(addr[4] == 0 && addr[5] == 0) {
    return -1;
  }
  return 0;
}


/**
 * Establish a data connection with client.
 **/
int
ftp_cmd_PORT(ftp_env_t *env, const char* arg) {
  struct sockaddr_in ctrl_addr;
  uint8_t addr[6];
  uint32_t s_addr;
  uint16_t port;

  if(ftp_parse_port_arg(arg, addr)) {
    return ftp_active_printf(env, "501 Usage: PORT <addr>\r\n");
  }

  memcpy(&s_addr, addr, sizeof(s_addr));
  if(ftp_peer_addr(env->active_fd, &ctrl_addr)) {
    return ftp_perror(env);
  }
  if(ctrl_addr.sin_addr.s_addr != s_addr) {
    return ftp_active_printf(env, "500 Illegal PORT command\r\n");
  }

  if(env->data_fd >= 0) {
    ftp_data_close(env);
  }

  if(env->passive_fd >= 0) {
    close(env->passive_fd);
    env->passive_fd = -1;
  }

  port = (uint16_t)((addr[4] << 8) | addr[5]);

  env->data_addr.sin_family = AF_INET;
  env->data_addr.sin_addr.s_addr = s_addr;
  env->data_addr.sin_port = htons(port);

  return ftp_active_printf(env, "200 PORT command successful.\r\n");
}


/**
 * Print working directory.
 **/
int
ftp_cmd_PWD(ftp_env_t *env, const char* arg) {
  (void)arg;
  return ftp_active_printf(env, "257 \"%s\"\r\n", env->cwd);
}


/**
 * Disconnect client.
 **/
int
ftp_cmd_QUIT(ftp_env_t *env, const char* arg) {
  (void)arg;
  ftp_active_printf(env, "221 Goodbye\r\n");
  return -1;
}


/**
 * Mark the offset to start from in a future file transer.
 **/
int
ftp_cmd_REST(ftp_env_t *env, const char* arg) {
  char *end = NULL;
  long long value;

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: REST <OFFSET>\r\n");
  }

  errno = 0;
  value = strtoll(arg, &end, 10);
  if(errno || !end || *end || value < 0) {
    return ftp_active_printf(env, "501 Invalid REST offset\r\n");
  }

  env->data_offset = (off_t)value;

  return ftp_active_printf(env, "350 REST OK\r\n");
}


/**
 * Retreive data from a given file.
 **/
static int
ftp_cmd_RETR_fd(ftp_env_t *env, int fd, off_t off) {
  struct stat st;
  int err = 0;
  size_t remaining;

  if(fstat(fd, &st)) {
    return ftp_perror(env);
  }
  if(!S_ISREG(st.st_mode)) {
    return ftp_active_printf(env, "550 Not a regular file\r\n");
  }
  if(off < 0 || off > st.st_size) {
    return ftp_active_printf(env, "550 Invalid restart offset\r\n");
  }
  if(lseek(fd, off, SEEK_SET) < 0) {
    return ftp_perror(env);
  }

  remaining = (size_t)(st.st_size - off);

  if(ftp_active_printf(env, "150 Starting data transfer\r\n")) {
    return -1;
  }

  if(ftp_data_open(env)) {
    return ftp_data_unavailable(env);
  }

  if(io_ncopy(fd, env->data_fd, remaining)) {
    err = ftp_perror(env);
    ftp_data_close(env);
    return err;
  }

  if(ftp_data_close(env)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "226 Transfer completed\r\n");
}


/**
 * Retreive an ELF file embedded within a SELF file.
 **/
static int
ftp_cmd_RETR_self2elf(ftp_env_t *env, int fd, off_t off) {
  FILE* tmpf;
  int err;

  if(!(tmpf=tmpfile())) {
    return ftp_perror(env);
  }

  if(ftp_active_printf(env, "150-Extracting ELF...\r\n")) {
    fclose(tmpf);
    return -1;
  }
  if(self_extract_elf(fd, fileno(tmpf))) {
    if(errno != EBADMSG) {
      err = ftp_perror(env);
      fclose(tmpf);
      return err;
    }
    if(ftp_active_printf(env, "150-Warning: ELF digest mismatch\r\n")) {
      fclose(tmpf);
      return -1;
    }
  }

  rewind(tmpf);
  err = ftp_cmd_RETR_fd(env, fileno(tmpf), off);
  fclose(tmpf);

  return err;
}


/**
 * Retreive data from a given file.
 **/
int
ftp_cmd_RETR(ftp_env_t *env, const char* arg) {
  off_t off = env->data_offset;
  char path[PATH_MAX];
  struct stat st;
  int err;
  int fd;

  env->data_offset = 0;

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: RETR <PATH>\r\n");
  }

  if(ftp_abspath(env, path, sizeof(path), arg)) {
    return ftp_path_error(env);
  }
  if(stat(path, &st)) {
    return ftp_perror(env);
  }
  if(S_ISDIR(st.st_mode)) {
    return ftp_active_printf(env, "550 Not a regular file\r\n");
  }

  if((fd=open(path, O_RDONLY, 0)) < 0) {
    return ftp_perror(env);
  }

  if(env->self2elf && self_is_valid(path) == 1) {
    err = ftp_cmd_RETR_self2elf(env, fd, off);
  } else {
    err = ftp_cmd_RETR_fd(env, fd, off);
  }

  close(fd);
  return err;
}


/**
 * Remove a directory.
 **/
int
ftp_cmd_RMD(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: RMD <DIRNAME>\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
  if(rmdir(pathbuf)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "226 Directory deleted\r\n");
}


/**
 * Specify a path that will later be renamed by the RNTO command.
 **/
int
ftp_cmd_RNFR(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];
  struct stat st;

  env->rename_path[0] = '\0';

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: RNFR <PATH>\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
  if(lstat(pathbuf, &st)) {
    return ftp_perror(env);
  }

  snprintf(env->rename_path, sizeof(env->rename_path), "%s", pathbuf);
  return ftp_active_printf(env, "350 Awaiting new name\r\n");
}


/**
 * Rename a path previously specified by the RNFR command.
 **/
int
ftp_cmd_RNTO(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];
  char from[PATH_MAX];
  struct stat st;

  if(!env->rename_path[0]) {
    return ftp_active_printf(env, "503 Bad sequence of commands\r\n");
  }

  snprintf(from, sizeof(from), "%s", env->rename_path);
  env->rename_path[0] = '\0';

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: RNTO <PATH>\r\n");
  }

  if(lstat(from, &st)) {
    return ftp_perror(env);
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
#ifdef __PROSPERO__
  int sync_failed = 0;
  if(io_bfs_rename(from, pathbuf, &sync_failed)) {
    return sync_failed ? ftp_sync_perror(env, "Path renamed") : ftp_perror(env);
  }
#else
  if(rename(from, pathbuf)) {
    return ftp_perror(env);
  }
#endif

  return ftp_active_printf(env, "226 Path renamed\r\n");
}


/**
 * Obtain the size of a given file.
 **/
int
ftp_cmd_SIZE(ftp_env_t *env, const char* arg) {
  char pathbuf[PATH_MAX];
  struct stat st = {0};
  size_t size;

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: SIZE <FILENAME>\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
  if(stat(pathbuf, &st)) {
    return ftp_active_printf(env, "550 No such file or directory\r\n");
  }
  if(!S_ISREG(st.st_mode)) {
    return ftp_active_printf(env, "550 Not a regular file\r\n");
  }

  if(env->self2elf && self_is_valid(pathbuf) == 1) {
    if(!self_get_elfsize(pathbuf, &size) && size) {
      st.st_size = (off_t)size;
    }
  }

  return ftp_active_printf(env, "213 %"  PRIu64 "\r\n", (uint64_t)st.st_size);
}


/**
 * Store received data in a given file.
 **/
static int
ftp_store(ftp_env_t *env, const char* arg, bool append) {
  off_t off = env->data_offset;
  off_t truncate_off = off;
  char pathbuf[PATH_MAX];
  int err = 0;
  ssize_t len;
  int read_error = 0;
  int fd;
#ifdef __PROSPERO__
  int dirfd = -1;
  io_bfs_upload_t *upload = NULL;
#endif

  env->data_offset = 0;

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: STOR <FILENAME>\r\n");
  }

  if(env->type == 'A') {
    return ftp_active_printf(env, "504 STOR in ASCII mode is not supported\r\n");
  }

  if(ftp_abspath(env, pathbuf, sizeof(pathbuf), arg)) {
    return ftp_path_error(env);
  }
#ifdef __PROSPERO__
  if((fd=io_bfs_open_store(pathbuf, O_CREAT | O_WRONLY, 0777, &dirfd)) < 0) {
    return ftp_perror(env);
  }
#else
  if((fd=open(pathbuf, O_CREAT | O_WRONLY, 0777)) < 0) {
    return ftp_perror(env);
  }
#endif

#ifdef __PROSPERO__
  int bfs = io_bfs_prepare(fd, !append && !off);
  if(bfs < 0) {
    err = ftp_perror(env);
    close(fd);
    if(dirfd >= 0) {
      close(dirfd);
    }
    return err;
  }
#endif

  // A non-zero REST offset is explicit. Otherwise APPE starts at the size of
  // the file now that it is open and, on PS5, locked.
  if(append && !off) {
    struct stat st;

    if(fstat(fd, &st)) {
      err = ftp_perror(env);
      close(fd);
#ifdef __PROSPERO__
      if(dirfd >= 0) {
        close(dirfd);
      }
#endif
      return err;
    }
    off = st.st_size;
    truncate_off = off;
  }

  if(lseek(fd, off, SEEK_SET) < 0) {
    err = ftp_perror(env);
    close(fd);
#ifdef __PROSPERO__
    if(dirfd >= 0) {
      close(dirfd);
    }
#endif
    return err;
  }

  if(ftp_active_printf(env, "150 Opening data transfer\r\n")) {
    close(fd);
#ifdef __PROSPERO__
    if(dirfd >= 0) {
      close(dirfd);
    }
#endif
    return -1;
  }

  if(ftp_data_open(env)) {
    err = ftp_data_unavailable(env);
    close(fd);
#ifdef __PROSPERO__
    if(dirfd >= 0) {
      close(dirfd);
    }
#endif
    return err;
  }

#ifdef __PROSPERO__
  if(bfs) {
    upload = io_bfs_upload_start(fd, env->data_fd);
  }
#endif

  while((len=ftp_data_read(env, env->readbuf, env->readbuf_size)) > 0) {
#ifdef __PROSPERO__
    if(io_bfs_upload_write(upload, fd, env->readbuf, (size_t)len)) {
#else
    if(io_nwrite(fd, env->readbuf, (size_t)len)) {
#endif
      goto transfer_error;
    }
    off += len;
#ifdef __PROSPERO__
    // The async writer can lag the socket. Only a joined writer knows how
    // much of a BFS upload reached disk.
    if(!upload) {
      truncate_off = off;
    }
#else
    truncate_off = off;
#endif
  }

  read_error = len < 0 ? errno : 0;
#ifdef __PROSPERO__
  if(upload) {
    off_t written = truncate_off;
    int write_status = io_bfs_upload_finish(upload, off, &written);
    upload = NULL;
    truncate_off = written;
    if(write_status) {
      goto transfer_error;
    }
  }
#endif
  if(read_error) {
    errno = read_error;
    goto transfer_error;
  }
  if(ftruncate(fd, off)) {
    goto transfer_error;
  }

#ifdef __PROSPERO__
  if(io_bfs_sync(fd)) {
    goto sync_error;
  }
#endif

  err = close(fd);
  fd = -1;
  if(err) {
    goto transfer_error;
  }
#ifdef __PROSPERO__
  if(io_bfs_sync_dirfd(dirfd)) {
    goto sync_error;
  }
  if(dirfd >= 0) {
    close(dirfd);
    dirfd = -1;
  }
#endif
  if(ftp_data_close(env)) {
    return ftp_perror(env);
  }

  return ftp_active_printf(env, "226 Data transfer complete\r\n");

#ifdef __PROSPERO__
sync_error:
  err = ftp_sync_perror(env, "Data written");
  ftp_data_close(env);
  if(fd >= 0) {
    close(fd);
  }
  if(dirfd >= 0) {
    close(dirfd);
  }
  return err;
#endif

transfer_error:
  err = ftp_perror(env);
#ifdef __PROSPERO__
  if(upload) {
    off_t written = truncate_off;
    io_bfs_upload_finish(upload, off, &written);
    upload = NULL;
    truncate_off = written;
  }
#endif
  ftp_data_close(env);
  if(fd >= 0) {
    struct stat st;

    // Shrink a partial overwrite back to the bytes on disk. Never extend: a
    // REST past EOF with no received data must leave the existing length.
    if(!fstat(fd, &st) && truncate_off < st.st_size) {
      ftruncate(fd, truncate_off);
    }
    close(fd);
  }
#ifdef __PROSPERO__
  if(dirfd >= 0) {
    close(dirfd);
  }
#endif
  return err;
}


int
ftp_cmd_STOR(ftp_env_t *env, const char* arg) {
  return ftp_store(env, arg, false);
}


/**
 * Append to an existing file.
 **/
int
ftp_cmd_APPE(ftp_env_t *env, const char* arg) {
  if(!arg[0]) {
    return ftp_active_printf(env, "501 Usage: APPE <FILENAME>\r\n");
  }

  return ftp_store(env, arg, true);
}


/**
 * Return system type.
 **/
int
ftp_cmd_SYST(ftp_env_t *env, const char* arg) {
  (void)arg;
  return ftp_active_printf(env, "215 UNIX Type: L8\r\n");
}


/**
 * Sets the transfer mode (ASCII or Binary).
 **/
int
ftp_cmd_TYPE(ftp_env_t *env, const char* arg) {
  char type;

  if(!arg[0]) {
    return ftp_active_printf(env, "501 Invalid argument to TYPE\r\n");
  }

  type = (char)toupper((unsigned char)arg[0]);
  if((type != 'A' && type != 'I') || (arg[1] && arg[1] != ' ')) {
    return ftp_active_printf(env, "501 Invalid argument to TYPE\r\n");
  }

  env->type = type;
  return ftp_active_printf(env, "200 Type set to %c\r\n", env->type);
}


/**
 * Authenticate user.
 **/
int
ftp_cmd_USER(ftp_env_t *env, const char* arg) {
  (void)arg;
  return ftp_active_printf(env, "230 User logged in\r\n");
}


/**
 * Accept any password after USER.
 **/
int
ftp_cmd_PASS(ftp_env_t *env, const char* arg) {
  (void)arg;
  return ftp_active_printf(env, "230 User logged in\r\n");
}


/**
 * Custom command that terminates the server.
 **/
int
ftp_cmd_KILL(ftp_env_t *env, const char* arg) {
  (void)arg;
  FTP_LOG_PUTS("Server killed");
  exit(EXIT_SUCCESS);
  return -1;
}



/**
 * Custom command to toggle SELF transfer mode.
 **/
int
ftp_cmd_SELF(ftp_env_t *env, const char* arg) {
  if(!arg[0]) {
    env->self2elf = !env->self2elf;
  } else if(!strcasecmp(arg, "ON")) {
    env->self2elf = 1;
  } else if(!strcasecmp(arg, "OFF")) {
    env->self2elf = 0;
  } else {
    return ftp_active_printf(env, "501 Usage: SELF [ON|OFF]\r\n");
  }

  if(env->self2elf) {
    return ftp_active_printf(env, "226 SELF transfer mode enabled\r\n");
  } else {
    return ftp_active_printf(env, "226 SELF transfer mode disabled\r\n");
  }
}


/**
 * Unsupported command.
 **/
int
ftp_cmd_unavailable(ftp_env_t *env, const char* arg) {
  (void)arg;
  return ftp_active_printf(env, "502 Command not implemented\r\n");
}


/**
 * Unknown command.
 **/
int
ftp_cmd_unknown(ftp_env_t *env, const char* arg) {
  (void)arg;
  return ftp_active_printf(env, "502 Command not recognized\r\n");
}


/*
  Local Variables:
  c-file-style: "gnu"
  End:
*/
