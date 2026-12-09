/* Copyright (C) 2025 John Törnblom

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

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>


/**
 * Size of the buffer used for copying data from one file descriptor to another.
 **/
#define IO_COPY_BUFSIZE 0x100000


/**
 * Read exactly N bytes from the given file descriptor.
 **/
int io_nread(int fd, void* buf, size_t n);


/**
 * Write exactly N bytes to the given file descriptor.
 **/
int io_nwrite(int fd, const void* buf, size_t n);


/**
 * Copy exactly N bytes from one file descriptor to another.
 **/
int io_ncopy(int fd_in, int fd_out, size_t size);


/**
 * Copy exactly N bytes from a file descriptor to a socket.
 **/
int io_sendfile(int fd, int sock, off_t off, size_t n);


/**
 * Read exactly N bytes from the given file descriptor without affecting its
 * position.
 **/
int io_pread(int fd, void* buf, size_t n, off_t off);


/**
 * Write exactly N bytes to the given file descriptor without affecting its
 * position.
 **/
int io_pwrite(int fd, const void* buf, size_t n, off_t off);


/**
 * Copy exactly N bytes from one file descriptor to another without afftecting
 * their positions.
 **/
int io_pcopy(int fd_in, int fd_out, off_t off_in, off_t off_out, size_t n);


#ifdef __PROSPERO__
#define IO_BFS_WRITE_BATCH (8 * IO_COPY_BUFSIZE)

typedef struct io_bfs_upload {
  char *buffer;
  size_t buffered;
  off_t offset;
} io_bfs_upload_t;

/**
 * Lock internal BFS files for upload and return whether they can be extended.
 **/
int io_bfs_prepare(int fd, bool from_start);

int io_bfs_upload_write(io_bfs_upload_t *upload, int fd, const void *buf, size_t size);
int io_bfs_upload_flush(io_bfs_upload_t *upload, int fd);
#endif
