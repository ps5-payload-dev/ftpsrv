/* Copyright (C) 2024 John Törnblom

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

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#if defined(__PROSPERO__)
#include <ps5/klog.h>
#elif defined( __ORBIS__)
#include <ps4/klog.h>
#else
#define klog_puts(s)
#define klog_printf(s, ...)
#endif

/**
 * Log to stdout and klog
 **/
#define FTP_LOG_PUTS(s) do {				\
    puts(s);						\
    klog_puts(s);					\
  } while(0)

#define FTP_LOG_PRINTF(s, ...) do {			\
    printf(s, __VA_ARGS__);				\
    klog_printf(s, __VA_ARGS__);			\
  } while(0)

static inline void
ftp_log_strerror(int errnum, char *buf, size_t buflen) {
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

#define FTP_LOG_PERROR(s) do {						\
    char ftp_log_err_[256];						\
    int ftp_log_saved_ = errno;						\
    ftp_log_strerror(ftp_log_saved_, ftp_log_err_, sizeof(ftp_log_err_)); \
    printf("%s:%d:%s: %s\n", __FILE__, __LINE__, s, ftp_log_err_);	\
    klog_printf("%s:%d:%s: %s\n", __FILE__, __LINE__, s, ftp_log_err_);	\
    errno = ftp_log_saved_;						\
  } while(0)
