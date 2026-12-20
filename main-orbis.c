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

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/sysctl.h>
#include <sys/syscall.h>

#include <ps4/kernel.h>

#include "srv.h"
#include "log.h"


/**
 * Fint the pid of a process with the given name.
 **/
static pid_t
find_pid(const char* name) {
  int mib[4] = {1, 14, 8, 0};
  pid_t mypid = getpid();
  pid_t pid = -1;
  size_t buf_size;
  uint8_t *buf;

  if(sysctl(mib, 4, 0, &buf_size, 0, 0)) {
    FTP_LOG_PERROR("sysctl");
    return -1;
  }

  if(!(buf=malloc(buf_size))) {
    FTP_LOG_PERROR("malloc");
    return -1;
  }

  if(sysctl(mib, 4, buf, &buf_size, 0, 0)) {
    FTP_LOG_PERROR("sysctl");
    free(buf);
    return -1;
  }

  for(uint8_t *ptr=buf; ptr<(buf+buf_size);) {
    int ki_structsize;
    pid_t ki_pid;
    char ki_tdname[20];

    if((size_t)((buf + buf_size) - ptr) < sizeof(int)) {
      break;
    }
    memcpy(&ki_structsize, ptr, sizeof(ki_structsize));
    if(ki_structsize < 467 || (size_t)ki_structsize > (size_t)((buf + buf_size) - ptr)) {
      break;
    }
    memcpy(&ki_pid, ptr + 72, sizeof(ki_pid));
    memcpy(ki_tdname, ptr + 447, sizeof(ki_tdname) - 1);
    ki_tdname[sizeof(ki_tdname) - 1] = '\0';

    ptr += ki_structsize;
    if(!strcmp(name, ki_tdname) && ki_pid != mypid) {
      pid = ki_pid;
    }
  }

  free(buf);

  return pid;
}


/**
 * Launch payload.
 **/
int
main(int argc, char* argv[]) {
  uint16_t port = 2121;
  int notify_user = 1;
  pid_t pid;
  int c;
  char *end = NULL;
  long parsed;

  syscall(SYS_thr_set_name, -1, "ftpsrv.elf");

  while((c=getopt(argc, argv, "p:qh")) != -1) {
    switch(c) {
    case 'p':
      errno = 0;
      parsed = strtol(optarg, &end, 10);
      if(errno || !end || *end || parsed < 1 || parsed > 65535) {
	fprintf(stderr, "invalid port: %s\n", optarg);
	return EXIT_FAILURE;
      }
      port = (uint16_t)parsed;
      break;

    case 'q':
      notify_user = 0;
      break;

    case 'h':
    default:
      printf("usage: %s [-p PORT] [-q]\n", argv[0]);
      puts("");
      printf("options:");
      printf("    -p PORT    Bind the socket server to the given PORT (default: 2121)\n");
      printf("    -q         Do not send an on-screen notification when the server starts\n");
      return EXIT_FAILURE;
    }
  }

  while((pid=find_pid("ftpsrv.elf")) > 0) {
    if(kill(pid, SIGKILL)) {
      FTP_LOG_PERROR("kill");
      return EXIT_FAILURE;
    }
    sleep(1);
  }

  signal(SIGPIPE, SIG_IGN);

  while(1) {
    ftp_serve(port, notify_user);
    notify_user = 0;
    sleep(3);
  }

  return EXIT_SUCCESS; 
}


/*
  Local Variables:
  c-file-style: "gnu"
  End:
*/
