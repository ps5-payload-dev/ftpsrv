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
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/sysctl.h>
#include <sys/syscall.h>

#include <ps5/kernel.h>

#include "srv.h"
#include "log.h"


static volatile sig_atomic_t stop_requested = 0;
static pthread_t main_thread;


static void
on_sigterm(int sig) {
  (void)sig;
  stop_requested = 1;
  if(!pthread_equal(pthread_self(), main_thread)) {
    pthread_kill(main_thread, SIGTERM);
  }
}


/**
 * Find the pid of a process with the given name.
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

  buf_size += buf_size / 4 + 4096;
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
    if((size_t)((buf + buf_size) - ptr) < sizeof(int)) {
      break;
    }
    int ki_structsize = *(int*)ptr;
    if(ki_structsize < 467 || (size_t)ki_structsize > (size_t)((buf + buf_size) - ptr)) {
      break;
    }
    pid_t ki_pid = *(pid_t*)&ptr[72];
    char ki_tdname[20];
    memcpy(ki_tdname, &ptr[447], sizeof(ki_tdname) - 1);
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
 * Ask running ftpsrv instances to exit cleanly before falling back to SIGKILL.
 **/
static int
terminate_existing(void) {
  pid_t pid;

  while((pid=find_pid("ftpsrv.elf")) > 0) {
    if(kill(pid, SIGTERM) && errno != ESRCH) {
      FTP_LOG_PERROR("kill");
      return -1;
    }

    for(int i=0; i<15; i++) {
      usleep(200000);
      if(find_pid("ftpsrv.elf") != pid) {
        break;
      }
    }

    if(find_pid("ftpsrv.elf") == pid) {
      if(kill(pid, SIGKILL) && errno != ESRCH) {
        FTP_LOG_PERROR("kill");
        return -1;
      }
      sleep(1);
    }
  }

  return 0;
}


/**
 * Launch payload.
 **/
int
main(int argc, char* argv[]) {
  uint16_t port = 2121;
  int notify_user = 1;
  pid_t pid;
  char c;

  syscall(SYS_thr_set_name, -1, "ftpsrv.elf");

  while((c=getopt(argc, argv, "p:qh")) != (char)-1) {
    switch(c) {
    case 'p':
      port = atoi(optarg);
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

  if(terminate_existing()) {
    return EXIT_FAILURE;
  }

  signal(SIGPIPE, SIG_IGN);

  main_thread = pthread_self();
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_sigterm;
  sigaction(SIGTERM, &sa, NULL);

  // change authid so certain character devices can be read, e.g.,
  // /dev/sflash0
  pid = getpid();
  if(kernel_set_ucred_authid(pid, 0x4801000000000013L)) {
    FTP_LOG_PUTS("Unable to change AuthID");
    return EXIT_FAILURE;
  }

  while(!stop_requested) {
    ftp_serve(port, notify_user);
    notify_user = 0;
    if(!stop_requested) {
      sleep(3);
    }
  }

  return EXIT_SUCCESS;
}


/*
  Local Variables:
  c-file-style: "gnu"
  End:
*/
