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

#include <sys/types.h>
#include <sys/socket.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "cmd.h"
#include "io.h"
#include "log.h"
#include "notify.h"
#include "srv.h"


static int stop_pipe[2] = {-1, -1};
static volatile sig_atomic_t stop_flag = 0;


int
ftp_stop_init(void) {
  if(stop_pipe[0] >= 0) {
    return 0;
  }

  if(pipe(stop_pipe) != 0) {
    stop_pipe[0] = -1;
    stop_pipe[1] = -1;
    return -1;
  }

  for(int i=0; i<2; i++) {
    int flags = fcntl(stop_pipe[i], F_GETFL, 0);
    if(flags >= 0) {
      fcntl(stop_pipe[i], F_SETFL, flags | O_NONBLOCK);
    }
  }

  return 0;
}


void
ftp_stop(void) {
  int saved = errno;
  stop_flag = 1;

  if(stop_pipe[1] >= 0) {
    char b = 1;
    ssize_t r = write(stop_pipe[1], &b, 1);
    (void)r;
  }

  errno = saved;
}


int
ftp_stop_requested(void) {
  return stop_flag != 0;
}


/**
 * Map names of commands to function entry points.
 **/
typedef struct ftp_command {
  const char       *name;
  ftp_command_fn_t *func;
} ftp_command_t;


/**
 * Lookup table for FTP commands.
 **/
static ftp_command_t commands[] = {
  {"APPE", ftp_cmd_APPE},
  {"CDUP", ftp_cmd_CDUP},
  {"CWD",  ftp_cmd_CWD},
  {"DELE", ftp_cmd_DELE},
  {"EPSV", ftp_cmd_EPSV},
  {"FEAT", ftp_cmd_FEAT},
  {"LIST", ftp_cmd_LIST},
  {"MDTM", ftp_cmd_MDTM},
  {"MKD",  ftp_cmd_MKD},
  {"MLSD", ftp_cmd_MLSD},
  {"MLST", ftp_cmd_MLST},
  {"NOOP", ftp_cmd_NOOP},
  {"OPTS", ftp_cmd_OPTS},
  {"PASV", ftp_cmd_PASV},
  {"PASS", ftp_cmd_PASS},
  {"PORT", ftp_cmd_PORT},
  {"PWD",  ftp_cmd_PWD},
  {"QUIT", ftp_cmd_QUIT},
  {"REST", ftp_cmd_REST},
  {"RETR", ftp_cmd_RETR},
  {"RMD",  ftp_cmd_RMD},
  {"RNFR", ftp_cmd_RNFR},
  {"RNTO", ftp_cmd_RNTO},
  {"SIZE", ftp_cmd_SIZE},
  {"STOR", ftp_cmd_STOR},
  {"SYST", ftp_cmd_SYST},
  {"TYPE", ftp_cmd_TYPE},
  {"USER", ftp_cmd_USER},

  // custom commands
  {"KILL", ftp_cmd_KILL},
  {"MTRW", ftp_cmd_MTRW},
  {"SELF", ftp_cmd_SELF},
  {"CHMOD", ftp_cmd_CHMOD},

  // duplicates that ensure commands are 4 bytes long
  {"XCUP", ftp_cmd_CDUP},
  {"XMKD", ftp_cmd_MKD},
  {"XPWD", ftp_cmd_PWD},
  {"XRMD", ftp_cmd_RMD},

  // not yet implemnted
  {"XRCP", ftp_cmd_unavailable},
  {"XRSQ", ftp_cmd_unavailable},
  {"XSEM", ftp_cmd_unavailable},
  {"XSEN", ftp_cmd_unavailable},
};


/**
 * Number of FTP commands in the lookup table.
 **/
static int nb_ftp_commands = (sizeof(commands)/sizeof(ftp_command_t));


static int
ftp_ctrl_fill(ftp_env_t *env) {
  ssize_t n;

  if(env->ctrl_pos < env->ctrl_len) {
    if(env->ctrl_pos) {
      memmove(env->ctrlbuf, env->ctrlbuf + env->ctrl_pos,
	      env->ctrl_len - env->ctrl_pos);
      env->ctrl_len -= env->ctrl_pos;
      env->ctrl_pos = 0;
    }
    if(env->ctrl_len == sizeof(env->ctrlbuf)) {
      return 0;
    }
  } else {
    env->ctrl_len = 0;
    env->ctrl_pos = 0;
  }

  while(1) {
    n = read(env->active_fd, env->ctrlbuf + env->ctrl_len,
	     sizeof(env->ctrlbuf) - env->ctrl_len);
    if(n < 0) {
      if(errno == EINTR) {
	continue;
      }
      return -1;
    }
    if(!n) {
      return env->ctrl_len ? 0 : 0;
    }
    env->ctrl_len += (size_t)n;
    return 0;
  }
}


/**
 * Read a line from the control connection.
 * Returns 1 on a complete line, 0 on EOF, -1 on I/O error, -2 if too long.
 **/
int
ftp_readline(ftp_env_t *env, char *buf, size_t bufsize) {
  size_t position = 0;

  if(!bufsize) {
    errno = EINVAL;
    return -1;
  }

  while(1) {
    if(env->ctrl_pos >= env->ctrl_len) {
      if(ftp_ctrl_fill(env)) {
	return -1;
      }
      if(env->ctrl_pos >= env->ctrl_len) {
	return 0;
      }
    }

    unsigned char c = (unsigned char)env->ctrlbuf[env->ctrl_pos++];

    if(c == '\n') {
      if(position && buf[position - 1] == '\r') {
	position--;
      }
      buf[position] = '\0';
      return 1;
    }

    if(position + 1 >= bufsize) {
      buf[bufsize - 1] = '\0';
      return -2;
    }

    buf[position++] = (char)c;
  }
}


/**
 * Execute an FTP command.
 **/
static int
ftp_execute(ftp_env_t *env, char *line) {
  char *sep = strchr(line, ' ');
  char *arg = strchr(line, 0);

  if(sep) {
    sep[0] = 0;
    arg = sep + 1;
  }

  for(int i=0; i<nb_ftp_commands; i++) {
    if(strcasecmp(line, commands[i].name)) {
      continue;
    }

    return commands[i].func(env, arg);
  }

  return ftp_cmd_unknown(env, arg);
}


/**
 * Greet a new FTP connection.
 **/
static int
ftp_greet(ftp_env_t *env) {
  char msg[0x200];
  size_t len;

  snprintf(msg, sizeof(msg),
           "220-Welcome to ftpsrv.elf running on pid %d\r\n"
           "220-Version: %s (built %s %s)\r\n"
           "220 Service is ready\r\n",
           getpid(), VERSION_TAG, __DATE__, __TIME__);

  len = strlen(msg);
  if(io_nwrite(env->active_fd, msg, len)) {
    return -1;
  }

  return 0;
}


/**
 * Entry point for new FTP connections.
 **/
static void*
ftp_thread(void *args) {
  ftp_env_t env;
  bool running;
  char line[FTP_MAX_LINE + 1];
  char* cmd;
  int opt;
  int rc;

  memset(&env, 0, sizeof(env));
  env.data_fd     = -1;
  env.passive_fd  = -1;
  env.active_fd   = (int)(intptr_t)args;

  env.type        = 'I';
  env.data_offset = 0;
  env.self2elf    = 1;

  strcpy(env.cwd, "/");
  memset(env.rename_path, 0, sizeof(env.rename_path));
  memset(&env.data_addr, 0, sizeof(env.data_addr));

  opt = 1;
  if(setsockopt(env.active_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt))) {
    FTP_LOG_PERROR("setsockopt");
  }

  env.readbuf_size = IO_COPY_BUFSIZE;
  if(!(env.readbuf=malloc(env.readbuf_size))) {
    FTP_LOG_PERROR("malloc");
    running = 0;
  } else {
    running = !ftp_greet(&env);
  }

  while(running) {
    rc = ftp_readline(&env, line, sizeof(line));
    if(rc == 0 || rc == -1) {
      break;
    }
    if(rc == -2) {
      ftp_active_printf(&env, "500 Line too long\r\n");
      break;
    }

    cmd = line;
    if(!strncasecmp(line, "SITE ", 5)) {
      cmd += 5;
    }

    if(ftp_execute(&env, cmd)) {
      running = false;
    }
  }

  if(env.active_fd >= 0) {
    close(env.active_fd);
  }

  if(env.passive_fd >= 0) {
    close(env.passive_fd);
  }

  if(env.data_fd >= 0) {
    close(env.data_fd);
  }

  if(env.readbuf) {
    free(env.readbuf);
  }

  pthread_exit(NULL);

  return NULL;
}


/**
 * Serve FTP on a given port.
 **/
int
ftp_serve(uint16_t port, int notify_user) {
  struct sockaddr_in server_addr;
  struct sockaddr_in client_addr;
  char ip[INET_ADDRSTRLEN];
  struct ifaddrs *ifaddr;
  int ifaddr_wait = 1;
  socklen_t addr_len;
  pthread_t trd;
  int connfd;
  int srvfd;

  if(stop_flag) {
    return 0;
  }

  puts(".-------------------------------------------------------------.");
  puts("|  __   _                                             _    __ |");
  puts("| / _| | |_   _ __    ___   _ __  __   __       ___  | |  / _||");
  puts("|| |_  | __| | '_ \\  / __| | '__| \\ \\ / /      / _ \\ | | | |_ |");
  puts("||  _| | |_  | |_) | \\__ \\ | |     \\ V /   _  |  __/ | | |  _||");
  puts("||_|    \\__| | .__/  |___/ |_|      \\_/   (_)  \\___| |_| |_|  |");
  puts("|            |_|                                              |");
  printf("| %-16s  https://github.com/ps5-payload-dev/ftpsrv |\n", VERSION_TAG);
  puts("'-------------------------------------------------------------'");
  puts("");
  printf("Compiled at %s %s, running on port %d\n", __DATE__, __TIME__, port);

  if(getifaddrs(&ifaddr) == -1) {
    FTP_LOG_PERROR("getifaddrs");
    return -1;
  }

  // Enumerate all AF_INET IPs
  for(struct ifaddrs *ifa=ifaddr; ifa!=NULL; ifa=ifa->ifa_next) {
    if(ifa->ifa_addr == NULL) {
      continue;
    }

    if(ifa->ifa_addr->sa_family != AF_INET) {
      continue;
    }

    // skip localhost
    if(!strncmp("lo", ifa->ifa_name, 2)) {
      continue;
    }

    struct sockaddr_in *in = (struct sockaddr_in*)ifa->ifa_addr;
    inet_ntop(AF_INET, &(in->sin_addr), ip, sizeof(ip));

    // skip interfaces without an ip
    if(!strncmp("0.", ip, 2)) {
      continue;
    }

    if(notify_user) {
      notify("Serving FTP on %s:%d (%s)", ip, port, ifa->ifa_name);
    }

    ifaddr_wait = 0;
  }

  freeifaddrs(ifaddr);

  if(ifaddr_wait) {
    return 0;
  }

  if((srvfd=socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    FTP_LOG_PERROR("socket");
    return -1;
  }

  if(setsockopt(srvfd, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int)) < 0) {
    FTP_LOG_PERROR("setsockopt");
    close(srvfd);
    return -1;
  }

  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  server_addr.sin_port = htons(port);

  if(bind(srvfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) != 0) {
    FTP_LOG_PERROR("bind");
    close(srvfd);
    return -1;
  }

  if(listen(srvfd, SOMAXCONN) != 0) {
    FTP_LOG_PERROR("listen");
    close(srvfd);
    return -1;
  }

  int srv_flags = fcntl(srvfd, F_GETFL, 0);
  if(srv_flags < 0 || fcntl(srvfd, F_SETFL, srv_flags | O_NONBLOCK) < 0) {
    FTP_LOG_PERROR("fcntl");
    close(srvfd);
    return -1;
  }

  while(!stop_flag) {
    struct pollfd pfds[2];
    nfds_t nfds = 1;

    pfds[0].fd = srvfd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;

    if(stop_pipe[0] >= 0) {
      pfds[1].fd = stop_pipe[0];
      pfds[1].events = POLLIN;
      pfds[1].revents = 0;
      nfds = 2;
    }

    int rc = poll(pfds, nfds, -1);
    if(rc < 0) {
      if(errno == EINTR) {
        continue;
      }
      FTP_LOG_PERROR("poll");
      break;
    }

    if(nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      break;
    }

    if(!(pfds[0].revents & POLLIN)) {
      continue;
    }

    addr_len = sizeof(client_addr);
    if((connfd=accept(srvfd, (struct sockaddr*)&client_addr, &addr_len)) < 0) {
      if(errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED) {
        continue;
      }
      FTP_LOG_PERROR("accept");
      break;
    }

    int conn_flags = fcntl(connfd, F_GETFL, 0);
    if(conn_flags < 0 ||
       ((conn_flags & O_NONBLOCK) && fcntl(connfd, F_SETFL, conn_flags & ~O_NONBLOCK) < 0)) {
      FTP_LOG_PERROR("fcntl");
      close(connfd);
      continue;
    }

    if(!pthread_create(&trd, NULL, ftp_thread, (void*)(intptr_t)connfd)) {
      pthread_detach(trd);
    } else {
      close(connfd);
    }
  }

  return close(srvfd);
}


/*
  Local Variables:
  c-file-style: "gnu"
  End:
*/
