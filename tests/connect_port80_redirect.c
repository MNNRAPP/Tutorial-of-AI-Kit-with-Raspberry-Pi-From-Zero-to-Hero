/*
 * Test harness for curl's TCP connect.
 *
 * This environment cannot bind port 80. curl still chooses the port from the
 * URL scheme (80 for a schemeless URL, which curl treats as HTTP). This
 * library records that port and, only for port 80, completes the handshake
 * against the local cleartext responder. Every other destination is refused
 * so the test never opens a connection off the machine.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>

static int (*real_connect)(int, const struct sockaddr *, socklen_t);

static void log_line(const char *line)
{
  const char *path = getenv("CURL_CONNECT_LOG");
  FILE *f;
  if(!path || !path[0])
    return;
  f = fopen(path, "a");
  if(!f)
    return;
  fputs(line, f);
  fputc('\n', f);
  fclose(f);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen)
{
  const char *redirect = getenv("CURL_REDIRECT_TO");
  int redirect_to = redirect ? atoi(redirect) : 0;
  char buf[256];

  if(!real_connect)
    real_connect = dlsym(RTLD_NEXT, "connect");

  if(addr && addr->sa_family == AF_INET &&
     addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
    int port = ntohs(in->sin_port);
    char ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
    snprintf(buf, sizeof(buf), "connect ipv4 %s:%d", ip, port);
    log_line(buf);

    if(port == 80 && redirect_to > 0 && redirect_to <= 65535) {
      struct sockaddr_in copy;
      memset(&copy, 0, sizeof(copy));
      copy.sin_family = AF_INET;
      copy.sin_port = htons((unsigned short)redirect_to);
      copy.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      return real_connect(sockfd, (struct sockaddr *)&copy, sizeof(copy));
    }
    errno = ECONNREFUSED;
    return -1;
  }

  if(addr && addr->sa_family == AF_INET6 &&
     addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
    snprintf(buf, sizeof(buf), "connect ipv6 port %d", ntohs(in6->sin6_port));
    log_line(buf);
    errno = ECONNREFUSED;
    return -1;
  }

  return real_connect(sockfd, addr, addrlen);
}
