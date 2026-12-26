#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rplc_log.h"

static FILE *g_log;

int rpl_log_init(void) {
    mkdir(RPL_BASE_DIR, 0755);
    mkdir(RPL_DUMP_DIR, 0755);
    g_log = fopen(RPL_LOG_FILE, "a");
    // if this fails we still have stdout, not worth dying over
    return g_log ? 0 : -1;
}

//-----------------------------------------------------------------------------
// Purpose: print a line to the host socket (stdout) and keep a copy on disk.
//
// the host connection can die at any point, so the on-disk log is the only
// thing we can trust after a test run. yes i know, two writes per line.
//-----------------------------------------------------------------------------
void rpl_log(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if(n < 0) return;
    if((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
    if(n && buf[n - 1] != '\n' && n + 1 < (int)sizeof(buf)) {
        buf[n++] = '\n';
        buf[n] = 0;
    }

    fwrite(buf, 1, (size_t)n, stdout);
    fflush(stdout);
    if(g_log) {
        fwrite(buf, 1, (size_t)n, g_log);
        fflush(g_log);
    }
}

typedef struct notify_request {
    char useless1[45];
    char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

void rpl_toast(const char *fmt, ...) {
    notify_request_t req;
    va_list ap;

    memset(&req, 0, sizeof(req));
    va_start(ap, fmt);
    vsnprintf(req.message, sizeof(req.message), fmt, ap);
    va_end(ap);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

int rpl_serve_listen(int port, int timeout_ms) {
    struct sockaddr_in addr;
    struct pollfd pfd;
    int srv, one = 1, pr, sock;

    srv = socket(AF_INET, SOCK_STREAM, 0);
    if(srv < 0) return -1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv, 1) < 0) {
        close(srv);
        return -1;
    }

    // don't sit in accept forever if the host helper isn't running
    pfd.fd = srv;
    pfd.events = POLLIN;
    do {
        pr = poll(&pfd, 1, timeout_ms);
    } while(pr < 0 && errno == EINTR);
    if(pr <= 0) {
        close(srv);
        errno = ETIMEDOUT;
        return -1;
    }
    sock = accept(srv, NULL, NULL);
    close(srv);
    return sock;
}

int rpl_serve_send(int sock, const void *data, size_t len) {
    const uint8_t *p = data;

    while(len) {
        ssize_t n = send(sock, p, len, MSG_NOSIGNAL);
        if(n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

void rpl_serve_file(int sock, const char *path, const char *name) {
    struct stat st;
    char header[256];
    char buf[65536];
    uint64_t sent = 0;
    int fd, n;

    if(sock < 0) return;
    fd = open(path, O_RDONLY, 0);
    if(fd < 0 || fstat(fd, &st)) {
        if(fd >= 0) close(fd);
        n = snprintf(header, sizeof(header), "FILEERR %s\n", name);
        rpl_serve_send(sock, header, (size_t)n);
        return;
    }

    n = snprintf(header, sizeof(header), "FILE %s %lld\n", name, (long long)st.st_size);
    if(rpl_serve_send(sock, header, (size_t)n)) {
        close(fd);
        return;
    }
    while(sent < (uint64_t)st.st_size) {
        size_t want = (size_t)((uint64_t)st.st_size - sent < sizeof(buf) ?
                               (uint64_t)st.st_size - sent : sizeof(buf));
        ssize_t r = read(fd, buf, want);

        if(r <= 0) {
            // don't leave the receiver waiting for bytes that aren't coming.
            // pad with zeros to keep the framing in sync and bail cleanly.
            memset(buf, 0, want);
            r = (ssize_t)want;
        }
        if(rpl_serve_send(sock, buf, (size_t)r)) {
            close(fd);
            return;
        }
        sent += (uint64_t)r;
    }
    close(fd);
    rpl_serve_send(sock, "ENDFILE\n", 8);
}
