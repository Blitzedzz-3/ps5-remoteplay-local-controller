#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "rplc_log.h"
#include "rplc_proc.h"
#include "rplc_dump.h"
#include "rplc_patch.h"
#include "rplc_modules.h"

//-----------------------------------------------------------------------------
// Purpose: let the host helper pick the mode over the control socket.
//
// recv script sends "MODE bypass\n" right after connecting. if there's
// nothing there (or no receiver at all) we fall back to /data/rplc/mode.txt and
// then to "dump". keeps us from having to write files onto the ps5 every time.
//-----------------------------------------------------------------------------
static int read_socket_mode(int sock, char *out, size_t outsz) {
    struct pollfd pfd;
    ssize_t n;
    char *p;

    pfd.fd = sock;
    pfd.events = POLLIN;
    if(poll(&pfd, 1, 400) <= 0) return -1;
    n = recv(sock, out, outsz - 1, MSG_DONTWAIT);
    if(n <= 0) return -1;
    out[n] = 0;

    p = out;
    while(*p == ' ' || *p == '\t') p++;
    if(!strncasecmp(p, "MODE ", 5)) {
        memmove(out, p + 5, strlen(p + 5) + 1);
        return 0;
    }
    out[0] = 0;
    return -1;
}

static int read_file_mode(char *out, size_t outsz) {
    int fd = open(RPL_MODE_FILE, O_RDONLY, 0);
    ssize_t n;

    if(fd < 0) return -1;
    n = read(fd, out, outsz - 1);
    close(fd);
    if(n <= 0) return -1;
    out[n] = 0;
    return 0;
}

int main(void) {
    char modes[256];
    char saved[256];
    char *tok, *save = NULL;
    int sock;

    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    rpl_log_init();

    // short wait: a receiver that's running connects almost instantly, and
    // without one we shouldn't sit here staring at the wall.
    sock = rpl_serve_listen(RPL_PORT, 2000);
    if(sock >= 0) {
        dup2(sock, STDOUT_FILENO);
        dup2(sock, STDERR_FILENO);
    }

    modes[0] = 0;
    if(read_file_mode(saved, sizeof(saved)) == 0) {
        if(sock >= 0) rpl_log("rplc: modes from %s: %s", RPL_MODE_FILE, saved);
        strncpy(modes, saved, sizeof(modes) - 1);
        modes[sizeof(modes) - 1] = 0;
    }
    if(sock >= 0) {
        char sock_mode[128];
        if(read_socket_mode(sock, sock_mode, sizeof(sock_mode)) == 0) {
            strncpy(modes, sock_mode, sizeof(modes) - 1);
            modes[sizeof(modes) - 1] = 0;
            rpl_log("rplc: modes from host: %s", modes);
        }
    }
    if(!modes[0]) {
        // no receiver and no mode file -> just apply the bypass, that's the
        // whole point of this thing. receiver can still override for dumps.
        strcpy(modes, "bypass");
        rpl_log("rplc: no mode given, defaulting to bypass");
    }

    if(rpl_elevate()) {
        rpl_log("rplc: ucred elevate failed (kernel r/w maybe not available)");
    } else {
        rpl_log("rplc: elevated, fw=0x%08x pid=%d", kernel_get_fw_version(), (int)getpid());
    }

    //-----------------------------------------------------------------------------
    // run whatever modes were asked for, in order (e.g. "bypass,dump").
    //-----------------------------------------------------------------------------
    for(tok = strtok_r(modes, ", \t\r\n", &save); tok; tok = strtok_r(NULL, ", \t\r\n", &save)) {
        if(!strcmp(tok, "dump")) {
            rpl_run_dump(sock);
        } else if(!strcmp(tok, "bypass")) {
            rpl_run_bypass(sock);
        } else if(!strcmp(tok, "bypass-all")) {
            rpl_run_bypass_all(sock);
        } else if(!strcmp(tok, "status")) {
            rpl_run_status(sock);
        } else if(!strcmp(tok, "modules")) {
            rpl_run_modules(sock);
        } else if(!strcmp(tok, "restore")) {
            rpl_run_restore(sock);
        } else {
            rpl_log("rplc: unknown mode '%s'", tok);
        }
    }

    rpl_toast("rplc: done");
    if(sock >= 0) close(sock);
    return 0;
}
