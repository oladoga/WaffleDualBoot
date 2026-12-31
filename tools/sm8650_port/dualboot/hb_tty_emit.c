// SPDX-License-Identifier: Apache-2.0
/* Non-blocking single-line emitter to USB CDC-ACM tty (diag-only, never in prod). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc < 3)
        return 2;
    int fd = open(argv[1], O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0)
        return 0;

    char line[1024];
    size_t pos = 0;
    for (int i = 2; i < argc && pos + 2 < sizeof(line); i++) {
        if (i > 2) line[pos++] = ' ';
        size_t n = strlen(argv[i]);
        if (pos + n + 2 >= sizeof(line)) n = sizeof(line) - pos - 2;
        memcpy(line + pos, argv[i], n);
        pos += n;
    }
    line[pos++] = '\n';

    size_t off = 0;
    for (int tries = 0; tries < 5 && off < pos; tries++) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        int pr = poll(&pfd, 1, 100);
        if (pr <= 0) break;
        ssize_t w = write(fd, line + off, pos - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno != EAGAIN && errno != EINTR) {
            break;
        }
    }
    close(fd);
    return 0;
}
