// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeWifi27.h"
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void stop(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static uint64_t uptime_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void pause_ms(unsigned ms)
{
    struct timespec delay = { ms / 1000, ms % 1000 * 1000000L };
    while (!stopping && nanosleep(&delay, &delay) && errno == EINTR) {}
}

extern int dodge_wpa_main(int argc, char *argv[]);
int main(int argc, char *argv[])
{
    if (argc == 2 && !strcmp(argv[1], "--supplicant-worker")) {
        char *arguments[] = {argv[0], "-Dsheng", "-ien0", "-c/dev/null", "-q", "-s", NULL};
        return dodge_wpa_main(6, arguments);
    }

    if (argc == 2 && !strcmp(argv[1], "--legacy-tkip")) {
        if (setenv("DODGE_LEGACY_TKIP", "1", 1))
            return 1;
    } else if (argc != 1) {
        return 2;
    } else if (unsetenv("DODGE_LEGACY_TKIP")) {
        return 1;
    }

    struct sigaction action = { .sa_handler = stop };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) || sigaction(SIGINT, &action, NULL))
        return 1;
    unsigned delay = 0;
    while (!stopping) {
        uint64_t started = uptime_ms();
        pid_t child = fork();
        if (child == 0) {
            execlp(argv[0], argv[0], "--supplicant-worker", (char *)NULL);
            _exit(127);
        }
        if (child > 0) {
            pid_t ended;
            do {
                ended = waitpid(child, NULL, WNOHANG);
                if (ended < 0 && errno != EINTR)
                    return 1;
                if (!ended)
                    pause_ms(50);
            } while (!stopping && ended != child);
            if (stopping && ended != child) {
                kill(child, SIGTERM);
                while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
            }
        }
        delay = dodge_wifi_retry(delay, uptime_ms() - started);
        pause_ms(delay);
    }
    return 0;
}
