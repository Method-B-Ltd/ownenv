/*
 * ownenv-cache-watchdog: feeds ownenv-cache.service's systemd watchdog while Squid answers.
 *
 *   ownenv-cache-watchdog PORT TOKEN-FILE SQUID [ARG...]
 *
 * Forks a probe child and execs SQUID so Squid stays $MAINPID. Every WatchdogSec/4
 * the probe sends HEAD to Squid's internal health URL with TOKEN-FILE and sends
 * WATCHDOG=1 on HTTP/1.1 200. Written in C so the AppArmor profile needs no interpreter.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define HEALTH_PATH "/squid-internal-static/icons/SN.png"
#define TOKEN_LEN 64

static void note(const char *msg)
{
	fprintf(stderr, "ownenv-cache-watchdog: %s\n", msg);
}

static long long now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int read_token(const char *path, char out[TOKEN_LEN + 1])
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	ssize_t n = read(fd, out, TOKEN_LEN);
	close(fd);
	if (n != TOKEN_LEN)
		return -1;
	out[TOKEN_LEN] = '\0';
	for (int i = 0; i < TOKEN_LEN; i++)
		if (!((out[i] >= '0' && out[i] <= '9') || (out[i] >= 'a' && out[i] <= 'f')))
			return -1;
	return 0;
}

static int wait_fd(int fd, short events, long long deadline)
{
	for (;;) {
		long long left = deadline - now_ms();
		if (left <= 0)
			return -1;
		struct pollfd p = { .fd = fd, .events = events };
		int r = poll(&p, 1, (int)left);
		if (r > 0)
			return 0;
		if (r < 0 && errno != EINTR)
			return -1;
	}
}

static int probe(int port, const char *token_path, int timeout_ms)
{
	char token[TOKEN_LEN + 1];
	if (read_token(token_path, token) < 0)
		return -1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	long long deadline = now_ms() + timeout_ms;
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	int ok = -1;
	if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0 && errno != EINPROGRESS)
		goto out;
	if (wait_fd(fd, POLLOUT, deadline) < 0)
		goto out;
	int soerr = 0;
	socklen_t len = sizeof soerr;
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) < 0 || soerr)
		goto out;
	char req[512];
	int n = snprintf(req, sizeof req,
			 "HEAD http://ownenv-cache:%d" HEALTH_PATH " HTTP/1.1\r\n"
			 "Host: ownenv-cache:%d\r\n"
			 "X-Ownenv-Cache-Token: %s\r\n"
			 "Connection: close\r\n\r\n", port, port, token);
	if (n <= 0 || (size_t)n >= sizeof req || send(fd, req, n, MSG_NOSIGNAL) != n)
		goto out;
	char resp[16];
	size_t got = 0;
	const char want[] = "HTTP/1.1 200 ";
	while (got < sizeof want - 1) {
		if (wait_fd(fd, POLLIN, deadline) < 0)
			goto out;
		ssize_t r = recv(fd, resp + got, sizeof want - 1 - got, 0);
		if (r <= 0)
			goto out;
		got += r;
	}
	ok = memcmp(resp, want, sizeof want - 1) == 0 ? 0 : -1;
out:
	close(fd);
	return ok;
}

static int notify(const char *socket_path, const char *msg)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	size_t plen = strlen(socket_path);
	if (plen >= sizeof sa.sun_path)
		return -1;
	memcpy(sa.sun_path, socket_path, plen);
	if (sa.sun_path[0] == '@')
		sa.sun_path[0] = '\0';
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	ssize_t r = sendto(fd, msg, strlen(msg), MSG_NOSIGNAL, (struct sockaddr *)&sa,
			   (socklen_t)(offsetof(struct sockaddr_un, sun_path) + plen));
	close(fd);
	return r < 0 ? -1 : 0;
}

static void timespec_add_ms(struct timespec *ts, long long ms)
{
	ts->tv_sec += ms / 1000;
	ts->tv_nsec += (ms % 1000) * 1000000;
	if (ts->tv_nsec >= 1000000000) {
		ts->tv_sec++;
		ts->tv_nsec -= 1000000000;
	}
}

static int timespec_le(const struct timespec *a, const struct timespec *b)
{
	return a->tv_sec < b->tv_sec || (a->tv_sec == b->tv_sec && a->tv_nsec <= b->tv_nsec);
}

static void probe_loop(pid_t squid, int port, const char *token_path,
		       const char *socket_path, long long watchdog_ms)
{
	/* Probe on an absolute WatchdogSec/4 schedule (timeout = 60% of interval)
	 * so slow probes do not stretch the period or overlap. */
	long long interval = watchdog_ms / 4 > 1000 ? watchdog_ms / 4 : 1000;
	int timeout = (int)(interval * 3 / 5);
	int failing = 0;
	struct timespec next;
	clock_gettime(CLOCK_MONOTONIC, &next);
	for (;;) {
		timespec_add_ms(&next, interval);
		struct timespec now;
		clock_gettime(CLOCK_MONOTONIC, &now);
		while (timespec_le(&next, &now))
			timespec_add_ms(&next, interval);
		while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR)
			;
		if (getppid() != squid)
			_exit(0);
		if (probe(port, token_path, timeout) == 0) {
			if (failing)
				note("squid answers again");
			failing = 0;
			notify(socket_path, "WATCHDOG=1");
		} else if (!failing++) {
			note("squid did not answer its health check; not feeding the watchdog");
		}
	}
}

int main(int argc, char **argv)
{
	if (argc < 4) {
		fprintf(stderr, "usage: ownenv-cache-watchdog PORT TOKEN-FILE SQUID [ARG...]\n");
		return 2;
	}
	int port = atoi(argv[1]);
	const char *token_path = argv[2];
	const char *usec = getenv("WATCHDOG_USEC");
	const char *socket_path = getenv("NOTIFY_SOCKET");
	if (port <= 0 || port > 65535) {
		note("bad port");
		return 2;
	}
	if (usec && socket_path && *socket_path) {
		long long watchdog_ms = strtoll(usec, NULL, 10) / 1000;
		pid_t squid = getpid();
		pid_t child = fork();
		if (child < 0) {
			perror("ownenv-cache-watchdog: fork");
			return 1;
		}
		if (child == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			if (getppid() != squid)
				_exit(0);
			probe_loop(squid, port, token_path, socket_path, watchdog_ms);
		}
		/* Keep NOTIFY_SOCKET for Squid's READY=1; hide WATCHDOG_* so only the probe feeds it. */
		unsetenv("WATCHDOG_USEC");
		unsetenv("WATCHDOG_PID");
	}
	execv(argv[3], argv + 3);
	perror("ownenv-cache-watchdog: exec");
	return 127;
}
