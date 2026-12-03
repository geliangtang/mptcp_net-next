// SPDX-License-Identifier: GPL-2.0
/*
 * mptcp_splice_pages: exercise the MPTCP MSG_SPLICE_PAGES send path.
 * With -T the same transfer runs over plain TCP as a baseline.
 *
 * The client sends a deterministic byte pattern over an MPTCP socket via
 * splice(2) from a pipe: splice_to_socket() builds a bvec iterator and
 * passes MSG_SPLICE_PAGES down to mptcp_sendmsg(). Pages come either from
 * vmsplice'd user buffers (non-zero page offset) or from the page cache
 * (temp file), optionally interleaved with plain write() chunks. The
 * server receives the expected amount of data and verifies every byte.
 *
 * Usage:
 *   server: mptcp_splice_pages -s [-b bytes] host port
 *   client: mptcp_splice_pages [-b bytes] [-m vmsplice|file|mixed]
 *                              [-S sndbuf] host port
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif

#define TIMEOUT_SEC 30

static size_t cfg_bytes = 1 << 20;
static int cfg_sndbuf;
static int cfg_tcp;
static const char *cfg_mode = "vmsplice";
static const char *cfg_progress;
static FILE *progress_fp;

static uint8_t pattern_byte(size_t off)
{
	uint32_t x = (uint32_t)off;

	x = (x ^ (x >> 16)) * 0x45d9f3bU;
	x = (x ^ (x >> 16)) * 0x45d9f3bU;
	x ^= x >> 16;
	return (uint8_t)x;
}

static void report_progress(size_t off)
{
	if (!progress_fp)
		return;
	rewind(progress_fp);
	if (ftruncate(fileno(progress_fp), 0))
		return;
	fprintf(progress_fp, "%zu\n", off);
	fflush(progress_fp);
}

static void fill_pattern(uint8_t *buf, size_t off, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		buf[i] = pattern_byte(off + i);
}

static int parse_port(const char *s)
{
	char *end;
	long v = strtol(s, &end, 0);

	if (*end || v <= 0 || v > 65535) {
		fprintf(stderr, "invalid port: %s\n", s);
		exit(1);
	}
	return (int)v;
}

static void fill_addr(struct sockaddr_storage *ss, const char *host,
		      const char *port)
{
	struct sockaddr_in *sa4 = (void *)ss;
	struct sockaddr_in6 *sa6 = (void *)ss;

	memset(ss, 0, sizeof(*ss));
	if (strchr(host, ':')) {
		sa6->sin6_family = AF_INET6;
		sa6->sin6_port = htons(parse_port(port));
		if (inet_pton(AF_INET6, host, &sa6->sin6_addr) != 1) {
			fprintf(stderr, "invalid address: %s\n", host);
			exit(1);
		}
	} else {
		sa4->sin_family = AF_INET;
		sa4->sin_port = htons(parse_port(port));
		if (inet_pton(AF_INET, host, &sa4->sin_addr) != 1) {
			fprintf(stderr, "invalid address: %s\n", host);
			exit(1);
		}
	}
}

static int dial(const char *host, const char *port)
{
	struct sockaddr_storage ss;
	int fd;

	fill_addr(&ss, host, port);
	fd = socket(ss.ss_family, SOCK_STREAM,
		    cfg_tcp ? IPPROTO_TCP : IPPROTO_MPTCP);
	if (fd < 0) {
		perror("socket");
		return -1;
	}
	if (connect(fd, (void *)&ss, sizeof(ss))) {
		perror("connect");
		close(fd);
		return -1;
	}
	return fd;
}

static int listen_sock(const char *host, const char *port)
{
	struct sockaddr_storage ss;
	int fd, one = 1;

	fill_addr(&ss, host, port);
	fd = socket(ss.ss_family, SOCK_STREAM,
		    cfg_tcp ? IPPROTO_TCP : IPPROTO_MPTCP);
	if (fd < 0) {
		perror("socket");
		return -1;
	}
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (void *)&ss, sizeof(ss))) {
		perror("bind");
		close(fd);
		return -1;
	}
	if (listen(fd, 1)) {
		perror("listen");
		close(fd);
		return -1;
	}
	return fd;
}

static void set_timeouts(int fd)
{
	struct timeval tv = { .tv_sec = TIMEOUT_SEC };

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int splice_out(int pfd, int fd, size_t len)
{
	ssize_t n;

	while (len) {
		n = splice(pfd, NULL, fd, NULL, len,
			   SPLICE_F_MOVE | SPLICE_F_MORE);
		if (n < 0) {
			if (errno == EAGAIN || errno == EINTR) {
				usleep(1000);
				continue;
			}
			perror("splice out");
			return -1;
		}
		if (n == 0) {
			fprintf(stderr, "splice out: unexpected EOF\n");
			return -1;
		}
		len -= n;
	}
	return 0;
}

/* data is pre-filled and never modified: vmsplice passes user pages by
 * reference and the kernel holds them until the data is acked, so the
 * backing memory must stay stable for the whole connection lifetime.
 * The caller offsets data by 1 to keep the first page offset non-zero.
 */
static int send_vmsplice_range(int fd, int pfd[2], const uint8_t *data,
			       size_t chunk, size_t off, size_t len)
{
	struct iovec iov;
	ssize_t n;

	while (len) {
		size_t part = len < chunk ? len : chunk;

		iov.iov_base = (void *)(data + off);
		iov.iov_len = part;
		n = vmsplice(pfd[1], &iov, 1, 0);
		if (n < 0) {
			if (errno == EAGAIN || errno == EINTR) {
				usleep(1000);
				continue;
			}
			perror("vmsplice");
			return -1;
		}
		if (splice_out(pfd[0], fd, n))
			return -1;
		off += n;
		len -= n;
		report_progress(off);
	}
	return 0;
}

static int send_write_range(int fd, uint8_t *buf, size_t chunk, size_t off,
			    size_t len)
{
	ssize_t n;

	while (len) {
		size_t part = len < chunk ? len : chunk;

		fill_pattern(buf, off, part);
		n = send(fd, buf, part, MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EAGAIN || errno == EINTR) {
				usleep(1000);
				continue;
			}
			perror("send");
			return -1;
		}
		off += n;
		len -= n;
		report_progress(off);
	}
	return 0;
}

static int client_send_file(int fd, int pfd[2], uint8_t *buf, size_t chunk)
{
	char tmpl[] = "/tmp/mptcp_splice_pages.XXXXXX";
	size_t off = 0;
	ssize_t n;
	int tfd;

	tfd = mkstemp(tmpl);
	if (tfd < 0) {
		perror("mkstemp");
		return -1;
	}
	unlink(tmpl);

	while (off < cfg_bytes) {
		size_t part = cfg_bytes - off;

		if (part > chunk)
			part = chunk;
		fill_pattern(buf, off, part);
		if (write(tfd, buf, part) != (ssize_t)part) {
			perror("write temp");
			close(tfd);
			return -1;
		}
		off += part;
	}
	if (lseek(tfd, 0, SEEK_SET)) {
		perror("lseek");
		close(tfd);
		return -1;
	}

	off = 0;
	while (off < cfg_bytes) {
		size_t part = cfg_bytes - off;

		if (part > chunk)
			part = chunk;
		n = splice(tfd, NULL, pfd[1], NULL, part,
			   SPLICE_F_MOVE | SPLICE_F_MORE);
		if (n < 0) {
			if (errno == EAGAIN || errno == EINTR) {
				usleep(1000);
				continue;
			}
			perror("splice in");
			close(tfd);
			return -1;
		}
		if (n == 0)
			break;
		if (splice_out(pfd[0], fd, n)) {
			close(tfd);
			return -1;
		}
		off += n;
		report_progress(off);
	}
	close(tfd);
	return off == cfg_bytes ? 0 : -1;
}

static int make_pipe(int pfd[2], size_t *chunk)
{
	long sz;

	if (pipe(pfd)) {
		perror("pipe");
		return -1;
	}
	fcntl(pfd[1], F_SETPIPE_SZ, 1 << 20);
	sz = fcntl(pfd[1], F_GETPIPE_SZ);
	if (sz <= 0)
		sz = 65536;
	*chunk = (size_t)sz / 2;
	return 0;
}

static int client_send(int fd)
{
	size_t chunk, off, part;
	uint8_t *zcbuf, *wbuf;
	int pfd[2];
	int ret;

	if (make_pipe(pfd, &chunk))
		return -1;
	wbuf = malloc(65536);
	zcbuf = NULL;
	if (!wbuf) {
		close(pfd[0]);
		close(pfd[1]);
		return -1;
	}
	if (strcmp(cfg_mode, "file")) {
		zcbuf = malloc(cfg_bytes + 4096);
		if (!zcbuf) {
			free(wbuf);
			close(pfd[0]);
			close(pfd[1]);
			return -1;
		}
		fill_pattern(zcbuf + 1, 0, cfg_bytes);
	}

	if (!strcmp(cfg_mode, "vmsplice")) {
		ret = send_vmsplice_range(fd, pfd, zcbuf + 1, chunk, 0,
					  cfg_bytes);
	} else if (!strcmp(cfg_mode, "file")) {
		ret = client_send_file(fd, pfd, wbuf, 65536);
	} else if (!strcmp(cfg_mode, "mixed")) {
		off = 0;
		ret = 0;
		while (off < cfg_bytes && !ret) {
			part = cfg_bytes - off;
			if (part > 65536)
				part = 65536;
			ret = send_vmsplice_range(fd, pfd, zcbuf + 1, chunk,
						  off, part);
			off += part;
			if (ret || off >= cfg_bytes)
				break;
			part = cfg_bytes - off;
			if (part > 65536)
				part = 65536;
			ret = send_write_range(fd, wbuf, 65536, off, part);
			off += part;
		}
	} else {
		fprintf(stderr, "unknown mode: %s\n", cfg_mode);
		ret = -1;
	}

	free(zcbuf);
	free(wbuf);
	close(pfd[0]);
	close(pfd[1]);
	return ret;
}

static int client_drain(int fd)
{
	uint8_t buf[4096];
	ssize_t n;

	for (;;) {
		n = recv(fd, buf, sizeof(buf), 0);
		if (n == 0)
			return 0;
		if (n < 0) {
			if (errno == EINTR)
				continue;
			perror("recv drain");
			return -1;
		}
	}
}

static int run_client(const char *host, const char *port)
{
	int fd;

	if (cfg_progress) {
		progress_fp = fopen(cfg_progress, "w");
		if (!progress_fp) {
			perror("fopen progress");
			return 1;
		}
	}
	fd = dial(host, port);
	if (fd < 0)
		return 1;
	set_timeouts(fd);
	if (cfg_sndbuf > 0 &&
	    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &cfg_sndbuf,
		       sizeof(cfg_sndbuf))) {
		perror("SO_SNDBUF");
		close(fd);
		return 1;
	}
	if (client_send(fd)) {
		close(fd);
		return 1;
	}
	if (shutdown(fd, SHUT_WR)) {
		perror("shutdown");
		close(fd);
		return 1;
	}
	if (client_drain(fd)) {
		close(fd);
		return 1;
	}
	close(fd);
	if (progress_fp)
		fclose(progress_fp);
	printf("client: sent %zu bytes (%s)\n", cfg_bytes, cfg_mode);
	return 0;
}

static int run_server(const char *host, const char *port)
{
	uint8_t buf[65536];
	struct pollfd pfd;
	size_t got = 0;
	size_t i;
	ssize_t n;
	int lfd, fd;

	lfd = listen_sock(host, port);
	if (lfd < 0)
		return 1;
	pfd.fd = lfd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, TIMEOUT_SEC * 1000) <= 0) {
		fprintf(stderr, "server: accept timeout\n");
		close(lfd);
		return 1;
	}
	fd = accept(lfd, NULL, NULL);
	if (fd < 0) {
		perror("accept");
		close(lfd);
		return 1;
	}
	set_timeouts(fd);

	while (got < cfg_bytes) {
		size_t want = cfg_bytes - got;

		if (want > sizeof(buf))
			want = sizeof(buf);
		n = recv(fd, buf, want, 0);
		if (n <= 0) {
			fprintf(stderr, "server: recv failed at %zu: %s\n",
				got, n ? strerror(errno) : "EOF");
			close(fd);
			close(lfd);
			return 1;
		}
		for (i = 0; i < (size_t)n; i++) {
			if (buf[i] != pattern_byte(got + i)) {
				fprintf(stderr,
					"server: mismatch at %zu: got %u want %u\n",
					got + i, buf[i], pattern_byte(got + i));
				close(fd);
				close(lfd);
				return 1;
			}
		}
		got += n;
	}
	close(fd);
	/* keep the listener open until the connection ends: MP_JOIN
	 * subflows are created through the original listener
	 */
	close(lfd);
	printf("server: verified %zu bytes\n", got);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-s] [-T] [-b bytes] [-m vmsplice|file|mixed] [-S sndbuf] [-P progress-file] host port\n",
		prog);
	exit(1);
}

int main(int argc, char *argv[])
{
	int server = 0;
	int opt;

	while ((opt = getopt(argc, argv, "sTb:m:S:P:h")) != -1) {
		switch (opt) {
		case 's':
			server = 1;
			break;
		case 'T':
			cfg_tcp = 1;
			break;
		case 'b':
			cfg_bytes = strtoul(optarg, NULL, 0);
			break;
		case 'm':
			cfg_mode = optarg;
			break;
		case 'S':
			cfg_sndbuf = atoi(optarg);
			break;
		case 'P':
			cfg_progress = optarg;
			break;
		default:
			usage(argv[0]);
		}
	}
	if (optind + 2 != argc || !cfg_bytes)
		usage(argv[0]);

	if (server)
		return run_server(argv[optind], argv[optind + 1]);
	return run_client(argv[optind], argv[optind + 1]);
}