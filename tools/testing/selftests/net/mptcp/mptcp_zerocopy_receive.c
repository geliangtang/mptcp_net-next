// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <linux/sockios.h>

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif

#ifndef TCP_ZEROCOPY_RECEIVE
#define TCP_ZEROCOPY_RECEIVE 35
#endif

#ifndef SPLICE_F_MOVE
#define SPLICE_F_MOVE 1
#endif

#define PAGE_SIZE 4096

struct tcp_zerocopy_receive {
	unsigned long address;
	unsigned int length;
	unsigned int recv_skip_hint;
	unsigned int inq;
	int err;
	unsigned long copybuf_address;
	int copybuf_len;
	unsigned int flags;
	unsigned long msg_control;
	unsigned long msg_controllen;
	unsigned int msg_flags;
	unsigned int reserved;
};

#define PORT 12345
#define DATA_SIZE (64 * PAGE_SIZE)
#define MAP_SIZE (256 * PAGE_SIZE)

static int mptcp_inq_hint(int sock)
{
	int inq = 0;
	ioctl(sock, SIOCINQ, &inq);
	return inq;
}

int run_server(int protocol)
{
	struct tcp_zerocopy_receive zc = {0};
	struct sockaddr_in addr = {0};
	socklen_t optlen = sizeof(zc);
	int listen_sock, conn_sock;
	void *map_addr;
	int ret, i, inq, reuse = 1;
	unsigned int total_received = 0;
	unsigned int total_mmap = 0;
	int verification_failed = 0;
	unsigned int mmap_offset = 0;
	unsigned int old_offset;
	char *expected;

	listen_sock = socket(AF_INET, SOCK_STREAM, protocol);
	if (listen_sock < 0) {
		perror("socket");
		return 1;
	}

	setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons(PORT);

	if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("bind");
		close(listen_sock);
		return 1;
	}

	if (listen(listen_sock, 1) < 0) {
		perror("listen");
		close(listen_sock);
		return 1;
	}

	conn_sock = accept(listen_sock, NULL, NULL);
	if (conn_sock < 0) {
		perror("accept");
		close(listen_sock);
		return 1;
	}

	map_addr = mmap(NULL, MAP_SIZE, PROT_READ, MAP_PRIVATE, conn_sock, 0);
	if (map_addr == MAP_FAILED) {
		perror("mmap");
		close(conn_sock);
		close(listen_sock);
		return 1;
	}

	sleep(2);

	printf("Server: mmap address=%p, size=%d\n", map_addr, MAP_SIZE);

	while (total_received < DATA_SIZE) {
		old_offset = mmap_offset;
		memset(&zc, 0, sizeof(zc));
		zc.address = (unsigned long)map_addr + mmap_offset;
		zc.length = MAP_SIZE - mmap_offset;

		printf("Server: calling getsockopt with address=0x%lx, length=%u, optlen=%u\n",
		       zc.address, zc.length, optlen);

		ret = getsockopt(conn_sock, IPPROTO_TCP, TCP_ZEROCOPY_RECEIVE, &zc, &optlen);
		printf("Server: getsockopt returned %d, length=%u, recv_skip_hint=%u, inq=%u, err=%d\n",
		       ret, zc.length, zc.recv_skip_hint, zc.inq, zc.err);

		if (ret < 0) {
			if (errno == EIO)
				break;
			printf("Server: getsockopt failed (errno=%d: %s)\n", errno, strerror(errno));
			munmap(map_addr, MAP_SIZE);
			close(conn_sock);
			close(listen_sock);
			return 1;
		}

		if (zc.length > 0) {
			expected = malloc(zc.length);
			for (i = 0; i < zc.length; i++)
				expected[i] = (char)((total_received + i) % 256);

			if (memcmp(map_addr + mmap_offset, expected, zc.length) != 0) {
				printf("Server: data verification FAILED at offset %u\n", total_received);
				verification_failed = 1;
			}
			free(expected);

			total_received += zc.length;
			mmap_offset += zc.length;
			mmap_offset = (mmap_offset + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
			total_mmap += zc.length;
			madvise(map_addr + old_offset, zc.length, MADV_DONTNEED);
		}

		if (zc.recv_skip_hint > 0) {
			char buf[PAGE_SIZE];
			unsigned int remaining = zc.recv_skip_hint;
			while (remaining > 0) {
				ssize_t n = read(conn_sock, buf, remaining < PAGE_SIZE ? remaining : PAGE_SIZE);
				if (n <= 0)
					goto done;
				total_received += n;
				remaining -= n;
			}
		}

		if (zc.length == 0 && zc.recv_skip_hint == 0) {
			inq = mptcp_inq_hint(conn_sock);
			if (inq == 0 && total_received >= DATA_SIZE)
				break;
			usleep(10000);
		}

		if (verification_failed)
			break;
	}

done:
	printf("Server: received %u bytes (%u via zerocopy, %lu%%)\n",
	       total_received, total_mmap,
	       total_received ? (unsigned long)total_mmap * 100 / total_received : 0);

	if (!verification_failed && total_received >= DATA_SIZE) {
		printf("Server: data verification PASSED\n");
		ret = 0;
	} else {
		printf("Server: data verification FAILED\n");
		ret = 1;
	}

	munmap(map_addr, MAP_SIZE);
	close(conn_sock);
	close(listen_sock);
	return ret;
}

int run_client(int protocol)
{
	struct sockaddr_in addr = {0};
	int sock, pipefd[2];
	char *data;
	ssize_t n;
	size_t offset = 0;
	int nodelay = 1;
	int i;

	sleep(1);

	sock = socket(AF_INET, SOCK_STREAM, protocol);
	if (sock < 0) {
		perror("socket");
		return 1;
	}

	addr.sin_family = AF_INET;
	inet_pton(AF_INET, "10.0.1.1", &addr.sin_addr);
	addr.sin_port = htons(PORT);

	if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)) < 0) {
		perror("setsockopt TCP_NODELAY");
		close(sock);
		return 1;
	}

	if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("connect");
		close(sock);
		return 1;
	}

	if (pipe(pipefd) < 0) {
		perror("pipe");
		close(sock);
		return 1;
	}

	data = malloc(PAGE_SIZE);
	if (!data) {
		perror("malloc");
		close(pipefd[0]);
		close(pipefd[1]);
		close(sock);
		return 1;
	}

	while (offset < DATA_SIZE) {
		for (i = 0; i < PAGE_SIZE; i++)
			data[i] = (char)((offset + i) % 256);

		n = write(pipefd[1], data, PAGE_SIZE);
		if (n != PAGE_SIZE) {
			perror("write to pipe");
			free(data);
			close(pipefd[0]);
			close(pipefd[1]);
			close(sock);
			return 1;
		}

		n = splice(pipefd[0], NULL, sock, NULL, PAGE_SIZE, SPLICE_F_MOVE);
		if (n < 0) {
			perror("splice");
			free(data);
			close(pipefd[0]);
			close(pipefd[1]);
			close(sock);
			return 1;
		}
		offset += n;
		usleep(1000);
	}

	printf("Client: sent %zu bytes\n", offset);

	sleep(2);

	free(data);
	close(pipefd[0]);
	close(pipefd[1]);
	close(sock);
	return 0;
}

int main(int argc, char *argv[])
{
	const char *proto_str;
	const char *mode = NULL;
	int protocol;
	pid_t pid;
	int status;

	if (argc < 2) {
		printf("Usage: %s [tcp|mptcp] [server|client]\n", argv[0]);
		return 1;
	}

	proto_str = argv[1];
	if (argc >= 3)
		mode = argv[2];

	if (strcmp(proto_str, "tcp") == 0) {
		protocol = IPPROTO_TCP;
		printf("Testing TCP TCP_ZEROCOPY_RECEIVE\n");
	} else if (strcmp(proto_str, "mptcp") == 0) {
		protocol = IPPROTO_MPTCP;
		printf("Testing MPTCP TCP_ZEROCOPY_RECEIVE\n");
	} else {
		printf("Usage: %s [tcp|mptcp] [server|client]\n", argv[0]);
		return 1;
	}

	if (mode && strcmp(mode, "server") == 0) {
		return run_server(protocol);
	} else if (mode && strcmp(mode, "client") == 0) {
		return run_client(protocol);
	}

	pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}

	if (pid == 0) {
		return run_client(protocol);
	} else {
		int server_ret = run_server(protocol);
		waitpid(pid, &status, 0);
		if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && server_ret == 0) {
			printf("Test PASSED for %s\n", proto_str);
			return 0;
		} else {
			printf("Test FAILED for %s\n", proto_str);
			return 1;
		}
	}
}
