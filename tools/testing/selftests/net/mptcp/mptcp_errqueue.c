// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sched.h>
#include <linux/errqueue.h>

#include "../../kselftest_harness.h"

FIXTURE(errqueue) {
	struct addrinfo *peer;
	int fd;
};

FIXTURE_VARIANT(errqueue) {
	const char *addr;
	int family;
	int origin;
};

FIXTURE_VARIANT_ADD(errqueue, ipv4) {
	.addr = "127.0.0.1",
	.family = AF_INET,
	.origin = SO_EE_ORIGIN_ICMP,
};

FIXTURE_VARIANT_ADD(errqueue, ipv6) {
	.addr = "::1",
	.family = AF_INET6,
	.origin = SO_EE_ORIGIN_ICMP6,
};

FIXTURE_VARIANT_ADD(errqueue, v4mapped) {
	.addr = "::ffff:127.0.0.1",
	.family = AF_INET6,
	.origin = SO_EE_ORIGIN_ICMP,
};

FIXTURE_SETUP(errqueue)
{
	struct addrinfo hints = {
		.ai_family = variant->family,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV,
	};
	int ret;

	ret = unshare(CLONE_NEWNET);
	if (ret && errno == EPERM)
		SKIP(return, "unshare(CLONE_NEWNET): %s", strerror(errno));
	ASSERT_EQ(ret, 0);
	if (system("command -v ip >/dev/null && command -v nft >/dev/null"))
		SKIP(return, "ip and nft are required");
	ASSERT_EQ(system("ip link set lo up"), 0);
	/* Reject the SYN with ICMP instead of the usual TCP reset. */
	ASSERT_EQ(system("nft 'add table inet test; "
			 "add chain inet test in { type filter hook input priority 0; }; "
			 "add rule inet test in tcp dport 12345 reject'"), 0);
	ASSERT_EQ(getaddrinfo(variant->addr, "12345", &hints, &self->peer), 0);
	self->fd = socket(variant->family, SOCK_STREAM, IPPROTO_MPTCP);
	if (self->fd < 0 && (errno == EPROTONOSUPPORT || errno == EAFNOSUPPORT))
		SKIP(return, "MPTCP socket: %s", strerror(errno));
	ASSERT_GE(self->fd, 0);
}

FIXTURE_TEARDOWN(errqueue)
{
	close(self->fd);
	freeaddrinfo(self->peer);
}

static void check_record(struct __test_metadata *_metadata,
			 int fd, const struct addrinfo *peer, int origin)
{
	union {
		struct cmsghdr align;
		char buf[CMSG_SPACE(sizeof(struct sock_extended_err) +
				    sizeof(struct sockaddr_in6))];
	} control;
	bool icmp6 = origin == SO_EE_ORIGIN_ICMP6;
	bool v6 = peer->ai_family == AF_INET6;
	struct sockaddr_storage name;
	unsigned char data[128];
	struct iovec iov = { .iov_base = data, .iov_len = sizeof(data) };
	struct msghdr msg = {
		.msg_name = &name,
		.msg_namelen = sizeof(name),
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = control.buf,
		.msg_controllen = sizeof(control),
	};
	struct sock_extended_err *ee;
	struct cmsghdr *cm;

	ASSERT_GT(recvmsg(fd, &msg, MSG_ERRQUEUE), 0);
	ASSERT_EQ(msg.msg_flags, MSG_ERRQUEUE);
	ASSERT_EQ(msg.msg_namelen, peer->ai_addrlen);
	EXPECT_EQ(memcmp(&name, peer->ai_addr, msg.msg_namelen), 0);
	cm = CMSG_FIRSTHDR(&msg);
	ASSERT_NE(cm, NULL);
	ASSERT_EQ(cm->cmsg_level, v6 ? SOL_IPV6 : SOL_IP);
	ASSERT_EQ(cm->cmsg_type, v6 ? IPV6_RECVERR : IP_RECVERR);
	ASSERT_GE(cm->cmsg_len, CMSG_LEN(sizeof(*ee) + peer->ai_addrlen));
	ee = (void *)CMSG_DATA(cm);
	EXPECT_EQ(ee->ee_errno, ECONNREFUSED);
	EXPECT_EQ(ee->ee_origin, origin);
	EXPECT_EQ(ee->ee_type, icmp6 ? ICMP6_DST_UNREACH : ICMP_DEST_UNREACH);
	EXPECT_EQ(ee->ee_code,
		  icmp6 ? ICMP6_DST_UNREACH_NOPORT : ICMP_PORT_UNREACH);
	EXPECT_EQ(SO_EE_OFFENDER(ee)->sa_family, peer->ai_family);
}

TEST_F(errqueue, connect_error)
{
	bool icmp6 = variant->origin == SO_EE_ORIGIN_ICMP6;
	struct pollfd pfd = { .fd = self->fd };
	struct addrinfo *peer = self->peer;
	struct msghdr msg = {};
	int one = 1;

	ASSERT_EQ(setsockopt(self->fd, icmp6 ? SOL_IPV6 : SOL_IP,
			     icmp6 ? IPV6_RECVERR : IP_RECVERR,
			     &one, sizeof(one)), 0);
	ASSERT_EQ(connect(self->fd, peer->ai_addr, peer->ai_addrlen), -1);
	ASSERT_EQ(errno, ECONNREFUSED);
	ASSERT_EQ(poll(&pfd, 1, 0), 1);
	ASSERT_NE(pfd.revents & POLLERR, 0);

	/* A retransmitted SYN can generate another ICMP error. */
	do {
		check_record(_metadata, self->fd, peer, variant->origin);
		ASSERT_GE(poll(&pfd, 1, 0), 0);
	} while (pfd.revents & POLLERR);
	ASSERT_EQ(recvmsg(self->fd, &msg, MSG_ERRQUEUE), -1);
	ASSERT_EQ(errno, EAGAIN);
}

TEST_F(errqueue, recverr_disabled)
{
	struct addrinfo *peer = self->peer;
	struct msghdr msg = {};

	ASSERT_EQ(connect(self->fd, peer->ai_addr, peer->ai_addrlen), -1);
	ASSERT_EQ(errno, ECONNREFUSED);
	ASSERT_EQ(recvmsg(self->fd, &msg, MSG_ERRQUEUE), -1);
	ASSERT_EQ(errno, EAGAIN);
}

TEST_HARNESS_MAIN
