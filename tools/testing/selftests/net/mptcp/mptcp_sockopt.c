// SPDX-License-Identifier: GPL-2.0

#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/ioctl.h>

#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>

#include <linux/tcp.h>
#include <linux/sockios.h>
#include <linux/net_tstamp.h>
#include <linux/compiler.h>
#include <linux/errqueue.h>
#include <linux/tls.h>
#include <linux/inet_diag.h>
#include <linux/sock_diag.h>
#include <linux/rtnetlink.h>

#include <arpa/inet.h>

static int pf = AF_INET;
static bool recverr_errqueue_ok;

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif
#ifndef SOL_MPTCP
#define SOL_MPTCP 284
#endif
#ifndef TCP_IS_MPTCP
#define TCP_IS_MPTCP 43
#endif
#ifndef SOL_TCP
#define SOL_TCP 6
#endif
#ifndef TCP_ULP
#define TCP_ULP 31
#endif

static int proto_tx = IPPROTO_MPTCP;
static int proto_rx = IPPROTO_MPTCP;
static bool inq;
static bool tls;
static bool md5;
static char key[TCP_MD5SIG_MAXKEYLEN];
static int prefixlen;
static int ifindex;

#ifndef MPTCP_INFO
struct mptcp_info {
	__u8	mptcpi_subflows;
	__u8	mptcpi_add_addr_signal;
	__u8	mptcpi_add_addr_accepted;
	__u8	mptcpi_subflows_max;
	__u8	mptcpi_add_addr_signal_max;
	__u8	mptcpi_add_addr_accepted_max;
	__u32	mptcpi_flags;
	__u32	mptcpi_token;
	__u64	mptcpi_write_seq;
	__u64	mptcpi_snd_una;
	__u64	mptcpi_rcv_nxt;
	__u8	mptcpi_local_addr_used;
	__u8	mptcpi_local_addr_max;
	__u8	mptcpi_csum_enabled;
	__u8	mptcpi_dsn64;
	__u32	mptcpi_retransmits;
	__u64	mptcpi_bytes_retrans;
	__u64	mptcpi_bytes_sent;
	__u64	mptcpi_bytes_received;
	__u64	mptcpi_bytes_acked;
};

struct mptcp_subflow_data {
	__u32		size_subflow_data;		/* size of this structure in userspace */
	__u32		num_subflows;			/* must be 0, set by kernel */
	__u32		size_kernel;			/* must be 0, set by kernel */
	__u32		size_user;			/* size of one element in data[] */
} __attribute__((aligned(8)));

struct mptcp_subflow_addrs {
	union {
		__kernel_sa_family_t sa_family;
		struct sockaddr sa_local;
		struct sockaddr_in sin_local;
		struct sockaddr_in6 sin6_local;
		struct __kernel_sockaddr_storage ss_local;
	};
	union {
		struct sockaddr sa_remote;
		struct sockaddr_in sin_remote;
		struct sockaddr_in6 sin6_remote;
		struct __kernel_sockaddr_storage ss_remote;
	};
};

#define MPTCP_INFO		1
#define MPTCP_TCPINFO		2
#define MPTCP_SUBFLOW_ADDRS	3
#endif

#ifndef MPTCP_FULL_INFO
struct mptcp_subflow_info {
	__u32				id;
	struct mptcp_subflow_addrs	addrs;
};

struct mptcp_full_info {
	__u32		size_tcpinfo_kernel;	/* must be 0, set by kernel */
	__u32		size_tcpinfo_user;
	__u32		size_sfinfo_kernel;	/* must be 0, set by kernel */
	__u32		size_sfinfo_user;
	__u32		num_subflows;		/* must be 0, set by kernel (real subflow count) */
	__u32		size_arrays_user;	/* max subflows that userspace is interested in;
						 * the buffers at subflow_info/tcp_info
						 * are respectively at least:
						 *  size_arrays * size_sfinfo_user
						 *  size_arrays * size_tcpinfo_user
						 * bytes wide
						 */
	__aligned_u64		subflow_info;
	__aligned_u64		tcp_info;
	struct mptcp_info	mptcp_info;
};

#define MPTCP_FULL_INFO		4
#endif

struct so_state {
	struct mptcp_info mi;
	struct mptcp_info last_sample;
	struct tcp_info tcp_info;
	struct mptcp_subflow_addrs addrs;
	uint64_t mptcpi_rcv_delta;
	uint64_t tcpi_rcv_delta;
	bool pkt_stats_avail;
};

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef ARRAY_SIZE
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif

static void init_rng(void);

static void __noreturn die_perror(const char *msg)
{
	perror(msg);
	exit(1);
}

static void die_usage(int r)
{
	fprintf(stderr, "Usage: mptcp_sockopt [-6]\n");
	fprintf(stderr, "                     [-t tcp|mptcp] [-r tcp|mptcp]\n");
	fprintf(stderr, "                     [-i]\n");
	fprintf(stderr, "                     [-c]\n");
	fprintf(stderr, "                     [-m md5,key|md5ext,prefixlen,ifindex,key]\n");
	exit(r);
}

static void __noreturn xerror(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static const char *getxinfo_strerr(int err)
{
	if (err == EAI_SYSTEM)
		return strerror(errno);

	return gai_strerror(err);
}

static void xgetaddrinfo(const char *node, const char *service,
			 struct addrinfo *hints,
			 struct addrinfo **res)
{
	int err;

again:
	err = getaddrinfo(node, service, hints, res);
	if (err) {
		const char *errstr;

		if (err == EAI_SOCKTYPE) {
			hints->ai_protocol = IPPROTO_TCP;
			goto again;
		}

		errstr = getxinfo_strerr(err);

		fprintf(stderr, "Fatal: getaddrinfo(%s:%s): %s\n",
			node ? node : "", service ? service : "", errstr);
		exit(1);
	}
}

static bool expect_all_features(void)
{
	char *env = getenv("SELFTESTS_MPTCP_LIB_EXPECT_ALL_FEATURES");

	return env && strcmp(env, "1") == 0;
}

#define TLS_OVERHEAD_SIZE	22

static int do_setsockopt_tls(int fd)
{
	struct tls12_crypto_info_aes_gcm_128 tls_tx = {
		.info = {
			.version     = TLS_1_3_VERSION,
			.cipher_type = TLS_CIPHER_AES_GCM_128,
		},
	};
	struct tls12_crypto_info_aes_gcm_128 tls_rx = {
		.info = {
			.version     = TLS_1_3_VERSION,
			.cipher_type = TLS_CIPHER_AES_GCM_128,
		},
	};
	int so_buf = 6553500;
	int err;

	err = setsockopt(fd, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls"));
	if (err) {
		perror("setsockopt TCP_ULP");
		return err;
	}
	err = setsockopt(fd, SOL_TLS, TLS_TX, (void *)&tls_tx, sizeof(tls_tx));
	if (err) {
		perror("setsockopt TLS_TX");
		return err;
	}
	err = setsockopt(fd, SOL_TLS, TLS_RX, (void *)&tls_rx, sizeof(tls_rx));
	if (err) {
		perror("setsockopt TLS_RX");
		return err;
	}
	err = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &so_buf, sizeof(so_buf));
	if (err) {
		perror("setsockopt SO_SNDBUF");
		return err;
	}
	err = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &so_buf, sizeof(so_buf));
	if (err) {
		perror("setsockopt SO_RCVBUF");
		return err;
	}

	return 0;
}

static void do_setsockopt_md5sig(int fd)
{
	struct sockaddr_storage *addr;
	size_t key_len = strlen(key);
	struct tcp_md5sig md5sig;
	int opt = TCP_MD5SIG;

	memset(&md5sig, 0, sizeof(md5sig));
	addr = (struct sockaddr_storage *)&md5sig.tcpm_addr;
	addr->ss_family = pf;

	if ((pf == AF_INET ?
	     inet_pton(pf, "127.0.0.1",
		       &((struct sockaddr_in *)addr)->sin_addr) :
	     inet_pton(pf, "::1",
		       &((struct sockaddr_in6 *)addr)->sin6_addr)) != 1)
		perror("inet_pton failed");

	if (key_len > sizeof(md5sig.tcpm_key))
		perror("Key too long\n");

	memcpy(md5sig.tcpm_key, key, key_len);
	md5sig.tcpm_keylen = key_len;

	if (prefixlen || ifindex)
		opt = TCP_MD5SIG_EXT;

	if (prefixlen) {
		md5sig.tcpm_flags |= TCP_MD5SIG_FLAG_PREFIX;
		md5sig.tcpm_prefixlen = prefixlen;
	}

	if (ifindex) {
		md5sig.tcpm_flags |= TCP_MD5SIG_FLAG_IFINDEX;
		md5sig.tcpm_ifindex = (uint8_t)ifindex;
	}

	if (setsockopt(fd, IPPROTO_TCP, opt, &md5sig, sizeof(md5sig)))
		perror("setsockopt(TCP_MD5SIG)");
}

static int verify_md5_key(void)
{
	char buf[8192] __aligned(NLMSG_ALIGNTO);
	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	struct inet_diag_req_v2 *req = NLMSG_DATA(nlh);
	size_t key_len = strlen(key);
	int nlfd, rc = -1;
	ssize_t r;

	nlfd = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG);
	if (nlfd < 0)
		return -1;

	memset(buf, 0, sizeof(buf));
	nlh->nlmsg_len = NLMSG_LENGTH(sizeof(*req));
	nlh->nlmsg_type = SOCK_DIAG_BY_FAMILY;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	nlh->nlmsg_seq = 1;

	req->sdiag_family = pf;
	req->sdiag_protocol = IPPROTO_TCP;
	req->idiag_ext = 1 << (INET_DIAG_INFO - 1);
	req->idiag_states = 0xFFFFFFFF;

	if (send(nlfd, nlh, nlh->nlmsg_len, 0) < 0) {
		close(nlfd);
		return -1;
	}

	for (;;) {
		struct nlmsghdr *nh;

		r = recv(nlfd, buf, sizeof(buf), 0);
		if (r <= 0)
			break;

		nh = (struct nlmsghdr *)buf;
		while (NLMSG_OK(nh, r)) {
			struct inet_diag_msg *ir;
			struct rtattr *a;
			int alen;

			if (nh->nlmsg_type == NLMSG_DONE ||
			    nh->nlmsg_type == NLMSG_ERROR)
				goto out;

			ir = NLMSG_DATA(nh);
			alen = nh->nlmsg_len - NLMSG_LENGTH(sizeof(*ir));
			a = (struct rtattr *)(ir + 1);

			for (; RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
				struct tcp_diag_md5sig *m;

				if (a->rta_type != INET_DIAG_MD5SIG)
					continue;
				m = RTA_DATA(a);
				if (m->tcpm_keylen == key_len &&
				    memcmp(m->tcpm_key, key, key_len) == 0) {
					rc = 0;
					goto out;
				}
			}
			nh = NLMSG_NEXT(nh, r);
		}
	}
out:
	close(nlfd);
	return rc;
}

static void do_setsockopts(int fd)
{
	if (md5)
		do_setsockopt_md5sig(fd);
}

static int sock_listen_mptcp(const char * const listenaddr,
			     const char * const port)
{
	int sock = -1;
	struct addrinfo hints = {
		.ai_protocol = IPPROTO_MPTCP,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_PASSIVE | AI_NUMERICHOST
	};

	hints.ai_family = pf;

	struct addrinfo *a, *addr;
	int one = 1;

	xgetaddrinfo(listenaddr, port, &hints, &addr);
	hints.ai_family = pf;

	for (a = addr; a; a = a->ai_next) {
		sock = socket(a->ai_family, a->ai_socktype, proto_rx);
		if (sock < 0)
			continue;

		if (-1 == setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one,
				     sizeof(one)))
			perror("setsockopt");

		do_setsockopts(sock);

		if (bind(sock, a->ai_addr, a->ai_addrlen) == 0)
			break; /* success */

		perror("bind");
		close(sock);
		sock = -1;
	}

	freeaddrinfo(addr);

	if (sock < 0)
		xerror("could not create listen socket");

	if (listen(sock, 20))
		die_perror("listen");

	if (md5 && verify_md5_key())
		die_perror("verify md5 key");

	return sock;
}

static void test_so_reuseaddr_sockopt(int fd)
{
	static const int test_values[] = {
		0, 1, 2, 0xff, 0xffff, INT_MAX,
	};
	int val_in, val_out, expected;
	socklen_t s;
	int r, i;

	for (i = 0; i < ARRAY_SIZE(test_values); i++) {
		val_in = test_values[i];

		r = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val_in,
			       sizeof(val_in));
		if (r != 0)
			die_perror("setsockopt SO_REUSEADDR");

		s = sizeof(val_out);
		r = getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val_out, &s);
		if (r != 0)
			die_perror("getsockopt SO_REUSEADDR");

		expected = val_in ? 1 : 0;
		if (val_out != expected)
			xerror("SO_REUSEADDR get=%d (input %d) != %d\n",
			       val_out, val_in, expected);
	}
}

static int sock_connect_mptcp(const char * const remoteaddr,
			      const char * const port, int proto)
{
	struct addrinfo hints = {
		.ai_protocol = IPPROTO_MPTCP,
		.ai_socktype = SOCK_STREAM,
	};
	struct addrinfo *a, *addr;
	int sock = -1;

	hints.ai_family = pf;

	xgetaddrinfo(remoteaddr, port, &hints, &addr);
	for (a = addr; a; a = a->ai_next) {
		sock = socket(a->ai_family, a->ai_socktype, proto);
		if (sock < 0)
			continue;

		test_so_reuseaddr_sockopt(sock);
		do_setsockopts(sock);

		if (connect(sock, a->ai_addr, a->ai_addrlen) == 0)
			break; /* success */

		die_perror("connect");
	}

	if (sock < 0)
		xerror("could not create connect socket");

	if (md5 && verify_md5_key())
		die_perror("verify md5 key");

	freeaddrinfo(addr);
	return sock;
}

static int protostr_to_num(const char *s)
{
	if (strcasecmp(s, "tcp") == 0)
		return IPPROTO_TCP;
	if (strcasecmp(s, "mptcp") == 0)
		return IPPROTO_MPTCP;

	die_usage(1);
	return 0;
}

static void parse_opts(int argc, char **argv)
{
	int c;

	while ((c = getopt(argc, argv, "h6t:r:icm:")) != -1) {
		switch (c) {
		case 'h':
			die_usage(0);
			break;
		case '6':
			pf = AF_INET6;
			break;
		case 't':
			proto_tx = protostr_to_num(optarg);
			break;
		case 'r':
			proto_rx = protostr_to_num(optarg);
			break;
		case 'i':
			inq = true;
			break;
		case 'c':
			tls = true;
			break;
		case 'm':
			md5 = true;
			if (!strncmp(optarg, "md5,", 4))
				sscanf(optarg, "md5,key=%s", key);
			else if (!strncmp(optarg, "md5ext,", 6))
				sscanf(optarg,
				       "md5ext,prefixlen=%u,ifindex=%u,key=%s",
				       &prefixlen, &ifindex, key);
			break;
		default:
			die_usage(1);
			break;
		}
	}
}

static void do_getsockopt_bogus_sf_data(int fd, int optname)
{
	struct mptcp_subflow_data good_data;
	struct bogus_data {
		struct mptcp_subflow_data d;
		char buf[2];
	} bd;
	socklen_t olen, _olen;
	int ret;

	memset(&bd, 0, sizeof(bd));
	memset(&good_data, 0, sizeof(good_data));

	olen = sizeof(good_data);
	good_data.size_subflow_data = olen;

	ret = getsockopt(fd, SOL_MPTCP, optname, &bd, &olen);
	assert(ret < 0); /* 0 size_subflow_data */
	assert(olen == sizeof(good_data));

	bd.d = good_data;

	ret = getsockopt(fd, SOL_MPTCP, optname, &bd, &olen);
	assert(ret == 0);
	assert(olen == sizeof(good_data));
	assert(bd.d.num_subflows == 1);
	assert(bd.d.size_kernel > 0);
	assert(bd.d.size_user == 0);

	bd.d = good_data;
	_olen = rand() % olen;
	olen = _olen;
	ret = getsockopt(fd, SOL_MPTCP, optname, &bd, &olen);
	assert(ret < 0);	/* bogus olen */
	assert(olen == _olen);	/* must be unchanged */

	bd.d = good_data;
	olen = sizeof(good_data);
	bd.d.size_kernel = 1;
	ret = getsockopt(fd, SOL_MPTCP, optname, &bd, &olen);
	assert(ret < 0); /* size_kernel not 0 */

	bd.d = good_data;
	olen = sizeof(good_data);
	bd.d.num_subflows = 1;
	ret = getsockopt(fd, SOL_MPTCP, optname, &bd, &olen);
	assert(ret < 0); /* num_subflows not 0 */

	/* forward compat check: larger struct mptcp_subflow_data on 'old' kernel */
	bd.d = good_data;
	olen = sizeof(bd);
	bd.d.size_subflow_data = sizeof(bd);

	ret = getsockopt(fd, SOL_MPTCP, optname, &bd, &olen);
	assert(ret == 0);

	/* olen must be truncated to real data size filled by kernel: */
	assert(olen == sizeof(good_data));

	assert(bd.d.size_subflow_data == sizeof(bd));

	bd.d = good_data;
	bd.d.size_subflow_data += 1;
	bd.d.size_user = 1;
	olen = bd.d.size_subflow_data + 1;
	_olen = olen;

	ret = getsockopt(fd, SOL_MPTCP, optname, &bd, &_olen);
	assert(ret == 0);

	/* no truncation, kernel should have filled 1 byte of optname payload in buf[1]: */
	assert(olen == _olen);

	assert(bd.d.size_subflow_data == sizeof(good_data) + 1);
	assert(bd.buf[0] == 0);
}

static void do_getsockopt_mptcp_info(struct so_state *s, int fd, size_t w)
{
	struct mptcp_info i;
	socklen_t olen;
	int ret;

	olen = sizeof(i);
	ret = getsockopt(fd, SOL_MPTCP, MPTCP_INFO, &i, &olen);

	if (ret < 0)
		die_perror("getsockopt MPTCP_INFO");

	s->pkt_stats_avail = olen >= sizeof(i);

	s->last_sample = i;
	if (s->mi.mptcpi_write_seq == 0)
		s->mi = i;

	assert(s->mi.mptcpi_write_seq + w == i.mptcpi_write_seq);

	if (olen >= __builtin_offsetof(struct mptcp_info, mptcpi_dsn64) +
		     sizeof(i.mptcpi_dsn64))
		assert(i.mptcpi_dsn64 <= 1);

	s->mptcpi_rcv_delta = i.mptcpi_rcv_nxt - s->mi.mptcpi_rcv_nxt;
}

static void do_getsockopt_tcp_info(struct so_state *s, int fd, size_t r, size_t w)
{
	struct my_tcp_info {
		struct mptcp_subflow_data d;
		struct tcp_info ti[2];
	} ti;
	int ret, tries = 5;
	socklen_t olen;

	do {
		memset(&ti, 0, sizeof(ti));

		ti.d.size_subflow_data = sizeof(struct mptcp_subflow_data);
		ti.d.size_user = sizeof(struct tcp_info);
		olen = sizeof(ti);

		ret = getsockopt(fd, SOL_MPTCP, MPTCP_TCPINFO, &ti, &olen);
		if (ret < 0)
			xerror("getsockopt MPTCP_TCPINFO (tries %d, %m)");

		assert(olen <= sizeof(ti));
		assert(ti.d.size_kernel > 0);
		assert(ti.d.size_user ==
		       MIN(ti.d.size_kernel, sizeof(struct tcp_info)));
		assert(ti.d.num_subflows == 1);

		assert(olen > (socklen_t)sizeof(struct mptcp_subflow_data));
		olen -= sizeof(struct mptcp_subflow_data);
		assert(olen == ti.d.size_user);

		s->tcp_info = ti.ti[0];

		if (ti.ti[0].tcpi_bytes_sent == w &&
		    ti.ti[0].tcpi_bytes_received == r)
			goto done;

		if (r == 0 && ti.ti[0].tcpi_bytes_sent == w &&
		    ti.ti[0].tcpi_bytes_received) {
			s->tcpi_rcv_delta = ti.ti[0].tcpi_bytes_received;
			goto done;
		}

		/* wait and repeat, might be that tx is still ongoing */
		sleep(1);
	} while (tries-- > 0);

	xerror("tcpi_bytes_sent %" PRIu64 ", want %zu. tcpi_bytes_received %" PRIu64 ", want %zu",
		ti.ti[0].tcpi_bytes_sent, w, ti.ti[0].tcpi_bytes_received, r);

done:
	do_getsockopt_bogus_sf_data(fd, MPTCP_TCPINFO);
}

static void do_getsockopt_subflow_addrs(struct so_state *s, int fd)
{
	struct sockaddr_storage remote, local;
	socklen_t olen, rlen, llen;
	int ret;
	struct my_addrs {
		struct mptcp_subflow_data d;
		struct mptcp_subflow_addrs addr[2];
	} addrs;

	memset(&addrs, 0, sizeof(addrs));
	memset(&local, 0, sizeof(local));
	memset(&remote, 0, sizeof(remote));

	addrs.d.size_subflow_data = sizeof(struct mptcp_subflow_data);
	addrs.d.size_user = sizeof(struct mptcp_subflow_addrs);
	olen = sizeof(addrs);

	ret = getsockopt(fd, SOL_MPTCP, MPTCP_SUBFLOW_ADDRS, &addrs, &olen);
	if (ret < 0)
		die_perror("getsockopt MPTCP_SUBFLOW_ADDRS");

	assert(olen <= sizeof(addrs));
	assert(addrs.d.size_kernel > 0);
	assert(addrs.d.size_user ==
	       MIN(addrs.d.size_kernel, sizeof(struct mptcp_subflow_addrs)));
	assert(addrs.d.num_subflows == 1);

	assert(olen > (socklen_t)sizeof(struct mptcp_subflow_data));
	olen -= sizeof(struct mptcp_subflow_data);
	assert(olen == addrs.d.size_user);

	llen = sizeof(local);
	ret = getsockname(fd, (struct sockaddr *)&local, &llen);
	if (ret < 0)
		die_perror("getsockname");
	rlen = sizeof(remote);
	ret = getpeername(fd, (struct sockaddr *)&remote, &rlen);
	if (ret < 0)
		die_perror("getpeername");

	assert(rlen > 0);
	assert(rlen == llen);

	assert(remote.ss_family == local.ss_family);

	assert(memcmp(&local, &addrs.addr[0].ss_local, sizeof(local)) == 0);
	assert(memcmp(&remote, &addrs.addr[0].ss_remote, sizeof(remote)) == 0);
	s->addrs = addrs.addr[0];

	memset(&addrs, 0, sizeof(addrs));

	addrs.d.size_subflow_data = sizeof(struct mptcp_subflow_data);
	addrs.d.size_user = sizeof(sa_family_t);
	olen = sizeof(addrs.d) + sizeof(sa_family_t);

	ret = getsockopt(fd, SOL_MPTCP, MPTCP_SUBFLOW_ADDRS, &addrs, &olen);
	assert(ret == 0);
	assert(olen == sizeof(addrs.d) + sizeof(sa_family_t));

	assert(addrs.addr[0].sa_family == pf);
	assert(addrs.addr[0].sa_family == local.ss_family);

	assert(memcmp(&local, &addrs.addr[0].ss_local, sizeof(local)) != 0);
	assert(memcmp(&remote, &addrs.addr[0].ss_remote, sizeof(remote)) != 0);

	do_getsockopt_bogus_sf_data(fd, MPTCP_SUBFLOW_ADDRS);
}

static void do_getsockopt_mptcp_full_info(struct so_state *s, int fd)
{
	size_t data_size = sizeof(struct mptcp_full_info);
	struct mptcp_subflow_info sfinfo[2];
	struct tcp_info tcp_info[2];
	struct mptcp_full_info mfi;
	socklen_t olen;
	int ret;

	memset(&mfi, 0, data_size);
	memset(tcp_info, 0, sizeof(tcp_info));
	memset(sfinfo, 0, sizeof(sfinfo));

	mfi.size_tcpinfo_user = sizeof(struct tcp_info);
	mfi.size_sfinfo_user = sizeof(struct mptcp_subflow_info);
	mfi.size_arrays_user = 2;
	mfi.subflow_info = (unsigned long)&sfinfo[0];
	mfi.tcp_info = (unsigned long)&tcp_info[0];
	olen = data_size;

	ret = getsockopt(fd, SOL_MPTCP, MPTCP_FULL_INFO, &mfi, &olen);
	if (ret < 0) {
		if (errno == EOPNOTSUPP) {
			perror("MPTCP_FULL_INFO test skipped");
			return;
		}
		xerror("getsockopt MPTCP_FULL_INFO");
	}

	assert(olen <= data_size);
	assert(mfi.size_tcpinfo_kernel > 0);
	assert(mfi.size_tcpinfo_user ==
	       MIN(mfi.size_tcpinfo_kernel, sizeof(struct tcp_info)));
	assert(mfi.size_sfinfo_kernel > 0);
	assert(mfi.size_sfinfo_user ==
	       MIN(mfi.size_sfinfo_kernel, sizeof(struct mptcp_subflow_info)));
	assert(mfi.num_subflows == 1);

	/* Tolerate future extension to mptcp_info struct and running newer
	 * test on top of older kernel.
	 * Anyway any kernel supporting MPTCP_FULL_INFO must at least include
	 * the following in mptcp_info.
	 */
	assert(olen > (socklen_t)__builtin_offsetof(struct mptcp_full_info, tcp_info));
	assert(mfi.mptcp_info.mptcpi_subflows == 0);
	assert(mfi.mptcp_info.mptcpi_bytes_sent == s->last_sample.mptcpi_bytes_sent);
	assert(mfi.mptcp_info.mptcpi_bytes_received == s->last_sample.mptcpi_bytes_received);

	assert(sfinfo[0].id == 1);
	assert(tcp_info[0].tcpi_bytes_sent == s->tcp_info.tcpi_bytes_sent);
	assert(tcp_info[0].tcpi_bytes_received == s->tcp_info.tcpi_bytes_received);
	assert(!memcmp(&sfinfo->addrs, &s->addrs, sizeof(struct mptcp_subflow_addrs)));
}

static int is_mptcp_socket(int fd)
{
	int is_mptcp = -1;
	socklen_t optlen;

	optlen = sizeof(is_mptcp);
	if (getsockopt(fd, IPPROTO_TCP, TCP_IS_MPTCP, &is_mptcp, &optlen) < 0) {
		if (errno != ENOPROTOOPT && errno != EOPNOTSUPP)
			xerror("getsockopt TCP_IS_MPTCP");
	}

	return is_mptcp;
}

static void do_getsockopts(struct so_state *s, int fd, size_t r, size_t w)
{
	if (is_mptcp_socket(fd) <= 0)
		return;

	do_getsockopt_mptcp_info(s, fd, w);

	do_getsockopt_tcp_info(s, fd, r, w);

	do_getsockopt_subflow_addrs(s, fd);

	if (r)
		do_getsockopt_mptcp_full_info(s, fd);
}

/* wait up to timeout milliseconds */
static void wait_for_ack(int fd, int timeout, size_t total)
{
	int i;

	for (i = 0; i < timeout; i++) {
		int nsd, ret, queued = -1;
		struct timespec req;

		ret = ioctl(fd, TIOCOUTQ, &queued);
		if (ret < 0)
			die_perror("TIOCOUTQ");

		ret = ioctl(fd, SIOCOUTQNSD, &nsd);
		if (ret < 0)
			die_perror("SIOCOUTQNSD");

		if ((size_t)queued > total)
			xerror("TIOCOUTQ %u, but only %zu expected\n",
			       queued, total);
		assert(nsd <= queued);

		if (queued == 0)
			return;

		/* wait for peer to ack rx of all data */
		req.tv_sec = 0;
		req.tv_nsec = 1 * 1000 * 1000ul; /* 1ms */
		nanosleep(&req, NULL);
	}

	xerror("still tx data queued after %u ms\n", timeout);
}

static void server_huge_transfer(int fd, int unixfd, size_t echo)
{
	char buf[4096], buf2[4];
	size_t len, i, total;
	size_t sent;
	ssize_t ret;

	for (i = 0; i < sizeof(buf) - 1; i++) {
		buf[i] = rand() % 26;
		buf[i] += 'A';
	}

	buf[i] = '\n';

	ret = read(unixfd, buf2, 4);
	assert(ret == 4);
	assert(strncmp(buf2, "huge", 4) == 0);

	total = rand() % (16 * 1024 * 1024);
	total += (1 * 1024 * 1024);
	sent = total;

	ret = write(unixfd, &total, sizeof(total));
	assert(ret == (ssize_t)sizeof(total));

	wait_for_ack(fd, 5000, echo);

	while (total > 0) {
		if (total > sizeof(buf))
			len = sizeof(buf);
		else
			len = total;

		ret = write(fd, buf, len);
		if (ret < 0)
			die_perror("write");
		total -= ret;

		/* we don't have to care about buf content, only
		 * number of total bytes sent
		 */
	}

	ret = read(unixfd, buf2, 4);
	assert(ret == 4);
	assert(strncmp(buf2, "shut", 4) == 0);

	wait_for_ack(fd, 5000, sent);

	ret = write(fd, buf, 1);
	assert(ret == 1);
	ret = write(unixfd, "closed", 6);
	assert(ret == 6);
}

static void connect_one_server(int fd, int unixfd)
{
	char buf[4096], buf2[4096];
	size_t len, i, total;
	struct so_state s;
	ssize_t ret;

	memset(&s, 0, sizeof(s));

	len = rand() % (sizeof(buf) - 1);

	if (len < 128)
		len = 128;

	for (i = 0; i < len ; i++) {
		buf[i] = rand() % 26;
		buf[i] += 'A';
	}

	buf[i] = '\n';

	do_getsockopts(&s, fd, 0, 0);

	/* un-block server */
	ret = read(unixfd, buf2, 4);
	assert(ret == 4);

	assert(strncmp(buf2, "xmit", 4) == 0);

	ret = write(unixfd, &len, sizeof(len));
	assert(ret == (ssize_t)sizeof(len));

	ret = write(fd, buf, len);
	if (ret < 0)
		die_perror("write");

	if (ret != (ssize_t)len)
		xerror("short write");

	total = 0;
	do {
		ret = read(fd, buf2 + total, len - total);
		if (ret < 0)
			die_perror("read");
		if (ret == 0)
			xerror("unexpected EOF, total %lu, len %lu\n",
			       total, len);

		total += ret;
	} while (total < len);

	if (total != len)
		xerror("total %lu, len %lu\n", total, len);

	if (memcmp(buf, buf2, len))
		xerror("data corruption");

	if (s.tcpi_rcv_delta)
		assert(s.tcpi_rcv_delta <= total);

	if (tls)
		total += TLS_OVERHEAD_SIZE;

	do_getsockopts(&s, fd, total, total);

	if (is_mptcp_socket(fd) > 0) {
		assert(s.mptcpi_rcv_delta == (uint64_t)total);

		/* app-limited accounting only checked under EXPECT_ALL_FEATURES */
		if (expect_all_features() && s.tcp_info.tcpi_delivery_rate)
			assert(s.tcp_info.tcpi_delivery_rate_app_limited == 1);
	}

	if (inq)
		server_huge_transfer(fd, unixfd, total);

	close(fd);
	close(unixfd);
}

static void check_stat_equal(const char *name, uint64_t actual,
			     uint64_t expected)
{
	if (actual == expected)
		return;

	xerror("%s %" PRIu64 ", expect %" PRIu64 ", diff %" PRId64,
	       name, actual, expected, (int64_t)(actual - expected));
}

struct inq_msg {
	char buf[4096];
	union {
		struct cmsghdr cmsg;
		char msg_buf[4096];
	} control;
	struct iovec iov;
	struct msghdr hdr;
};

static void inq_msg_init(struct inq_msg *m, size_t iov_len)
{
	memset(m, 0, sizeof(*m));
	m->iov.iov_base = m->buf;
	m->iov.iov_len = iov_len;
	m->hdr.msg_iov = &m->iov;
	m->hdr.msg_iovlen = 1;
	m->hdr.msg_control = m->control.msg_buf;
	m->hdr.msg_controllen = sizeof(m->control.msg_buf);
}

static void inq_msg_reset(struct inq_msg *m, size_t iov_len, void *base)
{
	m->iov.iov_base = base;
	m->iov.iov_len = iov_len;
	m->hdr.msg_controllen = sizeof(m->control.msg_buf);
}

static void get_tcp_inq(struct msghdr *msgh, unsigned int *inqv)
{
	struct cmsghdr *cmsg;

	for (cmsg = CMSG_FIRSTHDR(msgh); cmsg;
	     cmsg = CMSG_NXTHDR(msgh, cmsg)) {
		if (cmsg->cmsg_level == IPPROTO_TCP &&
		    cmsg->cmsg_type == TCP_CM_INQ) {
			if (cmsg->cmsg_len < CMSG_LEN(sizeof(*inqv)))
				xerror("TCP_CM_INQ cmsg_len too small: %zu",
				       cmsg->cmsg_len);
			memcpy(inqv, CMSG_DATA(cmsg), sizeof(*inqv));
			return;
		}
	}

	xerror("could not find TCP_CM_INQ cmsg type");
}

static size_t client_huge_transfer(int fd, int unixfd)
{
	struct pollfd pfd = { .fd = fd, .events = POLLRDHUP };
	unsigned int tcp_inq;
	size_t expect_len;
	ssize_t ret, tot;
	struct inq_msg m;
	char tmp[16];

	inq_msg_init(&m, 1);

	/* request a large swath of data. */
	ret = write(unixfd, "huge", 4);
	assert(ret == 4);

	ret = read(unixfd, &expect_len, sizeof(expect_len));
	assert(ret == (ssize_t)sizeof(expect_len));

	/* peer should send us a few mb of data */
	if (expect_len <= sizeof(m.buf))
		xerror("expect len %zu too small\n", expect_len);

	tot = 0;
	do {
		inq_msg_reset(&m, sizeof(m.buf), m.buf);
		ret = recvmsg(fd, &m.hdr, 0);
		if (ret < 0)
			die_perror("recvmsg");
		if (ret == 0)
			xerror("unexpected EOF in huge recv");

		tot += ret;

		get_tcp_inq(&m.hdr, &tcp_inq);

		if (tcp_inq > expect_len - tot)
			xerror("inq %d, remaining %zu total_len %d\n",
			       tcp_inq, expect_len - tot, (int)expect_len);

		assert(tcp_inq <= expect_len - tot);
	} while ((size_t)tot < expect_len);

	ret = write(unixfd, "shut", 4);
	assert(ret == 4);

	/* wait for "closed"; server did final write on fd */
	ret = read(unixfd, tmp, sizeof(tmp));
	assert(ret == 6);
	assert(strncmp(tmp, "closed", 6) == 0);

	/* block on EOF: server close(fd) precedes close(unixfd) */
	ret = read(unixfd, tmp, sizeof(tmp));
	assert(ret == 0);

	/* Wait for the TCP FIN to actually arrive. */
	ret = poll(&pfd, 1, 5000);
	assert(ret == 1);
	assert(pfd.revents & POLLRDHUP);

	inq_msg_reset(&m, 1, m.buf);
	ret = recvmsg(fd, &m.hdr, 0);
	if (ret < 0)
		die_perror("recvmsg");
	assert(ret == 1);

	get_tcp_inq(&m.hdr, &tcp_inq);

	/* tcp_inq should be 1 due to received fin. */
	assert(tcp_inq == 1);

	return tot + 1;
}

static void process_one_client(int fd, int unixfd)
{
	unsigned int tcp_inq;
	struct so_state s;
	size_t expect_len;
	struct inq_msg m;
	ssize_t ret;
	size_t r, w;

	inq_msg_init(&m, 1);

	memset(&s, 0, sizeof(s));
	do_getsockopts(&s, fd, 0, 0);

	ret = write(unixfd, "xmit", 4);
	assert(ret == 4);

	ret = read(unixfd, &expect_len, sizeof(expect_len));
	assert(ret == (ssize_t)sizeof(expect_len));

	if (expect_len > sizeof(m.buf))
		xerror("expect len %zu exceeds buffer size", expect_len);

	for (;;) {
		size_t expect = expect_len + (tls ? TLS_OVERHEAD_SIZE : 0);
		struct timespec req;
		unsigned int queued;

		ret = ioctl(fd, FIONREAD, &queued);
		if (ret < 0)
			die_perror("FIONREAD");
		if (queued > expect)
			xerror("FIONREAD returned %u, but only %zu expected\n",
			       queued, expect);
		if (queued == expect)
			break;

		req.tv_sec = 0;
		req.tv_nsec = 1000 * 1000ul;
		nanosleep(&req, NULL);
	}

	/* read one byte */
	ret = recvmsg(fd, &m.hdr, 0);
	if (ret < 0)
		die_perror("recvmsg");
	if (inq) {
		if (m.hdr.msg_controllen == 0)
			xerror("msg_controllen is 0");

		get_tcp_inq(&m.hdr, &tcp_inq);

		/* expect cmsg to return expected - 1 */
		assert((size_t)tcp_inq == (expect_len - 1));
	}
	r = ret;

	inq_msg_reset(&m, sizeof(m.buf) - 1, m.buf + 1);
	ret = recvmsg(fd, &m.hdr, 0);
	if (ret < 0)
		die_perror("recvmsg");
	if (inq) {
		/* should have gotten exact remainder of all pending data */
		assert(ret == (ssize_t)tcp_inq);

		/* should be 0, all drained */
		get_tcp_inq(&m.hdr, &tcp_inq);
		assert(tcp_inq == 0);
	}
	r += ret;

	assert(s.mptcpi_rcv_delta <= (uint64_t)r);

	if (s.tcpi_rcv_delta)
		assert(s.tcpi_rcv_delta == (uint64_t)r);

	ret = write(fd, m.buf, r);
	if (ret < 0)
		die_perror("write");
	w = ret;

	if (inq)
		r += client_huge_transfer(fd, unixfd);

	/* wait for hangup */
	inq_msg_reset(&m, 1, m.buf);
	ret = recvmsg(fd, &m.hdr, 0);
	if (ret != 0)
		xerror("expected EOF, got %zd", ret);
	if (inq) {
		get_tcp_inq(&m.hdr, &tcp_inq);
		assert(tcp_inq == 1);
	}
	r += ret;

	if (tls) {
		r += TLS_OVERHEAD_SIZE;
		w += TLS_OVERHEAD_SIZE;
	}

	do_getsockopts(&s, fd, r, w);
	if (is_mptcp_socket(fd) > 0)
		check_stat_equal("mptcpi_rcv_delta", s.mptcpi_rcv_delta,
				 (uint64_t)r + 1); /* +1 for FIN */

	/* be nice when running on top of older kernel */
	if (s.pkt_stats_avail) {
		check_stat_equal("mptcpi_bytes_sent",
				 s.last_sample.mptcpi_bytes_sent,
				 (uint64_t)w);
		check_stat_equal("mptcpi_bytes_received",
				 s.last_sample.mptcpi_bytes_received,
				 (uint64_t)r);
		check_stat_equal("mptcpi_bytes_acked",
				 s.last_sample.mptcpi_bytes_acked,
				 (uint64_t)w);
	}

	close(fd);
}

static void do_setsockopt_inq(int fd)
{
	int on = 1;

	if (setsockopt(fd, IPPROTO_TCP, TCP_INQ, &on, sizeof(on)))
		die_perror("setsockopt(TCP_INQ)");
}

static int xaccept(int s)
{
	int fd = accept(s, NULL, 0);

	if (fd < 0)
		die_perror("accept");

	if (inq)
		do_setsockopt_inq(fd);

	return fd;
}

static int server(int unixfd)
{
	int fd = -1, r;

	switch (pf) {
	case AF_INET:
		fd = sock_listen_mptcp("127.0.0.1", "15432");
		break;
	case AF_INET6:
		fd = sock_listen_mptcp("::1", "15432");
		break;
	default:
		xerror("Unknown pf %d\n", pf);
		break;
	}

	r = write(unixfd, "conn", 4);
	assert(r == 4);

	alarm(15);
	r = xaccept(fd);

	if (tls)
		do_setsockopt_tls(r);

	process_one_client(r, unixfd);

	close(fd);
	return 0;
}

static void test_ip_tos_sockopt(int fd)
{
	uint8_t tos_in, tos_out;
	socklen_t s;
	int r;

	tos_in = rand() & 0xfc;
	r = setsockopt(fd, SOL_IP, IP_TOS, &tos_in, sizeof(tos_out));
	if (r != 0)
		die_perror("setsockopt IP_TOS");

	tos_out = 0;
	s = sizeof(tos_out);
	r = getsockopt(fd, SOL_IP, IP_TOS, &tos_out, &s);
	if (r != 0)
		die_perror("getsockopt IP_TOS");

	if (tos_in != tos_out)
		xerror("tos %x != %x socklen_t %d\n", tos_in, tos_out, s);

	if (s != 1)
		xerror("tos should be 1 byte");

	s = 0;
	r = getsockopt(fd, SOL_IP, IP_TOS, &tos_out, &s);
	if (r != 0)
		die_perror("getsockopt IP_TOS 0");
	if (s != 0)
		xerror("expect socklen_t == 0");

	s = -1;
	r = getsockopt(fd, SOL_IP, IP_TOS, &tos_out, &s);
	if (r != -1 && errno != EINVAL)
		die_perror("getsockopt IP_TOS did not indicate -EINVAL");
	if (s != -1)
		xerror("expect socklen_t == -1");
}

static void test_ip_recverr_sockopt(int fd)
{
	struct iovec iov = {
		.iov_base = &(char){ 0 },
		.iov_len = 1,
	};
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
	};
	int one = 1, zero = 0, val = -1;
	socklen_t s = sizeof(val);
	int level, optname, r;

	switch (pf) {
	case AF_INET:
		level = SOL_IP;
		optname = IP_RECVERR;
		break;
	case AF_INET6:
		level = SOL_IPV6;
		optname = IPV6_RECVERR;
		break;
	default:
		xerror("Unknown pf %d\n", pf);
	}

	r = setsockopt(fd, level, optname, &one, sizeof(one));
	if (r) {
		/* For older kernels not supporting IP(V6)_RECVERR yet */
		if (errno == EOPNOTSUPP && !expect_all_features()) {
			fprintf(stderr, "IP(V6)_RECVERR not supported, SKIP\n");
			return;
		}

		die_perror("setsockopt IP(V6)_RECVERR on");
	}

	r = getsockopt(fd, level, optname, &val, &s);
	if (r)
		die_perror("getsockopt IP(V6)_RECVERR on");
	if (s != sizeof(val) || val != one)
		xerror("IP(V6)_RECVERR on mismatch val=%d len=%u", val, s);

	r = recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
	if (r != -1 || errno != EAGAIN)
		xerror("expected empty errqueue to return EAGAIN, r=%d err=%d",
		       r, errno);

	r = setsockopt(fd, level, optname, &zero, sizeof(zero));
	if (r)
		die_perror("setsockopt IP(V6)_RECVERR off");

	val = -1;
	s = sizeof(val);
	r = getsockopt(fd, level, optname, &val, &s);
	if (r)
		die_perror("getsockopt IP(V6)_RECVERR off");
	if (s != sizeof(val) || val != zero)
		xerror("IP(V6)_RECVERR off mismatch val=%d len=%u", val, s);
}

#define RECVERR_REJECT_PORT "12345"

static int check_ee_record(int fd, int origin)
{
	union {
		struct cmsghdr align;
		char buf[CMSG_SPACE(sizeof(struct sock_extended_err) +
				    sizeof(struct sockaddr_in6))];
	} control;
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
	int cmsg_type = pf == AF_INET6 ? IPV6_RECVERR : IP_RECVERR;
	int cmsg_level = pf == AF_INET6 ? SOL_IPV6 : SOL_IP;
	bool icmp6 = origin == SO_EE_ORIGIN_ICMP6;
	struct sock_extended_err *ee;
	struct cmsghdr *cm;
	int r;

	r = recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
	if (r < 0) {
		if (errno == EAGAIN)
			return -1;
		die_perror("recvmsg MSG_ERRQUEUE");
	}
	if (msg.msg_flags != MSG_ERRQUEUE)
		xerror("errqueue msg flags %x", msg.msg_flags);
	if (msg.msg_namelen != (pf == AF_INET6 ? sizeof(struct sockaddr_in6) :
					       sizeof(struct sockaddr_in)))
		xerror("errqueue name len %u", msg.msg_namelen);

	cm = CMSG_FIRSTHDR(&msg);
	if (!cm)
		xerror("errqueue: no cmsg");
	if (cm->cmsg_level != cmsg_level || cm->cmsg_type != cmsg_type)
		xerror("errqueue cmsg level %d type %d",
		       cm->cmsg_level, cm->cmsg_type);
	if (cm->cmsg_len < CMSG_LEN(sizeof(*ee) + msg.msg_namelen))
		xerror("errqueue cmsg len %zu", cm->cmsg_len);

	ee = (void *)CMSG_DATA(cm);
	if (ee->ee_errno != ECONNREFUSED)
		xerror("ee_errno %d", ee->ee_errno);
	if (ee->ee_origin != origin)
		xerror("ee_origin %d", ee->ee_origin);
	if (ee->ee_type != (icmp6 ? ICMP6_DST_UNREACH : ICMP_DEST_UNREACH))
		xerror("ee_type %d", ee->ee_type);
	if (ee->ee_code != (icmp6 ? ICMP6_DST_UNREACH_NOPORT :
				    ICMP_PORT_UNREACH))
		xerror("ee_code %d", ee->ee_code);
	if (SO_EE_OFFENDER(ee)->sa_family != pf)
		xerror("offender family %d", SO_EE_OFFENDER(ee)->sa_family);

	return 0;
}

static void test_recverr_errqueue_one(const char *addr, int origin)
{
	int level = origin == SO_EE_ORIGIN_ICMP6 ? SOL_IPV6 : SOL_IP;
	int optname = origin == SO_EE_ORIGIN_ICMP6 ? IPV6_RECVERR : IP_RECVERR;
	struct addrinfo hints = {
		.ai_family = pf,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV,
	};
	struct addrinfo *ai;
	struct pollfd pfd;
	struct msghdr msg = {};
	int fd, one = 1, r;

	xgetaddrinfo(addr, RECVERR_REJECT_PORT, &hints, &ai);

	fd = socket(pf, SOCK_STREAM, IPPROTO_MPTCP);
	if (fd < 0)
		die_perror("socket MPTCP");

	r = connect(fd, ai->ai_addr, ai->ai_addrlen);
	if (r != -1 || errno != ECONNREFUSED)
		xerror("rejected connect: r=%d errno=%d", r, errno);
	r = recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
	if (r != -1 || errno != EAGAIN)
		xerror("errqueue not empty with RECVERR off, r=%d errno=%d",
		       r, errno);
	close(fd);

	fd = socket(pf, SOCK_STREAM, IPPROTO_MPTCP);
	if (fd < 0)
		die_perror("socket MPTCP");

	r = setsockopt(fd, level, optname, &one, sizeof(one));
	if (r) {
		if (errno == EOPNOTSUPP && !expect_all_features()) {
			fprintf(stderr, "IP(V6)_RECVERR not supported, SKIP\n");
			goto out;
		}
		die_perror("setsockopt IP(V6)_RECVERR");
	}

	r = connect(fd, ai->ai_addr, ai->ai_addrlen);
	if (r != -1 || errno != ECONNREFUSED)
		xerror("rejected connect: r=%d errno=%d", r, errno);

	if (check_ee_record(fd, origin)) {
		if (!recverr_errqueue_ok && !expect_all_features()) {
			fprintf(stderr, "ICMP errqueue not supported, SKIP\n");
			goto out;
		}
		xerror("no ICMP error record after rejected connect");
	}
	recverr_errqueue_ok = true;

	pfd.fd = fd;
	pfd.events = 0;
	while (poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLERR)) {
		if (check_ee_record(fd, origin))
			break;
	}
	r = recvmsg(fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
	if (r != -1 || errno != EAGAIN)
		xerror("errqueue not drained, r=%d errno=%d", r, errno);

out:
	close(fd);
	freeaddrinfo(ai);
}

static void test_ip_recverr_errqueue(void)
{
	if (getenv("MPTCP_SELFTESTS_NO_RECVERR_NFT"))
		return;

	test_recverr_errqueue_one(pf == AF_INET ? "127.0.0.1" : "::1",
				  pf == AF_INET ? SO_EE_ORIGIN_ICMP :
						  SO_EE_ORIGIN_ICMP6);
	if (pf == AF_INET6)
		test_recverr_errqueue_one("::ffff:127.0.0.1",
					  SO_EE_ORIGIN_ICMP);
}

static void test_ipv6_tclass_sockopt(int fd)
{
	int tclass_in, tclass_out;
	socklen_t s;
	int r;

	tclass_in = (rand() & 0xfc) | 0x10;
	r = setsockopt(fd, SOL_IPV6, IPV6_TCLASS, &tclass_in, sizeof(tclass_in));
	if (r != 0)
		die_perror("setsockopt IPV6_TCLASS");

	tclass_out = 0;
	s = sizeof(tclass_out);
	r = getsockopt(fd, SOL_IPV6, IPV6_TCLASS, &tclass_out, &s);
	if (r != 0)
		die_perror("getsockopt IPV6_TCLASS");

	if (tclass_in != tclass_out)
		xerror("tclass %x != %x socklen_t %d\n",
		       tclass_in, tclass_out, s);

	if (s != sizeof(tclass_out))
		xerror("tclass should be %lu bytes",
		       (unsigned long)sizeof(tclass_out));
}

static void test_so_linger_sockopt(int fd)
{
	struct linger ling_in, ling_out;
	socklen_t s;
	int r;

	ling_in.l_onoff = 1;
	ling_in.l_linger = 30;
	r = setsockopt(fd, SOL_SOCKET, SO_LINGER, &ling_in, sizeof(ling_in));
	if (r != 0)
		die_perror("setsockopt SO_LINGER");

	s = sizeof(ling_out);
	memset(&ling_out, 0, sizeof(ling_out));
	r = getsockopt(fd, SOL_SOCKET, SO_LINGER, &ling_out, &s);
	if (r != 0)
		die_perror("getsockopt SO_LINGER");

	if (ling_in.l_onoff != ling_out.l_onoff ||
	    ling_in.l_linger != ling_out.l_linger)
		xerror("SO_LINGER %d/%d != %d/%d\n",
		       ling_in.l_onoff, ling_in.l_linger,
		       ling_out.l_onoff, ling_out.l_linger);
}

static void test_so_priority_sockopt(int fd)
{
	int prio_in, prio_out;
	socklen_t s;
	int r;

	prio_in = 5;
	r = setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &prio_in, sizeof(prio_in));
	if (r != 0)
		die_perror("setsockopt SO_PRIORITY");

	s = sizeof(prio_out);
	r = getsockopt(fd, SOL_SOCKET, SO_PRIORITY, &prio_out, &s);
	if (r != 0)
		die_perror("getsockopt SO_PRIORITY");

	if (prio_in != prio_out)
		xerror("SO_PRIORITY %d != %d\n", prio_in, prio_out);
}

static void test_tcp_nodelay_sockopt(int fd)
{
	int val_in = 1, val_out;
	socklen_t s;
	int r;

	r = setsockopt(fd, SOL_TCP, TCP_NODELAY, &val_in, sizeof(val_in));
	if (r != 0)
		die_perror("setsockopt TCP_NODELAY");

	s = sizeof(val_out);
	r = getsockopt(fd, SOL_TCP, TCP_NODELAY, &val_out, &s);
	if (r != 0)
		die_perror("getsockopt TCP_NODELAY");

	if (val_in != val_out)
		xerror("TCP_NODELAY %d != %d\n", val_in, val_out);
}

static void test_tcp_syncnt_sockopt(int fd)
{
	int val_in = 3, val_out;
	socklen_t s;
	int r;

	r = setsockopt(fd, SOL_TCP, TCP_SYNCNT, &val_in, sizeof(val_in));
	if (r != 0)
		die_perror("setsockopt TCP_SYNCNT");

	s = sizeof(val_out);
	r = getsockopt(fd, SOL_TCP, TCP_SYNCNT, &val_out, &s);
	if (r != 0)
		die_perror("getsockopt TCP_SYNCNT");

	if (val_in != val_out)
		xerror("TCP_SYNCNT %d != %d\n", val_in, val_out);
}

static void test_so_timestamp_sockopt(int fd)
{
	int val_in = 1, val_out;
	socklen_t s;
	int r;

	r = setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &val_in, sizeof(val_in));
	if (r != 0)
		die_perror("setsockopt SO_TIMESTAMP");

	s = sizeof(val_out);
	r = getsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &val_out, &s);
	if (r != 0)
		die_perror("getsockopt SO_TIMESTAMP");

	/* Without SO_TIMESTAMP set, getsockopt returns 0; once any non-zero
	 * value is set, the kernel reports 1 (the bitmask is boolean).
	 */
	if (val_out != 1)
		xerror("SO_TIMESTAMP %d != 1\n", val_out);
}

static void test_so_timestampns_sockopt(int fd)
{
	int val_in = 1, val_out;
	socklen_t s;
	int r;

	r = setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &val_in, sizeof(val_in));
	if (r != 0)
		die_perror("setsockopt SO_TIMESTAMPNS");

	s = sizeof(val_out);
	r = getsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &val_out, &s);
	if (r != 0)
		die_perror("getsockopt SO_TIMESTAMPNS");

	if (val_out != 1)
		xerror("SO_TIMESTAMPNS %d != 1\n", val_out);
}

static void test_so_timestamping_sockopt(int fd)
{
	struct so_timestamping ts_in, ts_out;
	socklen_t s;
	int r;

	memset(&ts_in, 0, sizeof(ts_in));
	ts_in.flags = SOF_TIMESTAMPING_SOFTWARE |
		      SOF_TIMESTAMPING_RX_SOFTWARE |
		      SOF_TIMESTAMPING_RAW_HARDWARE;
	r = setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING, &ts_in, sizeof(ts_in));
	if (r != 0)
		die_perror("setsockopt SO_TIMESTAMPING");

	s = sizeof(ts_out);
	memset(&ts_out, 0, sizeof(ts_out));
	r = getsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING, &ts_out, &s);
	if (r != 0)
		die_perror("getsockopt SO_TIMESTAMPING");

	if (ts_in.flags != ts_out.flags)
		xerror("SO_TIMESTAMPING 0x%x != 0x%x\n",
		       ts_out.flags, ts_in.flags);
}

static int client(int unixfd)
{
	int fd = -1;

	alarm(15);

	switch (pf) {
	case AF_INET:
		fd = sock_connect_mptcp("127.0.0.1", "15432", proto_tx);
		break;
	case AF_INET6:
		fd = sock_connect_mptcp("::1", "15432", proto_tx);
		break;
	default:
		xerror("Unknown pf %d\n", pf);
	}

	test_ip_tos_sockopt(fd);
	test_ip_recverr_sockopt(fd);
	test_ip_recverr_errqueue();
	test_so_linger_sockopt(fd);
	test_so_priority_sockopt(fd);
	test_tcp_nodelay_sockopt(fd);
	test_tcp_syncnt_sockopt(fd);
	test_so_timestamp_sockopt(fd);
	test_so_timestampns_sockopt(fd);
	test_so_timestamping_sockopt(fd);
	if (pf == AF_INET6)
		test_ipv6_tclass_sockopt(fd);

	if (tls)
		do_setsockopt_tls(fd);

	connect_one_server(fd, unixfd);

	return 0;
}

static pid_t xfork(void)
{
	pid_t p = fork();

	if (p < 0)
		die_perror("fork");
	else if (p == 0)
		init_rng();

	return p;
}

static int rcheck(int wstatus, const char *what)
{
	if (WIFEXITED(wstatus)) {
		if (WEXITSTATUS(wstatus) == 0)
			return 0;
		fprintf(stderr, "%s exited, status=%d\n", what, WEXITSTATUS(wstatus));
		return WEXITSTATUS(wstatus);
	} else if (WIFSIGNALED(wstatus)) {
		xerror("%s killed by signal %d\n", what, WTERMSIG(wstatus));
	} else if (WIFSTOPPED(wstatus)) {
		xerror("%s stopped by signal %d\n", what, WSTOPSIG(wstatus));
	}

	return 111;
}

static void init_rng(void)
{
	int fd = open("/dev/urandom", O_RDONLY);
	unsigned int foo;

	if (fd >= 0) {
		ssize_t ret;

		/* can't fail */
		ret = read(fd, &foo, sizeof(foo));
		assert(ret == sizeof(foo));

		close(fd);
	} else {
		foo = getpid() ^ time(NULL);
	}
	srand(foo);
}

int main(int argc, char *argv[])
{
	int e1, e2, wstatus;
	pid_t s, c, ret;
	int unixfds[2];

	parse_opts(argc, argv);

	init_rng();

	e1 = socketpair(AF_UNIX, SOCK_STREAM, 0, unixfds);
	if (e1 < 0)
		die_perror("socketpair");

	s = xfork();
	if (s == 0) {
		close(unixfds[0]);
		ret = server(unixfds[1]);
		close(unixfds[1]);
		return ret;
	}

	close(unixfds[1]);

	/* wait until server bound a socket */
	e1 = read(unixfds[0], &e1, 4);
	assert(e1 == 4);

	c = xfork();
	if (c == 0)
		return client(unixfds[0]);

	close(unixfds[0]);

	ret = waitpid(s, &wstatus, 0);
	if (ret == -1)
		die_perror("waitpid");
	e1 = rcheck(wstatus, "server");
	ret = waitpid(c, &wstatus, 0);
	if (ret == -1)
		die_perror("waitpid");
	e2 = rcheck(wstatus, "client");

	return e1 ? e1 : e2;
}
