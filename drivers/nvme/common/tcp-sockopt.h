/* SPDX-License-Identifier: GPL-2.0 */
/*
 * NVMe TCP socket option helpers
 *
 * Shared between NVMe host and NVMe target TCP drivers.
 */
#ifndef NVME_TCP_SOCKOPT_H
#define NVME_TCP_SOCKOPT_H

#include <linux/net.h>

static inline void nvme_tcp_sock_no_linger(struct sock *sk)
{
	struct linger ling = { .l_onoff = 1, .l_linger = 0 };
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_SOCKET, SO_LINGER,
				 KERNEL_SOCKPTR(&ling), sizeof(ling));
	if (ret)
		pr_warn("failed to set SO_LINGER: %d\n", ret);
}

static inline void nvme_tcp_sock_set_priority(struct sock *sk, u32 priority)
{
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_SOCKET, SO_PRIORITY,
				 KERNEL_SOCKPTR(&priority), sizeof(priority));
	if (ret)
		pr_warn("failed to set SO_PRIORITY: %d\n", ret);
}

static inline void nvme_tcp_sock_set_reuseaddr(struct sock *sk)
{
	int val = SK_CAN_REUSE;
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_SOCKET,
				 SO_REUSEADDR, KERNEL_SOCKPTR(&val),
				 sizeof(val));
	if (ret)
		pr_warn("failed to set SO_REUSEADDR: %d\n", ret);
}

static inline void nvme_tcp_sock_set_nodelay(struct sock *sk)
{
	int val = 1;
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_TCP, TCP_NODELAY,
				 KERNEL_SOCKPTR(&val), sizeof(val));
	if (ret)
		pr_warn("failed to set TCP_NODELAY: %d\n", ret);
}

static inline void nvme_tcp_sock_set_zerocopy(struct sock *sk)
{
	int val = 1;
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_SOCKET, SO_ZEROCOPY,
				 KERNEL_SOCKPTR(&val), sizeof(val));
	if (ret)
		pr_warn("failed to set SO_ZEROCOPY: %d\n", ret);
}

static inline void nvme_tcp_sock_set_tos(struct sock *sk, int tos)
{
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_IP, IP_TOS,
				 KERNEL_SOCKPTR(&tos), sizeof(tos));
	if (ret)
		pr_warn("failed to set IP_TOS: %d\n", ret);
}

static inline void nvme_tcp_sock_set_tclass(struct sock *sk, int tclass)
{
#if IS_ENABLED(CONFIG_IPV6)
	int ret;

	if (sk->sk_family != AF_INET6)
		return;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_IPV6,
				 IPV6_TCLASS, KERNEL_SOCKPTR(&tclass),
				 sizeof(tclass));
	if (ret)
		pr_warn("failed to set IPV6_TCLASS: %d\n", ret);
#endif
}

static inline void nvme_tcp_sock_set_syncnt(struct sock *sk, int val)
{
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_TCP, TCP_SYNCNT,
				 KERNEL_SOCKPTR(&val), sizeof(val));
	if (ret)
		pr_warn("failed to set TCP_SYNCNT: %d\n", ret);
}

static inline void nvme_tcp_sock_set_bindtodevice(struct sock *sk, const char *iface)
{
	int ret;

	ret = do_sock_setsockopt(sk->sk_socket, true, SOL_SOCKET,
				 SO_BINDTODEVICE,
				 KERNEL_SOCKPTR((void *)iface),
				 strlen(iface));
	if (ret)
		pr_warn("failed to set SO_BINDTODEVICE (%s): %d\n", iface, ret);
}

#endif /* NVME_TCP_SOCKOPT_H */
