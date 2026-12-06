/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _NVME_QUIC_H
#define _NVME_QUIC_H

#include <net/sock.h>
#include <uapi/linux/quic.h>

struct kvec;

int nvme_quic_handshake(struct socket *sock, const char *peername,
			unsigned int timeout);
int nvme_quic_sendmsg(struct socket *sock, struct msghdr *msg, bool new_stream);
int nvme_quic_send_ic(struct socket *sock, struct kvec *iov, bool new_stream);
int nvme_quic_recvmsg(struct socket *sock, struct msghdr *msg, int flags);
void nvme_quic_setup_sock(struct sock *sk, void *data,
			  void (*data_ready)(struct sock *),
			  void (*state_change)(struct sock *),
			  void (*write_space)(struct sock *));
void nvme_quic_restore_sock(struct sock *sk, void *data,
			    void (*data_ready)(struct sock *),
			    void (*state_change)(struct sock *),
			    void (*write_space)(struct sock *));

static inline bool nvme_is_quic(struct socket *sock)
{
	return IS_REACHABLE(CONFIG_NVME_QUIC_COMMON) &&
	       sock->sk->sk_protocol == IPPROTO_QUIC;
}

static inline int nvme_tcp_sendmsg(struct socket *sock, struct msghdr *msg)
{
	if (nvme_is_quic(sock))
		return nvme_quic_sendmsg(sock, msg, false);
	return sock_sendmsg(sock, msg);
}

static inline int nvme_tcp_recvmsg(struct socket *sock, struct msghdr *msg,
				   int flags)
{
	if (nvme_is_quic(sock))
		return nvme_quic_recvmsg(sock, msg, flags);
	return sock_recvmsg(sock, msg, flags);
}

#endif
