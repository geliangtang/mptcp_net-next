/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _NVME_QUIC_H
#define _NVME_QUIC_H

#include <linux/key-type.h>
#include <net/sock.h>
#include <uapi/linux/quic.h>

#define NVME_QUIC_MAX_PATH_ID	3

struct kvec;

int nvme_quic_handshake(struct socket *sock, const char *peername,
			key_serial_t keyring, key_serial_t pskid,
			unsigned int timeout);
int nvme_quic_sendmsg(struct socket *sock, struct msghdr *msg, bool new_stream,
		      u32 path_id);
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

static inline u32 nvme_quic_next_path(atomic_t *next, u32 max_path_id)
{
	return max_path_id ? (u32)atomic_fetch_inc(next) % (max_path_id + 1) : 0;
}

static inline int nvme_tcp_sendmsg_path(struct socket *sock, struct msghdr *msg,
					u32 path_id)
{
	if (nvme_is_quic(sock))
		return nvme_quic_sendmsg(sock, msg, false, path_id);
	return sock_sendmsg(sock, msg);
}

static inline int nvme_tcp_sendmsg(struct socket *sock, struct msghdr *msg)
{
	return nvme_tcp_sendmsg_path(sock, msg, 0);
}

static inline int nvme_tcp_recvmsg(struct socket *sock, struct msghdr *msg,
				   int flags)
{
	if (nvme_is_quic(sock))
		return nvme_quic_recvmsg(sock, msg, flags);
	return sock_recvmsg(sock, msg, flags);
}

#endif
