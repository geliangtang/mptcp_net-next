// SPDX-License-Identifier: GPL-2.0-only
/*
 * Each queue carries NVMe/TCP PDUs on client-initiated bidirectional
 * stream 0 of a separate QUIC connection.
 */
#include <linux/completion.h>
#include <linux/module.h>
#include <linux/key.h>
#include <linux/sched/signal.h>
#include <linux/quic.h>
#include <net/handshake.h>

#include "quic.h"

struct nvme_quic_handshake {
	struct completion done;
	int status;
};

static void nvme_quic_handshake_done(void *data, int status,
				     key_serial_t peerid)
{
	struct nvme_quic_handshake *hs = data;

	hs->status = status;
	complete(&hs->done);
}

int nvme_quic_handshake(struct socket *sock, const char *peername,
			key_serial_t keyring, key_serial_t pskid,
			unsigned int timeout)
{
	static const char alpn[] = "nvme-quic";
	struct nvme_quic_handshake hs;
	struct tls_handshake_args args = {
		.ta_sock = sock,
		.ta_peername = peername,
		.ta_keyring = keyring,
		.ta_timeout_ms = timeout * MSEC_PER_SEC,
		.ta_done = nvme_quic_handshake_done,
		.ta_data = &hs,
	};
	unsigned long to = (unsigned long)timeout * HZ;
	long waited;
	int ret;

	ret = quic_do_setsockopt(sock->sk, QUIC_SOCKOPT_ALPN,
				 KERNEL_SOCKPTR((void *)alpn),
				 sizeof(alpn) - 1);
	if (ret)
		return ret;

	init_completion(&hs.done);
	if (peername) {
		if (pskid) {
			args.ta_my_peerids[0] = pskid;
			args.ta_num_peerids = 1;
			ret = tls_client_hello_psk(&args, GFP_KERNEL);
		} else {
			ret = tls_client_hello_x509(&args, GFP_KERNEL);
		}
	} else {
		if (pskid)
			ret = tls_server_hello_psk(&args, GFP_KERNEL);
		else
			ret = tls_server_hello_x509(&args, GFP_KERNEL);
	}
	if (ret)
		return ret;

	waited = wait_for_completion_interruptible_timeout(&hs.done, to);
	if (waited <= 0) {
		if (!tls_handshake_cancel(sock->sk))
			wait_for_completion(&hs.done);
		return waited ? waited : -ETIMEDOUT;
	}
	return hs.status;
}
EXPORT_SYMBOL_GPL(nvme_quic_handshake);

struct nvme_quic_cmsg {
	struct cmsghdr hdr;
	struct quic_stream_info stream __packed;
};

int nvme_quic_sendmsg(struct socket *sock, struct msghdr *msg, bool new_stream,
		      u32 path_id)
{
	struct nvme_quic_cmsg cmsg = {
		.hdr = {
			.cmsg_level = SOL_QUIC,
			.cmsg_type = QUIC_STREAM_INFO,
			.cmsg_len = CMSG_LEN(sizeof(cmsg.stream)),
		},
		.stream.stream_flags = (new_stream ? MSG_QUIC_STREAM_NEW : 0) |
				       (path_id ? MSG_QUIC_STREAM_PATH : 0),
		.stream.path_id = path_id,
	};
	struct msghdr out = {
		.msg_iter = msg->msg_iter,
		.msg_control = &cmsg.hdr,
		.msg_controllen = CMSG_SPACE(sizeof(cmsg.stream)),
		.msg_flags = (msg->msg_flags & MSG_DONTWAIT) | MSG_NOSIGNAL,
	};
	int ret;

	ret = sock_sendmsg(sock, &out);
	/* An additional path may still be validating or no longer available.
	 * Retry once on the initial path only if no data was accepted.
	 */
	if (path_id && (ret == -EAGAIN || ret == -EINVAL) &&
	    msg_data_left(&out) == msg_data_left(msg)) {
		out.msg_iter = msg->msg_iter;
		cmsg.stream.path_id = 0;
		ret = sock_sendmsg(sock, &out);
	}
	msg->msg_iter = out.msg_iter;
	/* A stream flow-control update will invoke sk_write_space. */
	return ret == -ENOSPC ? -EAGAIN : ret;
}
EXPORT_SYMBOL_GPL(nvme_quic_sendmsg);

int nvme_quic_send_ic(struct socket *sock, struct kvec *iov, bool new_stream)
{
	struct msghdr msg = {};
	int ret;

	iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, iov, 1, iov->iov_len);
	while (msg_data_left(&msg)) {
		ret = nvme_quic_sendmsg(sock, &msg, new_stream, 0);
		if (ret <= 0)
			return ret ?: -EPIPE;
		new_stream = false;
	}
	return iov->iov_len;
}
EXPORT_SYMBOL_GPL(nvme_quic_send_ic);

int nvme_quic_recvmsg(struct socket *sock, struct msghdr *msg, int flags)
{
	struct nvme_quic_cmsg cmsg = {};
	struct msghdr in = {
		.msg_iter = msg->msg_iter,
		.msg_control = &cmsg.hdr,
		.msg_controllen = CMSG_SPACE(sizeof(cmsg.stream)),
	};
	int ret;

	ret = sock_recvmsg(sock, &in, flags);
	if (ret <= 0)
		return ret ?: -ENOTCONN;
	if (in.msg_flags & (MSG_QUIC_DATAGRAM | MSG_QUIC_NOTIFICATION |
			    MSG_CTRUNC) ||
	    cmsg.hdr.cmsg_level != SOL_QUIC ||
	    cmsg.hdr.cmsg_type != QUIC_STREAM_INFO ||
	    cmsg.hdr.cmsg_len != CMSG_LEN(sizeof(cmsg.stream)) ||
	    cmsg.stream.stream_id ||
	    cmsg.stream.stream_flags & MSG_QUIC_STREAM_FIN)
		return -EPROTO;
	msg->msg_iter = in.msg_iter;
	return ret;
}
EXPORT_SYMBOL_GPL(nvme_quic_recvmsg);

void nvme_quic_setup_sock(struct sock *sk, void *data,
			  void (*data_ready)(struct sock *),
			  void (*state_change)(struct sock *),
			  void (*write_space)(struct sock *))
{
	write_lock_bh(&sk->sk_callback_lock);
	sk->sk_user_data = data;
	sk->sk_data_ready = data_ready;
	sk->sk_state_change = state_change;
	sk->sk_write_space = write_space;
	write_unlock_bh(&sk->sk_callback_lock);
}
EXPORT_SYMBOL_GPL(nvme_quic_setup_sock);

void nvme_quic_restore_sock(struct sock *sk, void *data,
			    void (*data_ready)(struct sock *),
			    void (*state_change)(struct sock *),
			    void (*write_space)(struct sock *))
{
	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_user_data == data) {
		sk->sk_user_data = NULL;
		sk->sk_data_ready = data_ready;
		sk->sk_state_change = state_change;
		sk->sk_write_space = write_space;
	}
	write_unlock_bh(&sk->sk_callback_lock);
}
EXPORT_SYMBOL_GPL(nvme_quic_restore_sock);

MODULE_DESCRIPTION("NVMe over QUIC stream and handshake helpers");
MODULE_LICENSE("GPL");
