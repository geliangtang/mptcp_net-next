// SPDX-License-Identifier: GPL-2.0-or-later
/* Multipath QUIC path management (RFC 10069). */

#include <crypto/utils.h>

#include "socket.h"
#include "multipath.h"

struct quic_path *quic_mp_path(struct quic_path_group *paths, u32 path_id)
{
	return quic_path_slot(paths, quic_mp_slot(path_id));
}

bool quic_mp_ampl_blocked(struct quic_path_group *paths, u8 slot, u32 len)
{
	struct quic_path *path = quic_path_slot(paths, slot);

	if (path->validated || path->ampl_sndlen + len <= path->ampl_rcvlen * 3)
		return false;
	path->blocked = 1;
	return true;
}

bool quic_mp_is_frame(u16 type)
{
	return type == QUIC_FRAME_PATH_ACK ||
	       type == QUIC_FRAME_PATH_ACK_ECN ||
	       (type >= QUIC_FRAME_PATH_ABANDON &&
		type <= QUIC_FRAME_PATH_CIDS_BLOCKED);
}

int quic_mp_parse_cid_path(struct sock *sk, struct quic_frame *frame, u8 **p,
			   u32 *len, u32 *path_id)
{
	struct quic_path_group *paths = quic_paths(sk);
	u64 id;

	if (!paths->multipath_enabled || !quic_get_var(p, len, &id) ||
	    id > paths->local_max_path_id) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	*path_id = id;
	return 0;
}

int quic_mp_init_conn_ids(struct sock *sk, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u32 path_id;
	int err;

	if (!paths->multipath_enabled)
		return 0;

	quic_for_each_path(paths, path_id, 1) {
		err = quic_outq_transmit_new_conn_id(sk, path_id, 0, 0,
						     true, gfp);
		if (err)
			return err;
	}
	return 0;
}

/* Path 0 uses the socket's original application packet number space. */
static struct quic_pnspace *
quic_mp_init_path(struct sock *sk, u32 path_id, gfp_t gfp)
{
	struct quic_mp_paths *mp = quic_path_mp(quic_paths(sk));
	struct quic_cong *base = quic_cong(sk, 0);
	struct quic_pnspace *space;
	struct quic_cong *cong;

	space = quic_pnspace(sk, QUIC_CRYPTO_APP, path_id);
	if (!path_id || space)
		return space;

	space = kzalloc_obj(*space, gfp);
	if (!space)
		return ERR_PTR(-ENOMEM);
	if (quic_pnspace_init(space, gfp)) {
		kfree(space);
		return ERR_PTR(-ENOMEM);
	}
	space->path_id = path_id;
	mp->space[path_id - 1] = space;

	cong = kzalloc_obj(*cong, gfp);
	if (!cong) {
		quic_pnspace_free(space);
		kfree(space);
		mp->space[path_id - 1] = NULL;
		return ERR_PTR(-ENOMEM);
	}
	quic_cong_init(cong);
	quic_cong_set_algo(cong, base->algo);
	quic_cong_set_srtt(cong, base->initial_srtt);
	cong->max_ack_delay = base->max_ack_delay;
	quic_cong_set_mss(cong, quic_packet(sk)->mss);
	mp->cong[path_id - 1] = cong;
	return space;
}

struct quic_pnspace *quic_mp_recv_path(struct sock *sk, struct quic_skb_cb *cb,
				       gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u32 path_id = cb->path_id;
	struct quic_pnspace *space;

	if (path_id && (!paths->multipath_enabled ||
			path_id > paths->local_max_path_id)) {
		cb->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return ERR_PTR(-EINVAL);
	}
	if (path_id && quic_mp_path(paths, path_id)->abandoned &&
	    !quic_mp_path(paths, path_id)->expires)
		return ERR_PTR(-EINVAL);
	space = quic_mp_init_path(sk, path_id, gfp);
	if (IS_ERR(space)) {
		cb->errcode = QUIC_TRANSPORT_ERROR_INTERNAL;
		return space;
	}
	quic_packet(sk)->path_id = path_id;
	return space;
}

void quic_mp_free(struct sock *sk)
{
	struct quic_mp_paths *mp = quic_path_mp(quic_paths(sk));
	struct quic_pnspace *space;
	u8 i;

	if (!mp)
		return;
	for (i = 0; i < ARRAY_SIZE(mp->space); i++) {
		kfree(mp->cong[i]);
		space = mp->space[i];
		if (!space)
			continue;
		quic_pnspace_free(space);
		kfree(space);
	}
}

int quic_mp_select_path(struct sock *sk, struct quic_stream_info *info)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_path *path;
	u32 path_id;

	if (!(info->stream_flags & MSG_QUIC_STREAM_PATH))
		info->path_id = quic_mp_path_id(quic_mp_ack_path(sk, 0));
	path_id = info->path_id;
	if (!path_id)
		return paths->path[0].abandoned ? -ENETUNREACH : 0;
	if (!quic_is_established(sk) || !quic_mp_path_allowed(paths, path_id))
		return -EINVAL;

	path = quic_mp_path(paths, path_id);
	if (!path->used || path->abandoned)
		return -EINVAL;
	return path->validated ? 0 : -EAGAIN;
}

static u64 quic_mp_probe_deadline(struct sock *sk)
{
	return quic_ktime_get_us() + max_t(u32, quic_cong(sk, 0)->pto * 2,
					   QUIC_MIN_PATH_TIMEOUT);
}

u64 quic_mp_probe_timeout(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	u64 expires = paths->cid_retry;
	u64 now, deadline;
	u32 i;

	quic_for_each_path(paths, i, 1) {
		deadline = quic_mp_path(paths, i)->expires;
		if (deadline && (!expires || deadline < expires))
			expires = deadline;
	}
	if (!expires)
		return 0;
	now = quic_ktime_get_us();
	return expires > now ? expires - now : 1;
}

/* Both endpoints must verify reachability before sending on a new path. */
static int quic_mp_probe_path(struct sock *sk, u8 slot, bool cork, gfp_t gfp)
{
	struct quic_path *path = quic_path_slot(quic_paths(sk), slot);
	int err;

	get_random_bytes(path->entropy, sizeof(path->entropy));
	err = quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_CHALLENGE,
				       path->entropy, slot, cork, gfp);
	if (err && !quic_is_serv(sk))
		return err;

	path->used = 1;
	path->validation_probes = !err;
	path->expires = quic_mp_probe_deadline(sk);
	quic_timer_reset_path(sk);
	return 0;
}

void quic_mp_recv_challenge(struct sock *sk, u8 slot, gfp_t gfp)
{
	struct quic_path *path = quic_path_slot(quic_paths(sk), slot);

	/* Failure to queue a reverse probe must not suppress PATH_RESPONSE. */
	if (quic_is_serv(sk) && !path->used && !path->abandoned)
		quic_mp_probe_path(sk, slot, true, gfp);
}

void quic_mp_recv_response(struct sock *sk, u8 slot, const u8 *entropy)
{
	struct quic_path *path = quic_path_slot(quic_paths(sk), slot);

	if (path->used && !path->abandoned &&
	    !crypto_memneq(path->entropy, entropy, QUIC_PATH_ENTROPY_LEN)) {
		path->expires = 0;
		path->validated = 1;
		path->blocked = 0;
	}
}

static bool quic_mp_has_conn_ids(struct sock *sk, u32 path_id)
{
	return quic_conn_id_active(quic_source(sk), path_id) &&
	       quic_conn_id_active(quic_dest(sk), path_id);
}

void quic_mp_update_addrs(struct sock *sk, struct sk_buff *skb)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_packet *packet = quic_packet(sk);
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);
	struct quic_path *path;

	path = quic_mp_path(paths, packet->path_id);
	cb->path = quic_mp_slot(packet->path_id);
	if (!path->saddr.v4.sin_port)
		quic_path_set_saddr(paths, cb->path, &packet->daddr);
	if (!path->daddr.v4.sin_port)
		quic_path_set_daddr(paths, cb->path, &packet->saddr);
	if (quic_is_serv(sk) && !path->validated) {
		path->ampl_rcvlen += skb->len;
		if (path->blocked) {
			path->blocked = 0;
			quic_outq_update_loss_timer(sk);
		}
	}
}

int quic_mp_prepare_path(struct sock *sk, u32 path_id)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (path_id && !quic_mp_path_allowed(paths, path_id))
		return -EAGAIN;
	if (quic_mp_path(paths, path_id)->abandoned)
		return -EHOSTUNREACH;
	if (path_id && !quic_mp_has_conn_ids(sk, path_id))
		return -EAGAIN;
	return PTR_ERR_OR_ZERO(quic_mp_init_path(sk, path_id, GFP_ATOMIC));
}

static bool quic_mp_path_usable(struct sock *sk, u32 path_id)
{
	struct quic_path *path = quic_mp_path(quic_paths(sk), path_id);

	if (path->abandoned || !quic_mp_has_conn_ids(sk, path_id))
		return false;
	return !path_id || (path->used && path->validated);
}

u8 quic_mp_ack_path(struct sock *sk, u8 preferred_slot)
{
	u32 path_id = quic_mp_path_id(preferred_slot);
	u8 i;

	if (!quic_mp_path(quic_paths(sk), path_id)->abandoned &&
	    (!path_id || quic_mp_has_conn_ids(sk, path_id)))
		return preferred_slot;
	quic_for_each_path(quic_paths(sk), i, 0) {
		if (i == path_id)
			continue;
		if (quic_mp_path_usable(sk, i))
			return quic_mp_slot(i);
	}
	return preferred_slot;
}

static int quic_mp_request_cid(struct sock *sk, u32 path_id, gfp_t gfp)
{
	u64 blocked[2] = { path_id };

	blocked[1] = quic_conn_id_next_number(quic_dest(sk), path_id);
	return quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_CIDS_BLOCKED,
					blocked, 0, false, gfp);
}

static int quic_mp_open_path(struct sock *sk, struct quic_path_info *info)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 slot = quic_mp_slot(info->path_id);
	union quic_addr local, remote;
	u32 path_id = info->path_id;
	struct quic_path *path;
	int err;

	path = quic_path_slot(paths, slot);
	if (quic_is_serv(sk) || !path_id || path->used || path->abandoned)
		return -EINVAL;

	if (!quic_mp_has_conn_ids(sk, path_id)) {
		quic_mp_request_cid(sk, path_id, GFP_KERNEL);
		return -EAGAIN;
	}

	err = quic_get_user_addr(sk, &local,
				 (struct sockaddr *)&info->local_addr,
				 sizeof(info->local_addr), true, false);
	if (err)
		return err;
	err = quic_get_user_addr(sk, &remote,
				 (struct sockaddr *)&info->remote_addr,
				 sizeof(info->remote_addr), false, false);
	if (err)
		return err;
	if (!remote.v4.sin_port || local.sa.sa_family != remote.sa.sa_family)
		return -EINVAL;
	if (paths->disable_saddr_alt &&
	    quic_cmp_sk_addr(sk, quic_path_daddr(paths, 0), &remote))
		return -EINVAL;

	quic_path_set_saddr(paths, slot, &local);
	quic_path_set_daddr(paths, slot, &remote);
	err = quic_path_bind(sk, paths, slot);
	if (err)
		goto unbind;
	err = quic_packet_config(sk, QUIC_CRYPTO_APP, slot);
	if (err)
		goto unbind;
	err = quic_mp_probe_path(sk, slot, false, GFP_KERNEL);
	if (!err)
		return 0;
unbind:
	quic_path_unbind(sk, paths, slot);
	return err;
}

static void quic_mp_retire_path(struct sock *sk, u32 path_id)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 slot = quic_mp_slot(path_id);
	struct quic_path *path;

	path = quic_path_slot(paths, slot);
	path->abandoned = 1;
	paths->pending_cids &= ~BIT(path_id);
	if (!path_id) {
		quic_timer_stop(sk, QUIC_TIMER_PMTU);
		quic_path_unbind(sk, paths, 1);
	} else {
		/* Drain reordered packets for three PTOs (RFC 10069, 3.4). */
		path->expires = quic_ktime_get_us() +
				3ULL * quic_cong(sk, path_id)->pto;
	}
	quic_outq_path_reroute(sk, slot);
	quic_conn_id_abandon(quic_dest(sk), path_id);
	quic_outq_sync_window(sk);
	if (quic_is_established(sk)) {
		quic_outq_update_loss_timer(sk);
		quic_timer_reset_path(sk);
	}
}

static void quic_mp_supply_cids(struct sock *sk, u32 id, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (quic_mp_path(paths, id)->abandoned || id > paths->max_path_id)
		return;
	if (!quic_outq_transmit_new_conn_id(sk, id, 0, 0, true, gfp)) {
		paths->pending_cids &= ~BIT(id);
		return;
	}
	paths->pending_cids |= BIT(id);
	if (!paths->cid_retry) {
		paths->cid_retry = quic_mp_probe_deadline(sk);
		quic_timer_reset_path(sk);
	}
}

/* Reply on another path if the peer sent PATH_ABANDON on the path
 * being abandoned. Prefer path 0 unless it is the one being retired.
 */
static int quic_mp_reply_slot(struct sock *sk, u32 path_id, u8 slot)
{
	struct quic_path_group *paths = quic_paths(sk);
	u32 i;

	if (quic_mp_path_id(slot) != path_id &&
	    quic_mp_path_usable(sk, quic_mp_path_id(slot)))
		return slot;

	quic_for_each_path(paths, i, 0)
		if (i != path_id && quic_mp_path_usable(sk, i))
			return quic_mp_slot(i);
	return -EHOSTUNREACH;
}

static int quic_mp_abandon_path(struct sock *sk, u32 path_id, u64 error,
				gfp_t gfp)
{
	u64 args[2] = { path_id, error };
	int slot, err;

	if (quic_mp_path(quic_paths(sk), path_id)->abandoned)
		return -EALREADY;
	slot = quic_mp_reply_slot(sk, path_id, 0);
	if (slot < 0)
		return -EINVAL;

	err = quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_ABANDON, args, slot,
				       true, gfp);
	if (err)
		return err;
	quic_mp_retire_path(sk, path_id);
	quic_outq_transmit(sk, gfp);
	return 0;
}

bool quic_mp_retransmit_probe(struct sock *sk, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u64 now = quic_ktime_get_us();
	struct quic_path *path;
	bool pending = false;
	int err;
	u32 i;

	if (paths->cid_retry && now >= paths->cid_retry) {
		paths->cid_retry = 0;
		quic_for_each_path(paths, i, 0)
			if (paths->pending_cids & BIT(i))
				quic_mp_supply_cids(sk, i, gfp);
		quic_outq_transmit(sk, gfp);
	}

	quic_for_each_path(paths, i, 1) {
		u8 slot = quic_mp_slot(i);

		path = quic_mp_path(paths, i);
		if (!path->expires || path->expires > now)
			continue;
		if (path->abandoned) {
			path->expires = 0;
			quic_conn_id_abandon(quic_source(sk), i);
			quic_path_unbind(sk, paths, slot);
			continue;
		}

		/* Retry allocation failures without consuming a probe. */
		path->expires = quic_mp_probe_deadline(sk);
		pending = true;
		/* A peer's PATH_CHALLENGE may precede its first CID. Keep
		 * PATH_RESPONSE on this path and signal the blockage once.
		 */
		if (!quic_conn_id_active(quic_dest(sk), i)) {
			u64 error = QUIC_MP_NO_CID_AVAILABLE_FOR_PATH;

			if (path->cid_waits >= QUIC_MP_MAX_PATH_PROBES) {
				err = quic_mp_abandon_path(sk, i, error, gfp);
				if (err == -EINVAL)
					goto no_viable;
			} else if (path->cid_waits ||
				   !quic_mp_request_cid(sk, i, gfp))
				path->cid_waits++;
			continue;
		}
		path->cid_waits = 0;
		if (path->validation_probes >= QUIC_MP_MAX_PATH_PROBES) {
			u64 error = QUIC_MP_PATH_UNSTABLE_OR_POOR;

			err = quic_mp_abandon_path(sk, i, error, gfp);
			if (err == -EINVAL)
				goto no_viable;
			continue;
		}
		if (quic_outq_control_find(sk, QUIC_FRAME_PATH_CHALLENGE,
					   slot)) {
			quic_outq_transmit(sk, gfp);
			continue;
		}
		if (!quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_CHALLENGE,
					      path->entropy, slot, false, gfp))
			path->validation_probes++;
	}
	return pending;
no_viable:
	quic_outq_transmit_close(sk, 0, QUIC_TRANSPORT_ERROR_NO_VIABLE_PATH,
				 gfp);
	quic_mp_retire_path(sk, i);
	path->expires = 0;
	return pending;
}

static int quic_mp_set_status(struct sock *sk, u32 path_id, bool backup)
{
	struct quic_path *path = quic_mp_path(quic_paths(sk), path_id);
	u64 args[2] = { path_id };
	u16 type;
	int err;

	if (path->status_seq >= QUIC_VARINT_8BYTE_MAX)
		return -EOVERFLOW;

	args[1] = path->status_seq++;
	type = backup ? QUIC_FRAME_PATH_STATUS_BACKUP :
			QUIC_FRAME_PATH_STATUS_AVAILABLE;
	err = quic_outq_transmit_frame(sk, type, args, 0, false, GFP_KERNEL);
	if (!err)
		path->backup = backup;
	return err;
}

static void quic_mp_recv_abandon(struct sock *sk, u32 path_id, u64 error,
				 u8 slot, gfp_t gfp)
{
	u64 args[2] = { path_id, error };
	int reply;

	if (quic_mp_path(quic_paths(sk), path_id)->abandoned)
		return;

	reply = quic_mp_reply_slot(sk, path_id, slot);
	if (reply < 0)
		quic_outq_transmit_close(sk, 0,
					 QUIC_TRANSPORT_ERROR_NO_VIABLE_PATH,
					 gfp);
	else
		quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_ABANDON, args,
					 reply, true, gfp);
	quic_mp_retire_path(sk, path_id);
}

static void quic_mp_recv_status(struct sock *sk, u32 path_id, u64 seq,
				bool backup)
{
	struct quic_path *path = quic_mp_path(quic_paths(sk), path_id);

	if (path->peer_status_seen && seq <= path->peer_status_seq)
		return;

	path->peer_status_seq = seq;
	path->peer_status_seen = 1;
	path->peer_backup = backup;
}

static int quic_mp_update_max_path_id(struct sock *sk, u64 limit, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u32 max_path_id = paths->max_path_id;
	u32 i;

	if (limit > U32_MAX || limit < paths->remote_initial_max_path_id)
		return -EINVAL;
	if (limit > paths->remote_max_path_id) {
		paths->remote_max_path_id = limit;
		paths->max_path_id = min(paths->local_max_path_id,
					 paths->remote_max_path_id);
	}
	for (i = max_path_id + 1; i <= paths->max_path_id; i++)
		quic_mp_supply_cids(sk, i, gfp);
	return 0;
}

static int quic_mp_process_frame(struct sock *sk, u16 type, u8 slot, u64 first,
				 u64 second, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (type == QUIC_FRAME_MAX_PATH_ID)
		return quic_mp_update_max_path_id(sk, first, gfp);
	if (first > paths->local_max_path_id)
		return -EINVAL;

	switch (type) {
	case QUIC_FRAME_PATHS_BLOCKED:
		break;
	case QUIC_FRAME_PATH_CIDS_BLOCKED:
		if (second > quic_conn_id_next_number(quic_source(sk), first))
			return -EINVAL;
		quic_mp_supply_cids(sk, first, gfp);
		break;
	case QUIC_FRAME_PATH_STATUS_BACKUP:
	case QUIC_FRAME_PATH_STATUS_AVAILABLE:
		quic_mp_recv_status(sk, first, second,
				    type == QUIC_FRAME_PATH_STATUS_BACKUP);
		break;
	case QUIC_FRAME_PATH_ABANDON:
		quic_mp_recv_abandon(sk, first, second, slot, gfp);
		break;
	default:
		return -EINVAL;
	}
	return 0;
}

/* Encode and parse the integer-only RFC 10069 path control frames. */
static bool quic_mp_frame_pair(u16 type)
{
	return type == QUIC_FRAME_PATH_ABANDON ||
	       type == QUIC_FRAME_PATH_STATUS_BACKUP ||
	       type == QUIC_FRAME_PATH_STATUS_AVAILABLE ||
	       type == QUIC_FRAME_PATH_CIDS_BLOCKED;
}

struct quic_frame *quic_mp_frame_create(struct sock *sk, void *data, u16 type,
					gfp_t gfp)
{
	u8 buf[QUIC_FRAME_BUF_SMALL], *p;
	struct quic_frame *frame;
	u64 *values = data;

	if (!values)
		return ERR_PTR(-EINVAL);
	p = quic_put_var(buf, type);
	p = quic_put_var(p, values[0]);
	if (quic_mp_frame_pair(type))
		p = quic_put_var(p, values[1]);
	frame = quic_frame_alloc(p - buf, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, p - buf);
	if (type == QUIC_FRAME_PATH_CIDS_BLOCKED)
		frame->path_id = values[0];
	return frame;
}

int quic_mp_frame_process(struct sock *sk, struct quic_frame *frame, u16 type,
			  gfp_t gfp)
{
	u64 first, second = 0;
	u32 len = frame->len;
	u8 *p = frame->data;

	if (!quic_get_var(&p, &len, &first) ||
	    (quic_mp_frame_pair(type) && !quic_get_var(&p, &len, &second)))
		return -EINVAL;

	if (quic_mp_process_frame(sk, type, frame->path, first, second, gfp)) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	return frame->len - len;
}

void quic_mp_frame_ack(struct sock *sk, struct quic_frame *frame, gfp_t gfp)
{
}

int quic_mp_set_path(struct sock *sk, struct quic_path_info *info, u32 len)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (len < sizeof(*info) || !quic_is_established(sk) ||
	    !quic_mp_path_allowed(paths, info->path_id))
		return -EINVAL;

	switch (info->operation) {
	case QUIC_PATH_OPEN:
		return quic_mp_open_path(sk, info);
	case QUIC_PATH_ABANDON:
		return quic_mp_abandon_path(sk, info->path_id,
					    QUIC_MP_APPLICATION_ABANDON_PATH,
					    GFP_KERNEL);
	case QUIC_PATH_BACKUP:
	case QUIC_PATH_AVAILABLE:
		return quic_mp_set_status(sk, info->path_id,
					  info->operation == QUIC_PATH_BACKUP);
	default:
		return -EINVAL;
	}
}

int quic_mp_get_path(struct sock *sk, u32 len, sockptr_t optval,
		     sockptr_t optlen)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_path_status status = {};
	struct quic_path *path;

	if (len < sizeof(status.path_id))
		return -EINVAL;
	len = min_t(u32, len, sizeof(status));
	if (copy_from_sockptr(&status.path_id, optval, sizeof(status.path_id)))
		return -EFAULT;
	if (status.path_id && !quic_mp_path_allowed(paths, status.path_id))
		return -EINVAL;

	path = quic_mp_path(paths, status.path_id);
	status.used = !status.path_id || path->used;
	status.validated = status.path_id ? path->validated : paths->validated;
	status.abandoned = path->abandoned;
	status.backup = path->backup;
	status.peer_backup = path->peer_backup;

	if (copy_to_sockptr(optlen, &len, sizeof(len)) ||
	    copy_to_sockptr(optval, &status, len))
		return -EFAULT;
	return 0;
}

EXPORT_SYMBOL_GPL(quic_mp_init_conn_ids);
EXPORT_SYMBOL_GPL(quic_mp_path);
EXPORT_SYMBOL_GPL(quic_mp_prepare_path);
EXPORT_SYMBOL_GPL(quic_mp_recv_path);
EXPORT_SYMBOL_GPL(quic_mp_recv_response);
EXPORT_SYMBOL_GPL(quic_mp_retransmit_probe);
EXPORT_SYMBOL_GPL(quic_mp_update_addrs);
EXPORT_SYMBOL_GPL(quic_mp_ampl_blocked);
