/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Multipath QUIC path management (RFC 10069). */

#define QUIC_MP_MAX_PATH_PROBES	8

/* PATH_ABANDON error codes (RFC 10069, Section 4.2.1). */
#define QUIC_MP_APPLICATION_ABANDON_PATH	0x3e
#define QUIC_MP_PATH_UNSTABLE_OR_POOR		0x3e76
#define QUIC_MP_NO_CID_AVAILABLE_FOR_PATH	0x3e77

#define quic_for_each_path(__paths, __id, __start)	\
	for (__id = __start; __id <= (__paths)->max_path_id; __id++)

struct quic_frame;
struct quic_path_group;

/* The local limit caps the negotiated path ID before it is used as an
 * array index. Check wire values before narrowing them to u32.
 */
static inline bool quic_mp_path_allowed(const struct quic_path_group *paths,
					u64 path_id)
{
	return paths->multipath_enabled && path_id <= paths->max_path_id;
}

static inline void quic_mp_cid_sent(struct quic_conn_id_set *ids, u32 path_id,
				    struct sk_buff *skb)
{
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);
	u32 off = sizeof(struct quichdr);
	struct quic_common_conn_id *cid;

	if (!path_id || cb->level || !ids->path_active)
		return;

	/* Asynchronous encryption may complete after DCID retirement. */
	cid = ids->path_active[path_id];
	if (cid && !cid->used && cb->number_offset == off + cid->id.len &&
	    !memcmp(skb->data + off, cid->id.data, cid->id.len))
		cid->used = true;
}

struct quic_path *quic_mp_path(struct quic_path_group *paths, u32 path_id);

static inline bool quic_mp_cid_allowed(struct sock *sk, u32 id)
{
	struct quic_path_group *paths = quic_paths(sk);

	return (!id || quic_mp_path_allowed(paths, id)) &&
	       !quic_mp_path(paths, id)->abandoned;
}

bool quic_mp_ampl_blocked(struct quic_path_group *paths, u8 slot, u32 len);
bool quic_mp_is_frame(u16 type);

int quic_mp_parse_cid_path(struct sock *sk, struct quic_frame *frame, u8 **p,
			   u32 *len, u32 *path_id);

u8 quic_mp_ack_path(struct sock *sk, u8 preferred_slot);
u64 quic_mp_probe_timeout(struct sock *sk);
struct quic_frame *quic_mp_frame_create(struct sock *sk, void *data, u16 type,
					gfp_t gfp);
int quic_mp_frame_process(struct sock *sk, struct quic_frame *frame, u16 type,
			  gfp_t gfp);
void quic_mp_frame_ack(struct sock *sk, struct quic_frame *frame, gfp_t gfp);

int quic_mp_init_conn_ids(struct sock *sk, gfp_t gfp);
struct quic_pnspace *quic_mp_recv_path(struct sock *sk, struct quic_skb_cb *cb,
				       gfp_t gfp);
void quic_mp_update_addrs(struct sock *sk, struct sk_buff *skb);
int quic_mp_prepare_path(struct sock *sk, u32 path_id);
void quic_mp_free(struct sock *sk);

int quic_mp_select_path(struct sock *sk, struct quic_stream_info *info);
void quic_mp_recv_challenge(struct sock *sk, u8 slot, gfp_t gfp);
void quic_mp_recv_response(struct sock *sk, u8 slot, const u8 *entropy);
bool quic_mp_retransmit_probe(struct sock *sk, gfp_t gfp);
int quic_mp_set_path(struct sock *sk, struct quic_path_info *info, u32 len);
int quic_mp_get_path(struct sock *sk, u32 len, sockptr_t optval,
		     sockptr_t optlen);
