/* SPDX-License-Identifier: GPL-2.0-or-later */
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#define QUIC_CONN_ID_LIMIT	8
#define QUIC_CONN_ID_DEF	7
#define QUIC_CONN_ID_LEAST	2

#define QUIC_CONN_ID_TOKEN_LEN	16

/* Common fields shared by both source and destination Connection IDs */
struct quic_common_conn_id {
	struct quic_conn_id id; /* Connection ID value and its length */
	struct list_head list;  /* List node for connection ID management */
	u32 number;  /* Sequence number assigned to this Connection ID */
	u32 path_id; /* Path associated with this Connection ID */
	bool hashed; /* true if stored in source_conn_id hash table */
	bool dead;   /* true if the Connection ID has been retired */
	bool used;   /* DCID used to send on an additional path */
};

struct quic_source_conn_id {
	struct quic_common_conn_id common;
	struct hlist_nulls_node node; /* Hash table node for fast lookup */
	struct rcu_head rcu; /* RCU header for deferred destruction */
	struct sock *sk;     /* Socket associated with this Connection ID */
};

struct quic_dest_conn_id {
	struct quic_common_conn_id common;
	/* Stateless reset token in rfc9000#section-10.3 */
	u8 token[QUIC_CONN_ID_TOKEN_LEN];
};

struct quic_conn_id_set {
	/* Connection ID in use on the current path */
	struct quic_common_conn_id *active;
	/* Connection ID to use for a new path (e.g., after migration) */
	struct quic_common_conn_id *alt;
	struct list_head head; /* List head of available connection IDs */
	struct quic_common_conn_id **path_active;
	u8 entry_size; /* Size of each connection ID entry in the list */
	u8 max_count;  /* active_connection_id_limit in rfc9000#section-18.2 */
	u8 use_count[QUIC_MP_MAX_PATHS]; /* Non-retired CIDs per path, incl 0 */
	u8 count;      /* Path 0 consecutive connection IDs */
	bool source;   /* true if this is a source conn_id set, false if dest */
};

#define quic_for_each_conn_id(__id_set, __common)			\
	list_for_each_entry(__common, &((__id_set)->head), list)

static inline u32 quic_conn_id_first_number(struct quic_conn_id_set *id_set,
					    u32 path_id)
{
	struct quic_common_conn_id *common;

	quic_for_each_conn_id(id_set, common) {
		if (common->path_id == path_id)
			return common->number;
		if (common->path_id > path_id)
			break;
	}
	return U32_MAX;
}

static inline u32 quic_conn_id_last_number(struct quic_conn_id_set *id_set,
					   u32 path_id)
{
	struct quic_common_conn_id *common;

	/* Only path 0 tracks the length of the consecutive sequence. */
	if (!path_id) {
		u32 first = quic_conn_id_first_number(id_set, 0);

		if (!id_set->count || first == U32_MAX)
			return U32_MAX;
		return first + id_set->count - 1;
	}

	list_for_each_entry_reverse(common, &id_set->head, list) {
		if (common->path_id == path_id)
			return common->number;
		if (common->path_id < path_id)
			break;
	}
	return U32_MAX;
}

static inline u64 quic_conn_id_next_number(struct quic_conn_id_set *id_set,
					   u32 path_id)
{
	u32 last = quic_conn_id_last_number(id_set, path_id);

	return last == U32_MAX ? 0 : (u64)last + 1;
}

static inline void quic_conn_id_generate(struct quic_conn_id *conn_id)
{
	get_random_bytes(conn_id->data, QUIC_CONN_ID_DEF_LEN);
	conn_id->len = QUIC_CONN_ID_DEF_LEN;
}

/* Select an alternate destination Connection ID for a new path (e.g., after
 * migration).
 */
static inline bool quic_conn_id_select_alt(struct quic_conn_id_set *id_set,
					   bool active)
{
	struct quic_common_conn_id *next;

	if (id_set->alt)
		return true;
	/* NAT rebinding: peer keeps using the current source conn_id.
	 * In this case, continue using the same dest conn_id for the new path.
	 */
	if (active) {
		id_set->alt = id_set->active;
		return true;
	}
	/* Treat the prev conn_ids as used.
	 * Try selecting the next conn_id in the list, unless at the end.
	 */
	if (id_set->active->number != quic_conn_id_last_number(id_set, 0)) {
		next = list_next_entry(id_set->active, list);
		if (&next->list != &id_set->head &&
		    next->path_id == id_set->active->path_id) {
			id_set->alt = next;
			return true;
		}
	}
	/* If there's only one conn_id in the list, reuse the active one. */
	if (id_set->active->number == quic_conn_id_first_number(id_set, 0)) {
		id_set->alt = id_set->active;
		return true;
	}
	/* No alternate conn_id could be selected.  Caller should send a
	 * QUIC_FRAME_RETIRE_CONNECTION_ID frame to request new connection IDs
	 * from the peer.
	 */
	return false;
}

static inline void quic_conn_id_set_alt(struct quic_conn_id_set *id_set,
					struct quic_conn_id *alt)
{
	id_set->alt = (struct quic_common_conn_id *)alt;
}

/* Swap the active and alternate destination Connection IDs after path
 * migration completes, since the path has already been switched accordingly.
 */
static inline void quic_conn_id_swap_active(struct quic_conn_id_set *id_set)
{
	void *active = id_set->active;

	id_set->active = id_set->alt;
	id_set->alt = active;
}

static inline struct quic_conn_id *
quic_conn_id_active(struct quic_conn_id_set *id_set, u32 path_id)
{
	struct quic_common_conn_id *active;

	if (path_id && !id_set->path_active)
		return NULL;
	active = path_id ? id_set->path_active[path_id] : id_set->active;
	return active ? &active->id : NULL;
}

/* Choose which destination Connection ID to use for a new path migration if
 * slot is 1, using the alternate destination ID if available.
 */
static inline struct quic_conn_id *
quic_conn_id_choose(struct quic_conn_id_set *id_set, u8 slot)
{
	if (slot == 1 && id_set->alt)
		return &id_set->alt->id;
	return quic_conn_id_active(id_set, quic_mp_path_id(slot));
}

static inline bool quic_conn_id_dead(struct quic_conn_id *conn_id)
{
	return ((struct quic_common_conn_id *)conn_id)->dead;
}

static inline void quic_conn_id_set_active(struct quic_conn_id_set *id_set,
					   struct quic_conn_id *active)
{
	struct quic_common_conn_id *cid = (struct quic_common_conn_id *)active;

	if (cid->path_id)
		id_set->path_active[cid->path_id] = cid;
	else
		id_set->active = cid;
}

static inline u32 quic_conn_id_number(struct quic_conn_id *conn_id)
{
	return ((struct quic_common_conn_id *)conn_id)->number;
}

static inline u32 quic_conn_id_path_id(struct quic_conn_id *conn_id)
{
	return container_of(conn_id, struct quic_common_conn_id, id)->path_id;
}

static inline struct sock *quic_conn_id_sk(struct quic_conn_id *conn_id)
{
	return ((struct quic_source_conn_id *)conn_id)->sk;
}

static inline void quic_conn_id_set_token(struct quic_conn_id *conn_id,
					  u8 *token)
{
	memcpy(((struct quic_dest_conn_id *)conn_id)->token, token,
	       QUIC_CONN_ID_TOKEN_LEN);
}

static inline int quic_conn_id_cmp(struct quic_conn_id *a,
				   struct quic_conn_id *b)
{
	return a->len != b->len || memcmp(a->data, b->data, a->len);
}

int quic_conn_id_add(struct quic_conn_id_set *id_set,
		     struct quic_conn_id *conn_id, u32 path_id,
		     u32 number, void *data, gfp_t gfp);

bool quic_conn_id_token_exists(struct quic_conn_id_set *id_set, u8 *token);
void quic_conn_id_retire(struct quic_conn_id_set *id_set, u32 path_id,
			 u32 number);
void quic_conn_id_abandon(struct quic_conn_id_set *id_set, u32 path_id);

struct quic_conn_id *quic_conn_id_find(struct quic_conn_id_set *id_set,
				       u32 path_id, u32 number);
struct quic_conn_id *quic_conn_id_lookup(struct net *net, u8 *scid, u32 len);
void quic_conn_id_update_active(struct quic_conn_id_set *id_set, u32 number);

void quic_conn_id_get_param(struct quic_conn_id_set *id_set,
			    struct quic_transport_param *p);
void quic_conn_id_set_param(struct quic_conn_id_set *id_set,
			    struct quic_transport_param *p);
void quic_conn_id_set_init(struct quic_conn_id_set *id_set, bool source);
void quic_conn_id_set_free(struct quic_conn_id_set *id_set);
