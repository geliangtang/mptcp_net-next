// SPDX-License-Identifier: GPL-2.0-or-later
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is kernel test of the QUIC kernel implementation
 *
 * Unit tests.
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#include <linux/skbuff.h>
#include <linux/delay.h>
#include <linux/quic.h>
#include <kunit/test.h>
#include <net/sock.h>
#include <net/tls.h>
#include <linux/tls.h>

#include "socket.h"
#include "multipath.h"

#define quic_cong_in_cong_avoid(cong, time)	\
	(!quic_cong_in_slow_start(cong) && !quic_cong_in_recovery(cong, time))

static void quic_pnspace_test1(struct kunit *test)
{
	struct quic_pnspace _space = {}, *space = &_space;
	struct quic_gap_ack_block gabs[QUIC_PN_MAP_MAX_GABS];
	gfp_t gfp = GFP_ATOMIC;
	s64 pn;
	int i;

	KUNIT_ASSERT_EQ(test, 0, quic_pnspace_init(space, GFP_KERNEL));
	space->time = jiffies_to_usecs(jiffies);
	quic_pnspace_set_base_pn(space, 1);
	space->max_time_limit = 30000;

	KUNIT_EXPECT_EQ(test, space->base_pn, 1);
	KUNIT_EXPECT_EQ(test, space->min_pn_seen, 0);
	KUNIT_EXPECT_EQ(test, space->pn_map_len, QUIC_PN_MAP_INITIAL);

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, -1, gfp));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 0, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 1, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 2, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3, gfp));
	KUNIT_EXPECT_EQ(test, 4, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 4, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 6, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 9, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 13, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 18, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 24, gfp));
	KUNIT_EXPECT_EQ(test, 5, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 24, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 5, quic_pnspace_num_gabs(space, gabs));
	KUNIT_EXPECT_EQ(test, 6, gabs[0].start + space->base_pn);
	KUNIT_EXPECT_EQ(test, 6, gabs[0].end + space->base_pn);
	KUNIT_EXPECT_EQ(test, 8, gabs[1].start + space->base_pn);
	KUNIT_EXPECT_EQ(test, 9, gabs[1].end + space->base_pn);
	KUNIT_EXPECT_EQ(test, 11, gabs[2].start + space->base_pn);
	KUNIT_EXPECT_EQ(test, 13, gabs[2].end + space->base_pn);
	KUNIT_EXPECT_EQ(test, 15, gabs[3].start + space->base_pn);
	KUNIT_EXPECT_EQ(test, 18, gabs[3].end + space->base_pn);
	KUNIT_EXPECT_EQ(test, 20, gabs[4].start + space->base_pn);
	KUNIT_EXPECT_EQ(test, 24, gabs[4].end + space->base_pn);
	KUNIT_EXPECT_EQ(test, 4, gabs[0].start - 1 + space->base_pn -
				 (space->min_pn_seen + 1));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 7, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 8, gfp));
	KUNIT_EXPECT_EQ(test, 5, space->base_pn);
	KUNIT_EXPECT_EQ(test, 4, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 5, gfp));
	KUNIT_EXPECT_EQ(test, 10, space->base_pn);
	KUNIT_EXPECT_EQ(test, 3, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 15, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 16, gfp));
	KUNIT_EXPECT_EQ(test, 10, space->base_pn);
	KUNIT_EXPECT_EQ(test, 4, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 14, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 17, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 10, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 11, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 12, gfp));
	KUNIT_EXPECT_EQ(test, 19, space->base_pn);
	KUNIT_EXPECT_EQ(test, 1, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 128, gfp));
	KUNIT_EXPECT_EQ(test, 19, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 128, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 128 + QUIC_PN_MAP_INITIAL, space->pn_map_len);
	KUNIT_EXPECT_EQ(test, 2, quic_pnspace_num_gabs(space, gabs));

	/* ! max_pn_seen <= last_max_pn_seen + QUIC_PN_MAP_LIMIT */
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3073, gfp));
	KUNIT_EXPECT_EQ(test, 19, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 3073, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3073, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3136, space->pn_map_len);
	KUNIT_EXPECT_EQ(test, 3, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3074, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3075, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3090, gfp));
	KUNIT_EXPECT_EQ(test, 19, space->base_pn);
	KUNIT_EXPECT_EQ(test, 3090, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3073, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3136, space->pn_map_len);
	KUNIT_EXPECT_EQ(test, 4, quic_pnspace_num_gabs(space, gabs));

	/* ! space->max_pn_seen <= space->base_pn + QUIC_PN_MAP_LIMIT */
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3190, gfp));
	KUNIT_EXPECT_EQ(test, 3076, space->base_pn);
	KUNIT_EXPECT_EQ(test, 3190, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3190, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3264, space->pn_map_len);
	KUNIT_EXPECT_EQ(test, 2, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3290, gfp));
	KUNIT_EXPECT_EQ(test, 3076, space->base_pn);
	KUNIT_EXPECT_EQ(test, 3290, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3190, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3264, space->pn_map_len);
	KUNIT_EXPECT_EQ(test, 3, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3289, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3288, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3192, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3191, gfp));
	KUNIT_EXPECT_EQ(test, 3076, space->base_pn);
	KUNIT_EXPECT_EQ(test, 3290, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3190, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 3264, space->pn_map_len);
	KUNIT_EXPECT_EQ(test, 3, quic_pnspace_num_gabs(space, gabs));

	for (i = 1; i <= 128; i++)
		KUNIT_EXPECT_EQ(test, 0,
				quic_pnspace_mark(space, (s64)(256 * i), gfp));

	pn = QUIC_PN_MAP_SIZE + 1;
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, pn, gfp));

	pn = space->base_pn + QUIC_PN_MAP_SIZE + 1;
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, pn, gfp));
	KUNIT_EXPECT_EQ(test, pn + 1, space->base_pn);
	KUNIT_EXPECT_EQ(test, pn, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, pn, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, pn, space->min_pn_seen);

	quic_pnspace_free(space);
	KUNIT_EXPECT_EQ(test, space->pn_map_len, 0);
}

static void quic_pnspace_test2(struct kunit *test)
{
	struct quic_pnspace _space = {}, *space = &_space;
	struct quic_gap_ack_block gabs[QUIC_PN_MAP_MAX_GABS];
	gfp_t gfp = GFP_ATOMIC;
	s64 pn;

	KUNIT_ASSERT_EQ(test, 0, quic_pnspace_init(space, GFP_KERNEL));
	space->time = jiffies_to_usecs(jiffies);
	quic_pnspace_set_base_pn(space, 1);
	space->max_time_limit = 30000;

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 2, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 3, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 5, gfp));
	KUNIT_EXPECT_EQ(test, 1, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 5, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 2, quic_pnspace_num_gabs(space, gabs));
	KUNIT_EXPECT_EQ(test, 2, gabs[0].start + space->base_pn);
	KUNIT_EXPECT_EQ(test, 2, gabs[0].end + space->base_pn);
	KUNIT_EXPECT_EQ(test, 5, gabs[1].start + space->base_pn);
	KUNIT_EXPECT_EQ(test, 5, gabs[1].end + space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, gabs[0].start - 1 + space->base_pn -
				 (space->min_pn_seen + 1));

	msleep(50);
	space->time = jiffies_to_usecs(jiffies);
	/* ! max_pn_time - last_max_pn_time < max_time_limit */
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 4, gfp));
	KUNIT_EXPECT_EQ(test, 1, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 1, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 6, gfp));
	KUNIT_EXPECT_EQ(test, 7, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 6, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 6, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 8, gfp));
	KUNIT_EXPECT_EQ(test, 7, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 6, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 8, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 1, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 7, gfp));
	KUNIT_EXPECT_EQ(test, 9, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 6, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 8, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 11, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 10, gfp));
	KUNIT_EXPECT_EQ(test, 9, space->base_pn);
	KUNIT_EXPECT_EQ(test, 0, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 6, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 11, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 1, quic_pnspace_num_gabs(space, gabs));

	msleep(50);
	space->time = jiffies_to_usecs(jiffies);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 18, gfp));
	KUNIT_EXPECT_EQ(test, 9, space->base_pn);
	KUNIT_EXPECT_EQ(test, 6, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 2, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 9, gfp));
	KUNIT_EXPECT_EQ(test, 12, space->base_pn);
	KUNIT_EXPECT_EQ(test, 6, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 1, quic_pnspace_num_gabs(space, gabs));

	msleep(50);
	space->time = jiffies_to_usecs(jiffies);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 17, gfp));
	KUNIT_EXPECT_EQ(test, 12, space->base_pn);
	KUNIT_EXPECT_EQ(test, 6, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 1, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 19, gfp));
	KUNIT_EXPECT_EQ(test, 20, space->base_pn);
	KUNIT_EXPECT_EQ(test, 19, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 19, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 25, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 26, gfp));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 29, gfp));
	KUNIT_EXPECT_EQ(test, 20, space->base_pn);
	KUNIT_EXPECT_EQ(test, 29, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 19, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 18, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 2, quic_pnspace_num_gabs(space, gabs));

	msleep(50);
	space->time = jiffies_to_usecs(jiffies);
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_mark(space, 30, gfp));
	KUNIT_EXPECT_EQ(test, 20, space->base_pn);
	KUNIT_EXPECT_EQ(test, 30, space->max_pn_seen);
	KUNIT_EXPECT_EQ(test, 19, space->min_pn_seen);
	KUNIT_EXPECT_EQ(test, 30, space->last_max_pn_seen);
	KUNIT_EXPECT_EQ(test, 2, quic_pnspace_num_gabs(space, gabs));

	KUNIT_EXPECT_EQ(test, 1, quic_pnspace_check(space, 29));
	KUNIT_EXPECT_EQ(test, 1, quic_pnspace_check(space, 19));
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_check(space, 35));
	pn = space->base_pn + QUIC_PN_MAP_SIZE;
	KUNIT_EXPECT_EQ(test, 0, quic_pnspace_check(space, pn));

	quic_pnspace_free(space);
	KUNIT_EXPECT_EQ(test, space->pn_map_len, 0);
}

static u8 secret[48] = {
	0x55, 0xe7, 0x18, 0x93, 0x73, 0x08, 0x09, 0xf6, 0xbf, 0xa1, 0xab, 0x66,
	0xe8, 0xfc, 0x02, 0xde, 0x17, 0xfa, 0xbe, 0xc5, 0x4a, 0xe7, 0xe4, 0xb8,
	0x25, 0x48, 0xff, 0xe9, 0xd6, 0x7d, 0x8e, 0x0e};

static u8 data[296] = {
	0x03, 0x65, 0x85, 0x3b, 0xf1, 0xe4, 0xf4, 0x22, 0x8d, 0x45, 0x48, 0xcb,
	0xb8, 0x2e, 0x7e, 0x05, 0x09, 0x00, 0x00, 0x00, 0x00, 0x18, 0x01, 0x01,
	0x10, 0xad, 0x35, 0x67, 0x29, 0xe2, 0xa6, 0x99, 0x99, 0x17, 0xf4, 0xe5,
	0xdc, 0x10, 0xbf, 0x4c, 0xee, 0xd5, 0x75, 0xa0, 0x77, 0xd0, 0x1d, 0x49,
	0x78, 0x5d, 0xaa, 0xa9, 0x74, 0x70, 0x72, 0x19, 0x91, 0x18, 0x02, 0x01,
	0x10, 0x3c, 0xdc, 0x40, 0x33, 0xe6, 0xe9, 0x35, 0xa6, 0xa9, 0x80, 0xb6,
	0xe9, 0x39, 0x84, 0xea, 0xb7, 0xe9, 0xc2, 0x86, 0xfb, 0x84, 0x34, 0x0a,
	0x26, 0x69, 0xa5, 0x9f, 0xbb, 0x02, 0x7c, 0xd2, 0xd4, 0x18, 0x03, 0x01,
	0x10, 0x14, 0x6a, 0xa5, 0x7e, 0x82, 0x8d, 0xc0, 0xb3, 0x5e, 0x23, 0x1a,
	0x4d, 0xd1, 0x68, 0xbf, 0x29, 0x62, 0x01, 0xda, 0x70, 0xad, 0x88, 0x8c,
	0x7c, 0x70, 0xb1, 0xb5, 0xdf, 0xce, 0x66, 0x00, 0xfe, 0x18, 0x04, 0x01,
	0x10, 0x25, 0x83, 0x2f, 0x08, 0x97, 0x1a, 0x99, 0xe8, 0x68, 0xad, 0x4a,
	0x2c, 0xbb, 0xc9, 0x27, 0x94, 0xd4, 0x5d, 0x2e, 0xe6, 0xe5, 0x50, 0x47,
	0xa7, 0x72, 0x6f, 0x44, 0x49, 0x9b, 0x87, 0x21, 0xec, 0x18, 0x05, 0x01,
	0x10, 0xcf, 0xb4, 0x62, 0xdd, 0x34, 0xb7, 0x6b, 0x92, 0xd8, 0x2d, 0x6c,
	0xd6, 0x17, 0x75, 0xdc, 0x33, 0x8c, 0x49, 0xf3, 0xd5, 0xc0, 0xf2, 0x8e,
	0xc4, 0xb6, 0x97, 0x99, 0xe3, 0x3c, 0x97, 0x7e, 0xa5, 0x18, 0x06, 0x01,
	0x10, 0x29, 0xc6, 0x70, 0x43, 0xbe, 0x94, 0x18, 0x8e, 0x22, 0xf7, 0xe1,
	0x02, 0xc6, 0x71, 0xc9, 0xc5, 0xb1, 0x69, 0x14, 0xb5, 0x62, 0x59, 0x13,
	0xe5, 0xff, 0xcd, 0xc7, 0xfc, 0xfc, 0x8e, 0x46, 0x1d, 0x18, 0x07, 0x01,
	0x10, 0x38, 0x67, 0x2b, 0x1a, 0xeb, 0x2f, 0x79, 0xdc, 0x3b, 0xc0, 0x70,
	0x60, 0x21, 0xce, 0x35, 0x80, 0x42, 0x52, 0x4d, 0x28, 0x1f, 0x25, 0xaa,
	0x59, 0x57, 0x64, 0xc3, 0xec, 0xa1, 0xe3, 0x3c, 0x4a, 0x19, 0x00, 0x02,
	0x00, 0x00, 0x00, 0x00};

static u8 encrypted_data[296] = {
	0x03, 0x65, 0x85, 0x3b, 0xf1, 0xe4, 0xf4, 0x22, 0x8d, 0x45, 0x48, 0xcb,
	0xb8, 0x2e, 0x7e, 0x05, 0x09, 0x26, 0x0c, 0xae, 0xc2, 0x36, 0x54, 0xd1,
	0xe4, 0x34, 0xdf, 0x42, 0xf7, 0xe6, 0x66, 0xc5, 0x4b, 0x80, 0x04, 0x3f,
	0x77, 0x9e, 0x26, 0xdb, 0x5a, 0x5c, 0xd9, 0x48, 0xc7, 0x21, 0xb1, 0x01,
	0xaf, 0xa4, 0x4f, 0x4d, 0x46, 0xc8, 0xb6, 0x8b, 0xde, 0xdb, 0x3b, 0x23,
	0xee, 0x0c, 0x8b, 0x57, 0xba, 0x5a, 0x5a, 0x5e, 0xa8, 0xac, 0x12, 0x48,
	0x16, 0x81, 0x12, 0xfb, 0xa1, 0x76, 0x1a, 0x41, 0x89, 0x46, 0xb1, 0xe3,
	0xa7, 0x7b, 0x38, 0x0c, 0x75, 0x4d, 0x49, 0xc7, 0x77, 0x13, 0x40, 0x18,
	0xf0, 0x24, 0xb9, 0x4c, 0xe4, 0xff, 0xea, 0x9c, 0xb4, 0xfe, 0x46, 0xcf,
	0xe0, 0x2e, 0x15, 0xb5, 0xe9, 0x9b, 0xe7, 0x42, 0x3b, 0x3b, 0xdf, 0x55,
	0xd2, 0x1e, 0xa0, 0x00, 0xdb, 0xb9, 0x1b, 0x77, 0xb7, 0x06, 0x31, 0xc8,
	0x67, 0xd8, 0x61, 0x45, 0xcc, 0x1a, 0x3f, 0x01, 0xf8, 0xd8, 0x06, 0xd2,
	0xcb, 0x76, 0xf5, 0xd2, 0x9d, 0x2c, 0x79, 0xd5, 0x7d, 0xe6, 0x06, 0x98,
	0x8c, 0x17, 0xe5, 0xc5, 0x11, 0xec, 0x39, 0x68, 0x32, 0x8b, 0x66, 0x25,
	0xd4, 0xf3, 0xb2, 0x4b, 0x88, 0xdf, 0x82, 0x9f, 0x17, 0x87, 0xb3, 0x44,
	0xdf, 0x9c, 0x1a, 0xd0, 0x13, 0x3a, 0xfc, 0xa9, 0x39, 0xe6, 0xa0, 0xf3,
	0x82, 0x78, 0x26, 0x3e, 0x79, 0xe3, 0xfa, 0x5c, 0x43, 0x55, 0xa0, 0x5b,
	0x24, 0x4c, 0x63, 0x43, 0x80, 0x69, 0x5e, 0x0c, 0x38, 0xcf, 0x82, 0x13,
	0xb5, 0xbc, 0xaa, 0x40, 0x1d, 0x4d, 0x33, 0x1a, 0xfd, 0x91, 0x6f, 0x4f,
	0xc0, 0x71, 0x1d, 0xa1, 0x55, 0xf0, 0xa5, 0x64, 0x68, 0x08, 0x43, 0xda,
	0xa6, 0xd2, 0x23, 0xad, 0x41, 0xf5, 0xd9, 0xa8, 0x81, 0x1d, 0xd7, 0x92,
	0xa5, 0xb4, 0x08, 0x64, 0x96, 0x23, 0xac, 0xe3, 0xbf, 0x7d, 0x1c, 0x8f,
	0x9f, 0x47, 0xc7, 0x71, 0xc2, 0x48, 0x28, 0x5c, 0x47, 0x74, 0x8c, 0xbb,
	0x8c, 0xde, 0xc3, 0xcd, 0x0e, 0x62, 0x9f, 0xbe, 0x9d, 0xb5, 0x61, 0xfb,
	0x2f, 0x72, 0x92, 0x62, 0x74, 0x2a, 0xda, 0x12};

static struct quic_crypto crypto;

static void quic_encrypt_done(struct sk_buff *skb)
{
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);

	WARN_ON(!skb_set_owner_sk_safe(skb, skb->sk));

	cb->number_len = 4;
	cb->number = 0;
	cb->number_offset = 17;
	cb->crypto_done = quic_encrypt_done;
	cb->resume = 1;
	quic_crypto_encrypt(&crypto, skb, 0, GFP_KERNEL);
}

static void quic_decrypt_done(struct sk_buff *skb)
{
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);

	WARN_ON(!skb_set_owner_sk_safe(skb, skb->sk));

	cb->number_len = 4;
	cb->number = 0;
	cb->number_offset = 17;
	cb->crypto_done = quic_decrypt_done;
	cb->resume = 1;
	quic_crypto_decrypt(&crypto, skb, 0, GFP_KERNEL);
}

static void quic_crypto_test1(struct kunit *test)
{
	struct quic_conn_id conn_id, tmpid = {};
	struct quic_crypto_secret srt = {};
	struct sockaddr_in addr = {};
	struct sk_buff *skb;
	int ret, tokenlen;
	u8 token[72];

	srt.send = 1;
	memcpy(srt.secret, secret, 48);

	srt.type = 100;
	ret = quic_crypto_set_secret(&crypto, &srt, QUIC_VERSION_V1);
	KUNIT_EXPECT_EQ(test, ret, -EINVAL);

	srt.type = 0;
	ret = quic_crypto_set_secret(&crypto, &srt, QUIC_VERSION_V1);
	KUNIT_EXPECT_EQ(test, ret, -EINVAL);

	srt.type = TLS_CIPHER_AES_GCM_128;
	ret = quic_crypto_set_secret(&crypto, &srt, QUIC_VERSION_V1);
	KUNIT_EXPECT_EQ(test, ret, 0);

	srt.send = 0;
	srt.type = TLS_CIPHER_AES_GCM_128;
	ret = quic_crypto_set_secret(&crypto, &srt, QUIC_VERSION_V1);
	KUNIT_EXPECT_EQ(test, ret, 0);

	ret = quic_crypto_key_update(&crypto);
	KUNIT_EXPECT_EQ(test, ret, 0);

	quic_conn_id_generate(&conn_id);
	ret = quic_crypto_initial_keys_install(&crypto, &conn_id,
					       QUIC_VERSION_V1, 0);
	KUNIT_EXPECT_EQ(test, ret, 0);

	ret = quic_crypto_initial_keys_install(&crypto, &conn_id,
					       QUIC_VERSION_V2, 1);
	KUNIT_EXPECT_EQ(test, ret, 0);

	ret = quic_crypto_derive_secret(&crypto, conn_id.data, conn_id.len,
					"stateless_reset", token, 16);
	KUNIT_EXPECT_EQ(test, ret, 0);

	ret = quic_crypto_derive_secret(&crypto, conn_id.data, conn_id.len,
					"session_ticket", token, 16);
	KUNIT_EXPECT_EQ(test, ret, 0);

	addr.sin_port = htons(1234);
	token[0] = 1;
	ret = quic_crypto_generate_token(&crypto, &addr, sizeof(addr),
					 &conn_id, token, &tokenlen);
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, tokenlen, 1 + 8 + sizeof(addr) + 8 + conn_id.len +
			      QUIC_TAG_LEN);

	ret = quic_crypto_verify_token(&crypto, &addr, sizeof(addr), &tmpid,
				       token, tokenlen, QUIC_RTT_INIT);
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, tmpid.len, conn_id.len);
	KUNIT_EXPECT_EQ(test, memcmp(tmpid.data, conn_id.data, tmpid.len), 0);

	skb = alloc_skb(296, GFP_ATOMIC);
	if (!skb)
		goto out;
	skb_put_data(skb, data, 280);

	ret = quic_crypto_get_retry_tag(&crypto, skb, &conn_id, QUIC_VERSION_V1,
					token);
	KUNIT_EXPECT_EQ(test, ret, 0);
	kfree_skb(skb);
out:
	quic_crypto_free(&crypto);
}

static void quic_crypto_test2(struct kunit *test)
{
	struct quic_crypto_secret srt = {};
	struct quic_skb_cb *cb;
	struct socket *sock;
	struct sk_buff *skb;
	int err;

	err = __sock_create(&init_net, PF_INET, SOCK_DGRAM, IPPROTO_QUIC, &sock,
			    1);
	if (err)
		return;

	srt.send = 1;
	srt.level = 0;
	srt.type = TLS_CIPHER_AES_GCM_128;
	memcpy(srt.secret, secret, 48);
	if (quic_crypto_set_secret(&crypto, &srt, QUIC_VERSION_V1))
		return;

	skb = alloc_skb(296, GFP_ATOMIC);
	if (!skb)
		goto out;
	WARN_ON(!skb_set_owner_sk_safe(skb, sock->sk));
	skb_reset_transport_header(skb);

	skb_put_data(skb, data, 280);
	cb = QUIC_SKB_CB(skb);
	cb->number_len = 4;
	cb->number = 0;
	cb->number_offset = 17;
	cb->crypto_done = quic_encrypt_done;
	cb->resume = 0;
	err = quic_crypto_encrypt(&crypto, skb, 0, GFP_KERNEL);
	if (err) {
		if (err != -EINPROGRESS)
			goto out;
		msleep(50);
	}

	KUNIT_EXPECT_EQ(test, memcmp(encrypted_data, skb->data, skb->len), 0);
	quic_crypto_free(&crypto);

	srt.send = 0;
	srt.level = 0;
	srt.type = TLS_CIPHER_AES_GCM_128;
	memcpy(srt.secret, secret, 48);
	if (quic_crypto_set_secret(&crypto, &srt, QUIC_VERSION_V1))
		goto out;

	WARN_ON(!skb_set_owner_sk_safe(skb, sock->sk));
	cb->number_len = 4; /* unknown yet */
	cb->number = 0; /* unknown yet */
	cb->number_offset = 17;
	cb->crypto_done = quic_decrypt_done;
	cb->resume = 0;
	cb->length = (u16)(skb->len - cb->number_offset);
	err = quic_crypto_decrypt(&crypto, skb, 0, GFP_KERNEL);
	if (err) {
		if (err != -EINPROGRESS)
			goto out;
		msleep(50);
	}

	KUNIT_EXPECT_EQ(test, memcmp(data, skb->data, 280), 0);

out:
	kfree_skb(skb);
	quic_crypto_free(&crypto);
	sock_release(sock);
}

static void quic_cong_test1(struct kunit *test)
{
	struct quic_cong cong = {};
	u32 time, ack_delay;

	cong.max_ack_delay = 25000;

	quic_cong_set_algo(&cong, QUIC_CONG_ALG_RENO);
	quic_cong_set_srtt(&cong, QUIC_RTT_INIT);
	cong.first_rtt_time = 1;

	KUNIT_EXPECT_EQ(test, cong.rttvar, 166500);
	KUNIT_EXPECT_EQ(test, cong.pto, 999000);

	cong.time = jiffies_to_usecs(jiffies);
	time = cong.time - 30000;
	ack_delay = 2500;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30000);
	/* (smoothed_rtt * 7 + adjusted_rtt) / 8 */
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 295125);
	/* (rttvar * 3 + rttvar_sample) / 4 */
	KUNIT_EXPECT_EQ(test, cong.rttvar, 191156);
	/* smoothed_rtt + rttvar * 4 */
	KUNIT_EXPECT_EQ(test, cong.pto, 1059749);

	time = cong.time - 30000;
	ack_delay = 2500 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 261984);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 201363);

	time = cong.time - 30000;
	ack_delay = 2500 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 232986);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 201768);

	time = cong.time - 3000;
	ack_delay = 250 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 3000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 3000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 204237);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 201635);

	time = cong.time - 3000;
	ack_delay = 250 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 3000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 3000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 179082);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 195246);

	time = cong.time - 300;
	ack_delay = 25 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 300);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 300);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 156734);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 185543);

	time = cong.time - 30;
	ack_delay = 2 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 30);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 137146);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 173436);

	time = cong.time - 3;
	ack_delay = 0;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 3);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 3);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 120003);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 160077);

	time = cong.time - 1;
	ack_delay = 0;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 1);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 1);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 105002);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 146308);

	time = cong.time - 0;
	ack_delay = 0;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 0);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 0);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 91876);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 132700);

	time = cong.time - 3;
	cong.min_rtt_valid = 0;
	ack_delay = 0;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 3);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 3);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 80391);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 119622);

	time = cong.time - 300;
	ack_delay = 25 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 300);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 3);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 70354);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 107280);

	time = cong.time - 300;
	ack_delay = 25 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 300);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 3);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 61572);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 95828);

	time = cong.time - 3000;
	ack_delay = 250 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 3000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 3);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 54000);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 85121);

	time = cong.time - 0;
	ack_delay = 0;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 0);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 0);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 47250);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 75653);

	time = cong.time - 0;
	ack_delay = 0;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 0);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 0);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 41343);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 67075);

	time = cong.time - 30000;
	cong.min_rtt_valid = 0;
	ack_delay = 2500 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 39925);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 52787);

	time = cong.time - 30000;
	ack_delay = 2500 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 38684);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 41761);

	time = cong.time - 3000000;
	ack_delay = 2500 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 3000000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 406348);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 674733);

	time = cong.time - 3000000;
	ack_delay = 2500 * 8;
	quic_cong_rtt_update(&cong, time, ack_delay);
	KUNIT_EXPECT_EQ(test, cong.latest_rtt, 3000000);
	KUNIT_EXPECT_EQ(test, cong.min_rtt, 30000);
	KUNIT_EXPECT_EQ(test, cong.smoothed_rtt, 728054);
	KUNIT_EXPECT_EQ(test, cong.rttvar, 1069036);
	KUNIT_EXPECT_EQ(test, cong.pto, 5004198);
}

static void quic_cong_test2(struct kunit *test)
{
	struct quic_cong cong = {};
	u32 time, bytes;

	cong.window_limited = true;
	cong.max_ack_delay = 25000;
	cong.max_window = 262144;
	quic_cong_set_mss(&cong, 1400);
	cong.min_window = 14000;

	quic_cong_set_algo(&cong, QUIC_CONG_ALG_RENO);
	quic_cong_set_srtt(&cong, QUIC_RTT_INIT);
	cong.first_rtt_time = 1;

	KUNIT_EXPECT_EQ(test, cong.mss, 1400);
	KUNIT_EXPECT_EQ(test, cong.window, 14000);
	KUNIT_EXPECT_EQ(test, cong.max_window, 262144);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, U32_MAX);

	cong.time = jiffies_to_usecs(jiffies);
	/* slow_start:  cwnd increases by bytes after SACK */
	time = cong.time - 300000;
	bytes = 2120;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 16120);

	time = cong.time - 300000;
	bytes = 7000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 23120);

	time = cong.time - 300000;
	bytes = 14000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 37120);

	time = cong.time - 300000;
	bytes = 28000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 65120);

	time = cong.time - 300000;
	bytes = 56000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 121120);

	time = cong.time - 300000;
	bytes = 160000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 262144);

	/* slow_start -> recovery: go to recovery after one loss */
	time = cong.time;
	cong.pc_start_time = time - 300000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 131072);
	KUNIT_EXPECT_EQ(test, cong.window, 131072);

	/* recovery: no cwnd update after more loss */
	time = cong.time;
	cong.pc_start_time = time - 300000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 131072);
	KUNIT_EXPECT_EQ(test, cong.window, 131072);

	/* recovery -> cong_avoid: after SACK if recovery_time < time */
	cong.time += 10;
	time = cong.time;
	bytes = 1400;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);

	/* cong_avoid: cwnd increase by 'mss * bytes / cwnd' after SACK */
	bytes = 1400;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 131100);

	/* cong_avoid -> recovery: go back to recovery after one loss */
	cong.pc_start_time = time - 300000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 65550);
	KUNIT_EXPECT_EQ(test, cong.window, 65550);

	/* recovery: no update after SACK if recovery_time >= time */
	time = cong.time - 300000;
	bytes = 1400;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 65550);

	/* recovery -> slow_start: if in persistent congestion */
	time = cong.time;
	cong.pc_start_time = time - 5000000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 65550);
	KUNIT_EXPECT_EQ(test, cong.window, 14000);

	cong.time += 10;
	time = cong.time;
	bytes = 20000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.window, 34000);

	/* slow_start -> recovery: go to recovery after ECN */
	quic_cong_on_process_ecn(&cong, time);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 17000);
	KUNIT_EXPECT_EQ(test, cong.window, 17000);

	/* recovery: no update after ECN */
	quic_cong_on_process_ecn(&cong, time);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 17000);

	/* recovery -> cong_avoid: after SACK if recovery_time < time */
	cong.time += 10;
	time = cong.time;
	bytes = 1400;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);

	/* cong_avoid -> slow_start: if in persistent congestion */
	cong.pc_start_time = time - 5000000;
	cong.pc_detected = 0;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 17000);
	KUNIT_EXPECT_EQ(test, cong.window, 14000);

	/* slow_start -> cong_avoid: after SACK if cwnd > ssthresh */
	bytes = 10532;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 17000);
	KUNIT_EXPECT_EQ(test, cong.window, 24532);

	/* cong_avoid -> recovery: after ECN */
	quic_cong_on_process_ecn(&cong, time);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 14000);
}

static void quic_cong_test3(struct kunit *test)
{
	u32 time, bytes, i, cwnd, inc;
	struct quic_cong cong = {};
	s64 number;

	cong.window_limited = true;
	cong.max_ack_delay = 25000;
	cong.max_window = 106496;
	quic_cong_set_mss(&cong, 1400);
	cong.min_window = 14000;

	quic_cong_set_algo(&cong, 1); /* QUIC_CONG_ALG_CUBIC */
	quic_cong_set_srtt(&cong, QUIC_RTT_INIT);
	cong.first_rtt_time = 1;

	KUNIT_EXPECT_EQ(test, cong.mss, 1400);
	KUNIT_EXPECT_EQ(test, cong.window, 14000);
	KUNIT_EXPECT_EQ(test, cong.max_window, 106496);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, U32_MAX);

	cong.time = jiffies_to_usecs(jiffies);
	/* slow_start:  cwnd increases by bytes after SACK */
	time = cong.time - 300000;
	bytes = 2120;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 16120);

	time = cong.time - 300000;
	bytes = 7000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 23120);

	time = cong.time - 300000;
	bytes = 14000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 37120);

	time = cong.time - 300000;
	bytes = 28000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 65120);

	time = cong.time - 300000;
	bytes = 56000;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, cong.window, 106496);

	/* slow_start -> recovery: go to recovery after one loss */
	time = cong.time;
	cong.pc_start_time = time - 300000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 74547);
	KUNIT_EXPECT_EQ(test, cong.window, 74547);

	/* recovery: no cwnd update after more loss */
	time = cong.time;
	cong.pc_start_time = time - 300000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 74547);
	KUNIT_EXPECT_EQ(test, cong.window, 74547);

	/* recovery -> cong_avoid: after SACK if recovery_time < time */
	cwnd = cong.window;
	cong.time += 10;
	time = cong.time;
	bytes = 1400;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);

	/* cong_avoid: cwnd increase in concave/Convex after SACK */
	inc = cong.window - cwnd;
	cwnd = cong.window;
	for (i = 0; i < 17; i++) {
		time = cong.time + 100000;
		cong.time = time;
		bytes = 56000;
		quic_cong_on_packet_acked(&cong, time, bytes, 0);
		if (i < 8)
			KUNIT_EXPECT_LE(test, inc, cong.window - cwnd);
		else
			KUNIT_EXPECT_GE(test, inc, cong.window - cwnd);

		inc = cong.window - cwnd;
		cwnd = cong.window;
	}
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 82313);

	/* cong_avoid -> recovery: go back to recovery after one loss */
	time = cong.time;
	cong.pc_start_time = time - 300000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 57619);
	KUNIT_EXPECT_EQ(test, cong.window, 57619);

	/* recovery: no update after SACK if recovery_time >= time */
	time = cong.time - 300000;
	bytes = 1400;
	quic_cong_on_packet_acked(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 57619);

	/* recovery -> slow_start: if in persistent congestion */
	time = cong.time;
	cong.pc_start_time = time - 5000000;
	bytes = 1400;
	quic_cong_on_packet_lost(&cong, time, bytes, 0);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.ssthresh, 57619);
	KUNIT_EXPECT_EQ(test, cong.window, 14000);

	/* test hystart++ */
	time = cong.time - 300000;
	bytes = 1400;
	number = 100;
	quic_cong_on_packet_sent(&cong, time, bytes, number);
	/*
	 * cubic->window_end = 100;
	 * cubic->last_round_min_rtt = U32_MAX;
	 * cubic->rtt_sample_count = 0;
	 */
	quic_cong_rtt_update(&cong, time, 0);
	/*
	 * cubic->current_round_min_rtt = 300000
	 * cubic->css_baseline_min_rtt = U32_MAX;
	 * cubic->css_rounds = 0;
	 * cubic->rtt_sample_count = 1;
	 */
	cong.time += 10;
	time = cong.time;
	bytes = 14000;
	number = 100;
	quic_cong_on_packet_acked(&cong, time, bytes, number);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.window, 28000);

	/* new round */
	time = cong.time - 500000;
	bytes = 1400;
	number = 110;
	quic_cong_on_packet_sent(&cong, time, bytes, number);
	/*
	 * cubic->window_end = 110;
	 * cubic->last_round_min_rtt = cubic->current_round_min_rtt;
	 * cubic->rtt_sample_count = 0;
	 */
	quic_cong_rtt_update(&cong, time, 0);
	/*
	 * cubic->current_round_min_rtt = 500000
	 * cubic->css_baseline_min_rtt = U32_MAX;
	 * cubic->css_rounds = 0;
	 * cubic->rtt_sample_count = 1;
	 */
	time = cong.time;
	bytes = 14000;
	number = 101;
	quic_cong_on_packet_acked(&cong, time, bytes, number);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.window, 42000);

	/* in CSS */
	time = cong.time - 500000;
	quic_cong_rtt_update(&cong, time, 0);
	quic_cong_rtt_update(&cong, time, 0);
	quic_cong_rtt_update(&cong, time, 0);
	quic_cong_rtt_update(&cong, time, 0);
	quic_cong_rtt_update(&cong, time, 0);
	quic_cong_rtt_update(&cong, time, 0);
	quic_cong_rtt_update(&cong, time, 0);

	/* cubic->rtt_sample_count = 8, and enter CSS */
	time = cong.time;
	bytes = 4800;
	number = 102;
	quic_cong_on_packet_acked(&cong, time, bytes, number);
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.window, 46800);
	/* cubic->css_baseline_min_rtt = 500000 */

	for (i = 0; i < 5; i++) {
		bytes = 4800;
		number = 103 + i;
		quic_cong_on_packet_acked(&cong, time, bytes, number);
	}
	KUNIT_EXPECT_EQ(test, quic_cong_in_slow_start(&cong), true);
	KUNIT_EXPECT_EQ(test, cong.window, 52800);
	/* cubic->rtt_sample_count = 5 */

	 /* slow_start -> cong_avoid: after SACK if cwnd >= ssthresh */
	bytes = 4800;
	number = 108;
	quic_cong_on_packet_acked(&cong, time, bytes, number);
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 54000);
	/* cubic->rtt_sample_count = 6 */

	bytes = 4800;
	number = 109;
	quic_cong_on_packet_acked(&cong, time, bytes, number);
	KUNIT_EXPECT_EQ(test, quic_cong_in_cong_avoid(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 54003);
	/* cubic->rtt_sample_count = 7 */

	/* cong_avoid -> recovery: go back to recovery after ECN */
	quic_cong_on_process_ecn(&cong, time);
	KUNIT_EXPECT_EQ(test, quic_cong_in_recovery(&cong, time), true);
	KUNIT_EXPECT_EQ(test, cong.window, 37802);
}

static struct kunit_case quic_test_cases[] = {
	KUNIT_CASE(quic_pnspace_test1),
	KUNIT_CASE(quic_pnspace_test2),
	KUNIT_CASE(quic_crypto_test1),
	KUNIT_CASE(quic_crypto_test2),
	KUNIT_CASE(quic_cong_test1),
	KUNIT_CASE(quic_cong_test2),
	KUNIT_CASE(quic_cong_test3),
	{}
};

static struct kunit_suite quic_test_suite = {
	.name = "quic",
	.test_cases = quic_test_cases,
};

kunit_test_suite(quic_test_suite);

/* Keep synthetic source IDs local to the socket, outside the lookup table. */
static int mp_add_cid(struct quic_conn_id_set *ids, u32 path, u32 seq)
{
	struct quic_conn_id id = { .len = QUIC_CONN_ID_DEF_LEN };
	u8 token[QUIC_CONN_ID_TOKEN_LEN] = { path + 1, seq + 1 };

	id.data[0] = path + 1;
	id.data[1] = seq + 1;
	return quic_conn_id_add(ids, &id, path, seq,
				ids->source ? NULL : token, GFP_KERNEL);
}

static int mp_test_init(struct kunit *test)
{
	struct quic_transport_param param = {
		.initial_max_path_id_set = 1,
		.initial_max_path_id = 3,
	};
	struct quic_crypto *crypto;
	struct socket *sock;
	struct sock *sk;
	int err;

	err = sock_create_kern(&init_net, AF_INET, SOCK_DGRAM, IPPROTO_QUIC,
			       &sock);
	if (err)
		return err;
	sk = sock->sk;
	err = quic_path_set_param(quic_paths(sk), &param);
	param.remote = 1;
	if (!err)
		err = quic_path_set_param(quic_paths(sk), &param);
	if (err) {
		sock_release(sock);
		return err;
	}
	quic_packet(sk)->mss = 1200;
	quic_source(sk)->max_count = 2;
	quic_dest(sk)->max_count = 2;
	err = mp_add_cid(quic_source(sk), 0, 0);
	if (!err)
		err = mp_add_cid(quic_dest(sk), 0, 0);
	if (!err) {
		crypto = quic_crypto(sk, QUIC_CRYPTO_INITIAL);
		err = quic_crypto_set_cipher(crypto, TLS_CIPHER_AES_GCM_128);
		if (!err)
			err = quic_crypto_set_token_secret(crypto);
	}
	if (err) {
		sock_release(sock);
		return err;
	}
	test->priv = sk;
	return 0;
}

static void mp_test_exit(struct kunit *test)
{
	struct sock *sk = test->priv;

	sock_release(sk->sk_socket);
}

static void mp_cid_count_test(struct kunit *test)
{
	struct quic_conn_id_set *ids = quic_dest(test->priv);
	int err;
	u32 i;

	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 2, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, 2), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 0, 2), 0);
	KUNIT_EXPECT_EQ(test, ids->use_count[0], 1);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 1);
	KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, 0), 0);
	KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, 1), 2);
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_find(ids, 1, 1), NULL);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, 1), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, 1), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 0, 1), 0);
	KUNIT_EXPECT_EQ(test, ids->count, 3);
	KUNIT_EXPECT_EQ(test, ids->use_count[0], 3);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 3);
	KUNIT_EXPECT_EQ(test, ids->use_count[2], 1);
	err = quic_outq_transmit_new_conn_id(test->priv, QUIC_MP_MAX_PATHS, 0,
					     0, true, GFP_KERNEL);
	KUNIT_EXPECT_EQ(test, err, -EINVAL);

	/* Migration uses slot 1 independently of path ID 1. */
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_choose(ids, 1),
			    quic_conn_id_active(ids, 0));
	KUNIT_ASSERT_TRUE(test, quic_conn_id_select_alt(ids, false));
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_choose(ids, 1),
			    quic_conn_id_find(ids, 0, 1));
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_choose(ids, 0),
			    quic_conn_id_find(ids, 0, 0));

	/* Retire a middle entry twice, then advance across the hole. */
	quic_conn_id_retire(ids, 1, 1);
	quic_conn_id_retire(ids, 1, 1);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 2);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 1), 0);
	quic_conn_id_retire(ids, 1, 0);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 1), 2);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 1);
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_choose(ids, quic_mp_slot(1)),
			    quic_conn_id_find(ids, 1, 2));
	quic_conn_id_retire(ids, 0, 0);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 0), 1);
	KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, 0), 2);
	KUNIT_EXPECT_EQ(test, ids->use_count[0], 2);
	KUNIT_EXPECT_EQ(test, ids->use_count[2], 1);
	quic_conn_id_retire(ids, 1, 2);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 1), U32_MAX);
	KUNIT_EXPECT_EQ(test, quic_conn_id_next_number(ids, 1), 0);
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_active(ids, 1), NULL);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 0);

	quic_conn_id_set_free(ids);
	for (i = 0; i < QUIC_MP_MAX_PATHS; i++) {
		KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, i),
				U32_MAX);
		KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, i),
				U32_MAX);
		KUNIT_EXPECT_EQ(test, ids->use_count[i], 0);
		KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_active(ids, i), NULL);
	}
}

static void mp_reset_token_test(struct kunit *test)
{
	u8 hdr[sizeof(struct quichdr) + QUIC_CONN_ID_DEF_LEN] = {};
	struct quic_conn_id_set *ids = quic_dest(test->priv);
	u8 unused[QUIC_CONN_ID_TOKEN_LEN] = { 1, 2 };
	u8 first[QUIC_CONN_ID_TOKEN_LEN] = { 2, 1 };
	u8 next[QUIC_CONN_ID_TOKEN_LEN] = { 2, 2 };
	struct sk_buff skb = { .data = hdr };
	u8 zero[QUIC_CONN_ID_TOKEN_LEN] = {};
	struct quic_conn_id *cid;
	struct quic_skb_cb *cb;

	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 0, 1), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, 1), 0);
	cid = quic_conn_id_active(ids, 1);
	KUNIT_ASSERT_NOT_NULL(test, cid);
	memcpy(hdr + sizeof(struct quichdr), cid->data, cid->len);
	cb = QUIC_SKB_CB(&skb);
	cb->number_offset = sizeof(hdr);
	cb->level = QUIC_CRYPTO_HANDSHAKE;
	quic_mp_cid_sent(ids, 1, &skb);
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, first));
	cb->level = QUIC_CRYPTO_APP;
	cb->number_offset--;
	quic_mp_cid_sent(ids, 1, &skb);
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, first));
	cb->number_offset++;
	quic_mp_cid_sent(ids, 1, &skb);
	KUNIT_EXPECT_TRUE(test, quic_conn_id_token_exists(ids, first));
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, next));
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, unused));

	cid = quic_conn_id_find(ids, 1, 1);
	KUNIT_ASSERT_NOT_NULL(test, cid);
	quic_conn_id_set_active(ids, cid);
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_active(ids, 1), cid);
	KUNIT_EXPECT_TRUE(test, quic_conn_id_token_exists(ids, first));
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, next));

	/* Late completion of the old DCID must not enable the new token. */
	quic_conn_id_retire(ids, 1, 0);
	quic_mp_cid_sent(ids, 1, &skb);
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, first));
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, next));
	cid = quic_conn_id_active(ids, 1);
	KUNIT_ASSERT_NOT_NULL(test, cid);
	memcpy(hdr + sizeof(struct quichdr), cid->data, cid->len);
	quic_mp_cid_sent(ids, 1, &skb);
	KUNIT_EXPECT_TRUE(test, quic_conn_id_token_exists(ids, next));
	quic_conn_id_set_token(cid, zero);
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, zero));
}

/* Feed a complete wire frame through the normal dispatcher. Only the skb
 * control block is used by these frame handlers.
 */
static int mp_receive(struct sock *sk, u8 level, u8 slot, u8 *data, u16 len,
		      struct quic_skb_cb *cb)
{
	struct sk_buff skb = {};
	struct quic_frame frame = {
		.level = level,
		.path = slot,
		.data = data,
		.len = len,
		.skb = &skb,
	};
	int ret;

	quic_packet(sk)->path_id = quic_mp_path_id(slot);
	QUIC_SKB_CB(&skb)->path_id = quic_mp_path_id(slot);
	ret = quic_frame_process(sk, &frame, GFP_KERNEL);
	if (cb)
		*cb = *QUIC_SKB_CB(&skb);
	return ret;
}

#define MP_VIOLATION QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION
#define mp_receive_app(sk, data, cb) \
	mp_receive(sk, QUIC_CRYPTO_APP, 0, (data), sizeof(data), cb)

static void mp_frame_level_test(struct kunit *test)
{
	static const u16 types[] = {
		QUIC_FRAME_PATH_ACK, QUIC_FRAME_PATH_ACK_ECN,
		QUIC_FRAME_PATH_ABANDON, QUIC_FRAME_PATH_STATUS_BACKUP,
		QUIC_FRAME_PATH_STATUS_AVAILABLE,
		QUIC_FRAME_PATH_NEW_CONNECTION_ID,
		QUIC_FRAME_PATH_RETIRE_CONNECTION_ID, QUIC_FRAME_MAX_PATH_ID,
		QUIC_FRAME_PATHS_BLOCKED, QUIC_FRAME_PATH_CIDS_BLOCKED,
	};
	struct sock *sk = test->priv;
	struct quic_skb_cb cb;
	u8 buf[8], level;
	int i, len, ret;

	for (i = 0; i < ARRAY_SIZE(types); i++) {
		len = quic_put_var(buf, types[i]) - buf;
		for (level = 0; level < QUIC_CRYPTO_MAX; level++) {
			quic_paths(sk)->multipath_enabled =
				level != QUIC_CRYPTO_APP;
			ret = mp_receive(sk, level, 0, buf, len, &cb);
			KUNIT_EXPECT_EQ(test, ret, -EINVAL);
			KUNIT_EXPECT_EQ(test, cb.errframe, types[i]);
			KUNIT_EXPECT_EQ(test, cb.errcode, MP_VIOLATION);
		}
	}

	/* Unknown types must not alias valid entries after narrowing to u16. */
	len = quic_put_var(buf, BIT(16) | QUIC_FRAME_PATH_ACK) - buf;
	ret = mp_receive(sk, 0, 0, buf, len, &cb);
	KUNIT_EXPECT_EQ(test, ret, -EPROTONOSUPPORT);
	KUNIT_EXPECT_EQ(test, cb.errcode,
			QUIC_TRANSPORT_ERROR_FRAME_ENCODING);
}

static void mp_transport_param_test(struct kunit *test)
{
	const u16 type = QUIC_TRANSPORT_PARAM_INITIAL_MAX_PATH_ID;
	struct quic_transport_param param = {};
	struct sock *sk = test->priv;
	struct quic_conn_id *cid;
	u8 data[64], *p = data;
	u32 len;
	int err;

	cid = quic_conn_id_active(quic_dest(sk), 0);
	sk->sk_max_ack_backlog = 1;
	*p++ = QUIC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID;
	*p++ = cid->len;
	p = quic_put_data(p, cid->data, cid->len);
	len = p - data;
	p = quic_put_param(p, type, U32_MAX);
	err = quic_frame_parse_transport_params_ext(sk, &param, data, p - data);
	KUNIT_EXPECT_EQ(test, err, 0);
	KUNIT_EXPECT_TRUE(test, param.initial_max_path_id_set);
	KUNIT_EXPECT_EQ(test, param.initial_max_path_id, U32_MAX);
	p = quic_put_param(p, type, 0);
	err = quic_frame_parse_transport_params_ext(sk, &param, data, p - data);
	KUNIT_EXPECT_EQ(test, err, -EINVAL);
	p = quic_put_param(data + len, type, BIT_ULL(32));
	err = quic_frame_parse_transport_params_ext(sk, &param, data, p - data);
	KUNIT_EXPECT_EQ(test, err, -EINVAL);
	err = quic_frame_parse_transport_params_ext(sk, &param, data,
						    p - data - 1);
	KUNIT_EXPECT_EQ(test, err, -EINVAL);
	sk->sk_max_ack_backlog = 0;
}

static void mp_control_test(struct kunit *test)
{
	static const struct {
		u16 type;
		u64 first;
		u64 second;
		int err;
	} cases[] = {
		{ QUIC_FRAME_MAX_PATH_ID, 0, 0, -EINVAL },
		{ QUIC_FRAME_MAX_PATH_ID, 3 },
		{ QUIC_FRAME_MAX_PATH_ID, 2 },
		{ QUIC_FRAME_MAX_PATH_ID, BIT_ULL(32), 0, -EINVAL },
		{ QUIC_FRAME_PATHS_BLOCKED, 3 },
		{ QUIC_FRAME_PATHS_BLOCKED, 4, 0, -EINVAL },
		{ QUIC_FRAME_PATH_CIDS_BLOCKED, 1, 0 },
		{ QUIC_FRAME_PATH_CIDS_BLOCKED, 1, 3, -EINVAL },
		{ QUIC_FRAME_PATH_CIDS_BLOCKED, 0, 1 },
		{ QUIC_FRAME_PATH_STATUS_BACKUP, 1, 64 },
		{ QUIC_FRAME_PATH_STATUS_AVAILABLE, 1, 64 },
		{ QUIC_FRAME_PATH_STATUS_AVAILABLE, 1, 63 },
	};
	struct quic_transport_param param = {
		.initial_max_path_id_set = 1,
		.initial_max_path_id = 1,
		.remote = 1,
	};
	struct quic_path_group *paths = quic_paths(test->priv);
	struct quic_path *path = quic_mp_path(paths, 1);
	u8 available[] = { 0x7e, 0x77, 1, 0x40, 65 };
	struct sock *sk = test->priv;
	struct quic_skb_cb cb;
	int i, ret;

	KUNIT_ASSERT_EQ(test, quic_path_set_param(paths, &param), 0);
	KUNIT_EXPECT_EQ(test, paths->max_path_id, 1);
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		u64 args[] = { cases[i].first, cases[i].second };
		struct quic_frame *frame;

		frame = quic_frame_create(sk, cases[i].type, args, GFP_KERNEL);
		KUNIT_ASSERT_NOT_ERR_OR_NULL(test, frame);
		ret = mp_receive(sk, QUIC_CRYPTO_APP, 0, frame->data,
				 frame->len, &cb);
		quic_frame_ack(sk, frame, GFP_KERNEL);
		KUNIT_EXPECT_EQ_MSG(test, ret, cases[i].err, "case %d", i);
		if (cases[i].err) {
			KUNIT_EXPECT_EQ(test, cb.errframe, cases[i].type);
			KUNIT_EXPECT_EQ(test, cb.errcode, MP_VIOLATION);
		}
	}
	KUNIT_EXPECT_EQ(test, paths->max_path_id, 3);
	KUNIT_EXPECT_EQ(test, paths->remote_max_path_id, 3);
	KUNIT_EXPECT_TRUE(test, path->peer_status_seen);
	KUNIT_EXPECT_TRUE(test, path->peer_backup);
	KUNIT_EXPECT_EQ(test, path->peer_status_seq, 64);
	KUNIT_EXPECT_FALSE(test, quic_mp_path(paths, 0)->peer_status_seen);
	ret = mp_receive(sk, 0, 0, available, sizeof(available) - 1, &cb);
	KUNIT_EXPECT_EQ(test, ret, -EINVAL);
	KUNIT_EXPECT_TRUE(test, path->peer_backup);
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, available, &cb), 0);
	KUNIT_EXPECT_FALSE(test, path->peer_backup);
	KUNIT_EXPECT_EQ(test, path->peer_status_seq, 65);
}

static void mp_cid_frame_test(struct kunit *test)
{
	u8 add[7 + QUIC_CONN_ID_TOKEN_LEN] = { 0x7e, 0x78, 1, 0, 0, 1, 42, 7 };
	struct quic_conn_id_set *ids = quic_dest(test->priv);
	u8 retire[] = { 0x7e, 0x79, 1, 0 };
	struct sock *sk = test->priv;
	struct quic_frame *frame;
	struct quic_skb_cb cb;

	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, add, NULL), 0);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 1);
	add[3] = 2;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, add, &cb), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb.errcode,
			QUIC_TRANSPORT_ERROR_CONNECTION_ID_LIMIT);
	add[3] = 1;
	add[4] = 1;
	add[6]++;
	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, add, NULL), 0);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 1);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 1), 1);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 0), 0);
	frame = list_first_entry_or_null(&quic_outq(sk)->control_list,
					 struct quic_frame, list);
	KUNIT_ASSERT_NOT_NULL(test, frame);
	KUNIT_ASSERT_EQ(test, frame->len, sizeof(retire));
	KUNIT_EXPECT_MEMEQ(test, frame->data, retire, sizeof(retire));
	add[2] = 4;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, add, &cb), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb.errcode, MP_VIOLATION);

	ids = quic_source(sk);
	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, 0), 0);
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, retire, &cb), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb.errcode, MP_VIOLATION);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 1);
	quic_mp_path(quic_paths(sk), 1)->abandoned = 1;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, retire, NULL), 0);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 0);
	KUNIT_EXPECT_EQ(test, ids->use_count[0], 1);
	KUNIT_EXPECT_PTR_EQ(test, ids->path_active[1], NULL);
}

static void mp_cid_replenish_test(struct kunit *test)
{
	struct quic_conn_id_set *ids = quic_source(test->priv);
	u8 retire[] = { 0x7e, 0x79, 1, 0 };
	struct sock *sk = test->priv;
	struct quic_crypto *crypto;
	struct quic_conn_id *cid;
	struct quic_skb_cb cb;
	int err;

	crypto = quic_crypto(sk, QUIC_CRYPTO_INITIAL);
	cid = quic_conn_id_active(quic_dest(sk), 0);
	err = quic_crypto_initial_keys_install(crypto, cid, QUIC_VERSION_V1,
					       false);
	KUNIT_ASSERT_EQ(test, err, 0);
	KUNIT_ASSERT_EQ(test, quic_mp_init_conn_ids(sk, GFP_KERNEL), 0);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 2);
	KUNIT_EXPECT_EQ(test, ids->use_count[2], 2);
	/* The containing packet uses sequence 0 on its own path. */
	err = mp_receive(sk, 0, quic_mp_slot(1), retire, sizeof(retire), &cb);
	KUNIT_EXPECT_EQ(test, err, -EINVAL);
	KUNIT_EXPECT_EQ(test, cb.errcode, MP_VIOLATION);
	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, retire, NULL), 0);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 1), 1);
	KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, 1), 2);
	KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, 2), 1);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 2);
	KUNIT_EXPECT_EQ(test, ids->use_count[0], 1);
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, retire, NULL), 0);
	KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, 1), 2);
}

static void mp_abandon_test(struct kunit *test)
{
	u8 challenge[1 + QUIC_PATH_ENTROPY_LEN] = { QUIC_FRAME_PATH_CHALLENGE };
	struct list_head *head = &quic_outq(test->priv)->control_list;
	struct quic_conn_id_set *ids = quic_dest(test->priv);
	u8 retire[] = { QUIC_FRAME_RETIRE_CONNECTION_ID, 0 };
	u8 token[QUIC_CONN_ID_TOKEN_LEN] = { 1, 2 };
	u8 abandon[] = { 0x7e, 0x75, 0, 0 };
	struct sock *sk = test->priv;
	struct quic_frame *reply;

	KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 0, 1), 0);
	KUNIT_ASSERT_NOT_NULL(test, quic_conn_id_find(ids, 0, 1));
	quic_conn_id_set_active(ids, quic_conn_id_find(ids, 0, 1));
	/* Pre-issued CIDs alone do not make path 1 usable. */
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 2, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 2, 0), 0);
	quic_mp_path(quic_paths(sk), 2)->used = 1;
	quic_mp_path(quic_paths(sk), 2)->validated = 1;
	/* The pending PATH_RESPONSE must not be moved to path 2. */
	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, challenge, NULL), 0);
	KUNIT_ASSERT_TRUE(test, list_is_singular(head));
	KUNIT_ASSERT_TRUE(test, quic_conn_id_token_exists(ids, token));
	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, abandon, NULL), 0);
	KUNIT_EXPECT_FALSE(test, quic_conn_id_token_exists(ids, token));
	KUNIT_EXPECT_EQ(test, ids->use_count[0], 0);
	KUNIT_EXPECT_EQ(test, quic_conn_id_last_number(ids, 0), U32_MAX);
	KUNIT_EXPECT_TRUE(test, quic_mp_path(quic_paths(sk), 0)->abandoned);
	KUNIT_EXPECT_EQ(test, mp_receive(sk, 0, quic_mp_slot(2), retire,
					 sizeof(retire), NULL), 0);
	reply = list_first_entry_or_null(head, struct quic_frame, list);
	KUNIT_ASSERT_NOT_NULL(test, reply);
	KUNIT_EXPECT_EQ(test, reply->type, QUIC_FRAME_PATH_ABANDON);
	KUNIT_EXPECT_EQ(test, (u8)reply->path, quic_mp_slot(2));
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, abandon, NULL), 0);
	KUNIT_EXPECT_TRUE(test, list_is_singular(head));
	KUNIT_EXPECT_EQ(test, quic_mp_prepare_path(sk, 0), -EHOSTUNREACH);
}

static void mp_probe_timeout_test(struct kunit *test)
{
	struct list_head *head = &quic_outq(test->priv)->control_list;
	struct quic_path_group *paths = quic_paths(test->priv);
	struct quic_path *path = quic_mp_path(paths, 1);
	u8 retire[] = { 0x7e, 0x79, 1, 0 };
	struct sock *sk = test->priv;
	struct quic_frame *frame;

	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	path->used = 1;
	path->validation_probes = QUIC_MP_MAX_PATH_PROBES;
	path->expires = 1;
	KUNIT_ASSERT_TRUE(test, quic_mp_retransmit_probe(sk, GFP_KERNEL));
	KUNIT_EXPECT_TRUE(test, path->abandoned);
	KUNIT_EXPECT_GT(test, path->expires, quic_ktime_get_us());
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_active(quic_dest(sk), 1), NULL);
	frame = list_first_entry_or_null(head, struct quic_frame, list);
	KUNIT_ASSERT_NOT_NULL(test, frame);
	KUNIT_EXPECT_EQ(test, frame->type, QUIC_FRAME_PATH_ABANDON);
	KUNIT_EXPECT_EQ(test, (u8)frame->path, 0);
	KUNIT_EXPECT_FALSE(test, quic_mp_retransmit_probe(sk, GFP_KERNEL));
	KUNIT_EXPECT_TRUE(test, list_is_singular(head));

	/* A retransmitted PATH_RETIRE_CONNECTION_ID can outlive draining. */
	path->expires = 1;
	KUNIT_ASSERT_FALSE(test, quic_mp_retransmit_probe(sk, GFP_KERNEL));
	KUNIT_ASSERT_EQ(test, quic_conn_id_first_number(quic_source(sk), 1),
			U32_MAX);
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, retire, NULL), 0);
	KUNIT_EXPECT_TRUE(test, list_is_singular(head));
	retire[2] = 2;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, retire, NULL), -EINVAL);
}

static void mp_cid_wait_test(struct kunit *test)
{
	u8 challenge[1 + QUIC_PATH_ENTROPY_LEN] = { QUIC_FRAME_PATH_CHALLENGE };
	struct quic_path *path = quic_mp_path(quic_paths(test->priv), 1);
	struct list_head *head = &quic_outq(test->priv)->control_list;
	struct sock *sk = test->priv;
	struct quic_frame *frame;
	u8 slot = quic_mp_slot(1);

	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	path->used = 1;
	KUNIT_ASSERT_EQ(test, mp_receive(sk, QUIC_CRYPTO_APP, slot, challenge,
					 sizeof(challenge), NULL), 0);
	path->expires = 1;
	KUNIT_ASSERT_TRUE(test, quic_mp_retransmit_probe(sk, GFP_KERNEL));
	KUNIT_EXPECT_EQ(test, path->validation_probes, 0);
	KUNIT_EXPECT_EQ(test, path->cid_waits, 1);
	KUNIT_ASSERT_EQ(test, list_count_nodes(head), 2);
	list_for_each_entry(frame, head, list) {
		if (frame->type == QUIC_FRAME_PATH_RESPONSE) {
			KUNIT_EXPECT_EQ(test, (u8)frame->path, slot);
		} else {
			KUNIT_EXPECT_EQ(test, frame->type,
					QUIC_FRAME_PATH_CIDS_BLOCKED);
			KUNIT_EXPECT_EQ(test, (u8)frame->path, 0);
		}
	}

	path->cid_waits = QUIC_MP_MAX_PATH_PROBES;
	path->expires = 1;
	KUNIT_ASSERT_TRUE(test, quic_mp_retransmit_probe(sk, GFP_KERNEL));
	KUNIT_EXPECT_TRUE(test, path->abandoned);
	KUNIT_ASSERT_TRUE(test, list_is_singular(head));
	frame = list_first_entry(head, struct quic_frame, list);
	KUNIT_EXPECT_EQ(test, frame->type, QUIC_FRAME_PATH_ABANDON);
	KUNIT_EXPECT_EQ(test, (u8)frame->path, 0);
	KUNIT_ASSERT_EQ(test, frame->len, 5);
	KUNIT_EXPECT_EQ(test, frame->data[3], 0x7e);
	KUNIT_EXPECT_EQ(test, frame->data[4], 0x77);
}

static void mp_validation_test(struct kunit *test)
{
	struct quic_path_group *paths = quic_paths(test->priv);
	struct quic_packet *packet = quic_packet(test->priv);
	struct quic_path *path = quic_mp_path(paths, 1);
	u8 entropy[QUIC_PATH_ENTROPY_LEN] = { 1 };
	struct sk_buff skb = { .len = 1200 };
	struct sock *sk = test->priv;
	struct quic_pnspace *space;
	u8 slot = quic_mp_slot(1);
	struct quic_conn_id *cid;
	struct quic_skb_cb *cb;

	cb = QUIC_SKB_CB(&skb);
	KUNIT_EXPECT_EQ(test, quic_mp_path_id(1), 0);
	KUNIT_EXPECT_EQ(test, quic_mp_prepare_path(sk, 1), -EAGAIN);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	cid = quic_conn_id_active(quic_source(sk), 1);
	KUNIT_ASSERT_NOT_NULL(test, cid);
	cb->path_id = quic_conn_id_path_id(cid);
	space = quic_mp_recv_path(sk, cb, GFP_ATOMIC);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, space);
	KUNIT_EXPECT_EQ(test, space->path_id, 1);
	KUNIT_EXPECT_EQ(test, packet->path_id, 1);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	KUNIT_EXPECT_EQ(test, quic_mp_prepare_path(sk, 1), 0);
	KUNIT_EXPECT_PTR_EQ(test, space,
			    quic_pnspace(sk, QUIC_CRYPTO_APP, 1));

	sk->sk_max_ack_backlog = 1;
	packet->saddr.v4.sin_port = htons(1234);
	packet->daddr.v4.sin_port = htons(4321);
	quic_mp_update_addrs(sk, &skb);
	KUNIT_EXPECT_EQ(test, cb->path, slot);
	KUNIT_EXPECT_EQ(test, path->saddr.v4.sin_port, htons(4321));
	KUNIT_EXPECT_EQ(test, path->daddr.v4.sin_port, htons(1234));
	KUNIT_EXPECT_EQ(test, path->ampl_rcvlen, skb.len);
	path->ampl_sndlen = 2400;
	KUNIT_EXPECT_FALSE(test, quic_mp_ampl_blocked(paths, slot, 1200));
	KUNIT_EXPECT_TRUE(test, quic_mp_ampl_blocked(paths, slot, 1201));
	KUNIT_EXPECT_TRUE(test, path->blocked);
	path->used = 1;
	path->expires = U64_MAX;
	path->validation_probes = QUIC_MP_MAX_PATH_PROBES;
	KUNIT_EXPECT_FALSE(test, quic_mp_retransmit_probe(sk, GFP_KERNEL));
	quic_mp_recv_response(sk, slot, entropy);
	KUNIT_EXPECT_FALSE(test, path->validated);
	memcpy(path->entropy, entropy, sizeof(entropy));
	quic_mp_recv_response(sk, slot, entropy);
	KUNIT_EXPECT_TRUE(test, path->validated);
	KUNIT_EXPECT_EQ(test, path->expires, 0);
	KUNIT_EXPECT_FALSE(test, path->blocked);
	KUNIT_EXPECT_FALSE(test, quic_mp_ampl_blocked(paths, slot, 1201));
	quic_mp_update_addrs(sk, &skb);
	KUNIT_EXPECT_EQ(test, path->ampl_rcvlen, skb.len);
	sk->sk_max_ack_backlog = 0;

	path->abandoned = 1;
	cb->errcode = 0;
	space = quic_mp_recv_path(sk, cb, GFP_ATOMIC);
	KUNIT_EXPECT_EQ(test, PTR_ERR_OR_ZERO(space), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb->errcode, 0);
	path->abandoned = 0;

	paths->local_max_path_id = 0;
	space = quic_mp_recv_path(sk, cb, GFP_ATOMIC);
	KUNIT_EXPECT_EQ(test, PTR_ERR_OR_ZERO(space), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb->errcode, MP_VIOLATION);
}

static void mp_stream_defer_test(struct kunit *test)
{
	struct quic_stream_table streams = {};
	struct quic_stream a = {}, b = {};
	u32 deferred = 0;

	streams.send.streams_bidi = 1;
	streams.recv.streams_uni = 1;
	KUNIT_EXPECT_FALSE(test, quic_stream_defer(&streams, &a, &deferred));
	KUNIT_EXPECT_FALSE(test, a.send.deferred);
	KUNIT_EXPECT_EQ(test, deferred, 0);

	streams.recv.streams_bidi = 1;
	KUNIT_EXPECT_TRUE(test, quic_stream_defer(&streams, &a, &deferred));
	KUNIT_EXPECT_TRUE(test, a.send.deferred);
	KUNIT_EXPECT_FALSE(test, b.send.deferred);
	KUNIT_EXPECT_FALSE(test, quic_stream_defer(&streams, &b, &deferred));
	KUNIT_EXPECT_EQ(test, deferred, 1);
}

static void mp_recovery_test(struct kunit *test)
{
	u8 level = QUIC_CRYPTO_HANDSHAKE;
	struct sock *sk = test->priv;
	struct quic_pnspace *a, *b;
	struct quic_cong *ca, *cb;
	u32 id = 0;
	int i;

	KUNIT_EXPECT_NULL(test, quic_pnspace(sk, QUIC_CRYPTO_APP, 1));
	KUNIT_EXPECT_PTR_EQ(test, quic_cong(sk, 2), quic_cong(sk, 0));
	KUNIT_EXPECT_EQ(test, quic_mp_prepare_path(sk, QUIC_MP_MAX_PATHS),
			-EAGAIN);
	for (i = 1; i <= 2; i++) {
		KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), i, 0), 0);
		KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), i, 0), 0);
		KUNIT_ASSERT_EQ(test, quic_mp_prepare_path(sk, i), 0);
	}
	a = quic_pnspace(sk, QUIC_CRYPTO_APP, 1);
	b = quic_pnspace(sk, QUIC_CRYPTO_APP, 2);
	ca = quic_cong(sk, 1);
	cb = quic_cong(sk, 2);
	KUNIT_ASSERT_NOT_NULL(test, a);
	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_EXPECT_PTR_NE(test, a, b);
	KUNIT_EXPECT_PTR_NE(test, ca, cb);
	KUNIT_EXPECT_PTR_NE(test, ca, quic_cong(sk, 0));
	KUNIT_EXPECT_PTR_NE(test, cb, quic_cong(sk, 0));
	KUNIT_EXPECT_PTR_EQ(test, quic_pnspace(sk, QUIC_CRYPTO_INITIAL, 1),
			    quic_pnspace(sk, QUIC_CRYPTO_INITIAL, 0));
	KUNIT_EXPECT_PTR_EQ(test, quic_pnspace(sk, level, 1),
			    quic_pnspace(sk, level, 0));
	KUNIT_EXPECT_PTR_EQ(test, quic_pnspace(sk, QUIC_CRYPTO_EARLY, 1), a);
	KUNIT_EXPECT_EQ(test, quic_outq_window(sk), quic_cong(sk, 0)->window +
			ca->window + cb->window);
	quic_outq_sync_window(sk);
	KUNIT_EXPECT_EQ(test, READ_ONCE(sk->sk_sndbuf),
			min_t(u64, (u64)quic_outq_window(sk) * 4,
			      READ_ONCE(sysctl_quic_wmem[2])));

	a->loss_time = 300;
	b->loss_time = 200;
	quic_pnspace(sk, QUIC_CRYPTO_HANDSHAKE, 0)->loss_time = 100;
	KUNIT_EXPECT_EQ(test, quic_outq_get_loss_time(sk, &level, &id), 100);
	KUNIT_EXPECT_EQ(test, level, QUIC_CRYPTO_HANDSHAKE);
	KUNIT_EXPECT_EQ(test, id, 0);
	quic_pnspace(sk, QUIC_CRYPTO_HANDSHAKE, 0)->loss_time = 0;
	KUNIT_EXPECT_EQ(test, quic_outq_get_loss_time(sk, &level, &id), 200);
	KUNIT_EXPECT_EQ(test, level, QUIC_CRYPTO_APP);
	KUNIT_EXPECT_EQ(test, id, 2);

	a->loss_time = 0;
	b->loss_time = 0;
	quic_outq(sk)->max_ack_delay = 10;
	ca->pto = 100;
	cb->pto = 150;
	a->inflight = 1200;
	b->inflight = 1200;
	a->last_sent_time = 1000;
	b->last_sent_time = 1000;
	quic_outq(sk)->inflight = a->inflight + b->inflight;
	/* Application PTO is disabled until the handshake is confirmed. */
	KUNIT_EXPECT_EQ(test, quic_outq_get_pto_time(sk, &level, &id), 0);
	sk->sk_state = QUIC_SS_ESTABLISHED;
	KUNIT_EXPECT_EQ(test, quic_outq_get_pto_time(sk, &level, &id), 1110);
	KUNIT_EXPECT_EQ(test, id, 1);
	a->pto_count = 1;
	KUNIT_EXPECT_EQ(test, quic_outq_get_pto_time(sk, &level, &id), 1160);
	KUNIT_EXPECT_EQ(test, id, 2);
	b->inflight = 0;
	quic_outq(sk)->inflight = a->inflight;
	KUNIT_EXPECT_EQ(test, quic_outq_get_pto_time(sk, &level, &id), 1220);
	KUNIT_EXPECT_EQ(test, id, 1);
	a->inflight = 0;
	quic_outq(sk)->inflight = 0;
	sk->sk_state = QUIC_SS_CLOSED;

	/* Saturate the aggregate even if a path exceeds its growth cap. */
	ca->window = U32_MAX;
	KUNIT_EXPECT_EQ(test, quic_outq_window(sk), U32_MAX);
	quic_outq_sync_window(sk);
	KUNIT_EXPECT_EQ(test, READ_ONCE(sk->sk_sndbuf),
			READ_ONCE(sysctl_quic_wmem[2]));
}

static void mp_ecn_test(struct kunit *test)
{
	u8 ack_ecn[] = { QUIC_FRAME_PATH_ACK_ECN, 0, 0, 0, 0, 0, 1, 0, 0 };
	struct quic_path_group *paths = quic_paths(test->priv);
	u8 ack[] = { QUIC_FRAME_PATH_ACK, 1, 0, 0, 0, 0 };
	struct quic_packet_sent *sent;
	struct sock *sk = test->priv;
	struct quic_pnspace *space;
	int i;

	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, quic_mp_prepare_path(sk, 1), 0);
	for (i = 0; i < 3; i++) {
		sent = kzalloc_obj(*sent);
		KUNIT_ASSERT_NOT_NULL(test, sent);
		sent->path_id = !!i;
		space = quic_pnspace(sk, QUIC_CRYPTO_APP, sent->path_id);
		sent->number = space->next_pn++;
		sent->ecn = INET_ECN_ECT_0;
		quic_mp_path(paths, sent->path_id)->ecn_probes++;
		sent->len = 100;
		sent->sent_time = quic_ktime_get_us() - 1000;
		quic_cong(sk, sent->path_id)->time = quic_ktime_get_us();
		space->inflight += sent->len;
		quic_outq(sk)->inflight += sent->len;
		quic_outq_packet_sent_tail(sk, sent);
	}

	/* Path 1 omits ECN counts. Its failure must spare path 0's probe. */
	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, ack, NULL), 0);
	KUNIT_EXPECT_FALSE(test, sent->ecn);
	space = quic_pnspace(sk, QUIC_CRYPTO_APP, 0);
	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, ack_ecn, NULL), 0);
	KUNIT_EXPECT_TRUE(test, quic_pnspace_has_ecn_acked(space));
	KUNIT_EXPECT_TRUE(test, paths->path[0].ecn_enabled);
	KUNIT_EXPECT_EQ(test, paths->path[0].ecn_probes, 1);

	/* A late ACK must not re-enable ECT on the failed path. */
	ack_ecn[1] = 1;
	ack_ecn[2] = 1;
	KUNIT_ASSERT_EQ(test, mp_receive_app(sk, ack_ecn, NULL), 0);
	KUNIT_EXPECT_EQ(test, quic_mp_path(paths, 1)->ecn_probes, U8_MAX);
	KUNIT_EXPECT_FALSE(test, quic_mp_path(paths, 1)->ecn_enabled);
	KUNIT_EXPECT_TRUE(test, paths->path[0].ecn_enabled);
}

static void mp_ack_test(struct kunit *test)
{
	struct quic_outqueue *outq = quic_outq(test->priv);
	struct quic_pnspace *space, *base;
	struct quic_packet_sent *sent;
	struct sock *sk = test->priv;
	struct quic_frame *ack;
	int i;

	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, quic_mp_prepare_path(sk, 1), 0);
	base = quic_pnspace(sk, QUIC_CRYPTO_APP, 0);
	space = quic_pnspace(sk, QUIC_CRYPTO_APP, 1);
	KUNIT_ASSERT_NOT_NULL(test, base);
	KUNIT_ASSERT_NOT_NULL(test, space);
	KUNIT_EXPECT_PTR_NE(test, base, space);
	space->time = quic_ktime_get_us();
	quic_cong(sk, 1)->time = space->time;
	KUNIT_ASSERT_EQ(test, quic_pnspace_mark(space, 0, GFP_KERNEL), 0);
	KUNIT_EXPECT_TRUE(test, quic_pnspace_new_gap(space, 2));
	KUNIT_ASSERT_EQ(test, quic_pnspace_mark(space, 2, GFP_KERNEL), 0);
	KUNIT_EXPECT_FALSE(test, quic_pnspace_new_gap(space, 3));
	space->ecn_count[QUIC_ECN_LOCAL][QUIC_ECN_ECT0] = 1;
	/* Without application keys, the timer marks the ACK for later TX. */
	space->sack_pending = 1;
	quic_inq(sk)->sack_flag = QUIC_SACK_FLAG_APP;
	sk->sk_state = QUIC_SS_ESTABLISHED;
	quic_timer_sack_handler(sk);
	quic_timer_stop(sk, QUIC_TIMER_IDLE);
	sk->sk_state = QUIC_SS_CLOSED;
	KUNIT_EXPECT_FALSE(test, space->sack_pending);
	KUNIT_EXPECT_FALSE(test, base->need_sack);
	quic_outq_send_acks(sk, QUIC_CRYPTO_HANDSHAKE, GFP_KERNEL);
	KUNIT_EXPECT_TRUE(test, space->need_sack);
	quic_outq_send_acks(sk, QUIC_CRYPTO_APP, GFP_KERNEL);
	KUNIT_EXPECT_FALSE(test, space->need_sack);
	ack = list_first_entry_or_null(&outq->control_list,
				       struct quic_frame, list);
	KUNIT_ASSERT_NOT_NULL(test, ack);
	KUNIT_EXPECT_EQ(test, ack->type, QUIC_FRAME_PATH_ACK_ECN);
	KUNIT_EXPECT_EQ(test, (u8)ack->path, quic_mp_slot(1));
	KUNIT_EXPECT_EQ(test, (u8)ack->path_id, 1);
	KUNIT_EXPECT_FALSE(test, quic_frame_ack_eliciting(ack->type));

	/* Same packet number on two paths. ACK 0 and 2 on path 1, leaving
	 * packet 1 in the gap and packet 2 on path 0 outstanding.
	 */
	for (i = 0; i < 4; i++) {
		struct quic_pnspace *pn = i < 3 ? space : base;

		sent = kzalloc_obj(*sent);
		KUNIT_ASSERT_NOT_NULL(test, sent);
		sent->number = i < 3 ? i : 2;
		sent->sent_time = space->time - 1000;
		sent->path_id = pn->path_id;
		sent->len = 100;
		pn->next_pn = 3;
		pn->inflight += sent->len;
		outq->inflight += sent->len;
		quic_outq_packet_sent_tail(sk, sent);
	}
	KUNIT_ASSERT_EQ(test, mp_receive(sk, 0, 0, ack->data, ack->len, NULL),
			0);
	KUNIT_EXPECT_EQ(test, space->max_pn_acked_seen, 2);
	KUNIT_EXPECT_EQ(test, space->ecn_count[QUIC_ECN_PEER][QUIC_ECN_ECT0],
			1);
	KUNIT_EXPECT_EQ(test, base->max_pn_acked_seen, -1);
	KUNIT_EXPECT_EQ(test, space->inflight, 100);
	KUNIT_EXPECT_EQ(test, outq->inflight, 200);
	space->max_pn_acked_seen = 4;
	quic_outq_retransmit_mark(sk, QUIC_CRYPTO_APP, 1);
	KUNIT_EXPECT_EQ(test, space->inflight, 0);
	KUNIT_EXPECT_EQ(test, outq->inflight, 100);
	KUNIT_EXPECT_EQ(test, base->inflight, 100);

	/* A PATH_ACK can use path 0 while path 1 lacks a destination CID. */
	quic_conn_id_retire(quic_dest(sk), 1, 0);
	space->need_sack = 1;
	quic_outq_send_acks(sk, QUIC_CRYPTO_APP, GFP_KERNEL);
	KUNIT_ASSERT_EQ(test, list_count_nodes(&outq->control_list), 2);
	ack = list_last_entry(&outq->control_list, struct quic_frame, list);
	KUNIT_EXPECT_EQ(test, (u8)ack->path_id, 1);
	KUNIT_EXPECT_EQ(test, (u8)ack->path, 0);

	/* A late ACK for an abandoned path can travel on path 0. */
	quic_mp_path(quic_paths(sk), 1)->abandoned = 1;
	KUNIT_EXPECT_EQ(test, quic_outq_window(sk), quic_cong(sk, 0)->window);
	space->ecn_count[QUIC_ECN_LOCAL][QUIC_ECN_ECT0] = 0;
	space->need_sack = 1;
	quic_outq_send_acks(sk, QUIC_CRYPTO_APP, GFP_KERNEL);
	KUNIT_ASSERT_EQ(test, list_count_nodes(&outq->control_list), 3);
	ack = list_last_entry(&outq->control_list, struct quic_frame, list);
	KUNIT_EXPECT_EQ(test, ack->type, QUIC_FRAME_PATH_ACK);
	KUNIT_EXPECT_EQ(test, (u8)ack->path_id, 1);
	KUNIT_EXPECT_EQ(test, (u8)ack->path, 0);
}

static void mp_invalid_ack_test(struct kunit *test)
{
	u8 late[] = { QUIC_FRAME_PATH_ACK, 0, 1, 0, 0, 0, QUIC_FRAME_PING };
	u8 ack[] = { QUIC_FRAME_PATH_ACK, 2, 0, 0, 0, 0 };
	struct sock *sk = test->priv;
	struct quic_skb_cb cb;

	/* A legal ID may not have a packet number space yet. */
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, ack, NULL), 0);
	ack[1] = 4;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, ack, &cb), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb.errcode, MP_VIOLATION);
	ack[1] = 0;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, ack, &cb), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb.errcode, MP_VIOLATION);
	quic_pnspace(sk, QUIC_CRYPTO_APP, 0)->next_pn = 1;
	ack[5] = 1;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, ack, &cb), -EINVAL);
	KUNIT_EXPECT_EQ(test, cb.errcode,
			QUIC_TRANSPORT_ERROR_FRAME_ENCODING);

	/* Ignore a late ACK, but continue parsing the following PING. */
	quic_paths(sk)->path[0].abandoned = 1;
	quic_packet(sk)->ack_eliciting = 0;
	KUNIT_EXPECT_EQ(test, mp_receive_app(sk, late, NULL), 0);
	KUNIT_EXPECT_TRUE(test, quic_packet(sk)->ack_eliciting);
}

/* Protect identical short packets with the same key and packet number. */
static int mp_protect(struct quic_crypto *crypto, u32 tx_path, u32 rx_path)
{
	struct sk_buff *skb = alloc_skb(32 + QUIC_TAG_LEN, GFP_KERNEL);
	struct quic_skb_cb *cb;
	int err;

	if (!skb)
		return -ENOMEM;
	skb_put_zero(skb, 32);
	quic_hdr(skb)->fixed = 1;
	cb = QUIC_SKB_CB(skb);
	memset(cb, 0, sizeof(*cb));
	cb->sync = 1;
	cb->number_offset = sizeof(struct quichdr) + QUIC_CONN_ID_DEF_LEN;
	cb->number_len = 1;
	err = quic_crypto_encrypt(crypto, skb, tx_path, GFP_KERNEL);
	if (!err) {
		cb->number_len = 0;
		cb->length = skb->len - cb->number_offset;
		err = quic_crypto_decrypt(crypto, skb, rx_path, GFP_KERNEL);
	}
	kfree_skb(skb);
	return err;
}

static void mp_nonce_test(struct kunit *test)
{
	struct quic_crypto *crypto = quic_crypto(test->priv, QUIC_CRYPTO_APP);
	struct quic_crypto_secret secret = { .type = TLS_CIPHER_AES_GCM_128 };
	int err;

	err = quic_crypto_set_secret(crypto, &secret, QUIC_VERSION_V1);
	KUNIT_ASSERT_EQ(test, err, 0);
	secret.send = 1;
	err = quic_crypto_set_secret(crypto, &secret, QUIC_VERSION_V1);
	KUNIT_ASSERT_EQ(test, err, 0);
	KUNIT_EXPECT_EQ(test, mp_protect(crypto, 0, 0), 0);
	KUNIT_EXPECT_EQ(test, mp_protect(crypto, 1, 1), 0);
	KUNIT_EXPECT_EQ(test, mp_protect(crypto, 2, 1), -EBADMSG);
	KUNIT_EXPECT_EQ(test, mp_protect(crypto, 3, 0), -EBADMSG);
}

static void mp_cid_hole_test(struct kunit *test)
{
	struct quic_conn_id_set *ids = quic_source(test->priv);
	u64 type, path_id, seqno, prior;
	struct sock *sk = test->priv;
	struct quic_crypto *crypto;
	struct quic_frame *frame;
	struct quic_conn_id *cid;
	u32 len;
	u8 *p;
	int i;

	crypto = quic_crypto(sk, QUIC_CRYPTO_INITIAL);
	cid = quic_conn_id_active(quic_dest(sk), 0);
	KUNIT_ASSERT_EQ(test, quic_crypto_initial_keys_install(crypto, cid,
							       QUIC_VERSION_V1,
							       false), 0);
	ids->max_count = 8;
	for (i = 0; i < 8; i++)
		KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, i), 0);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 8);

	/* A retired middle ID is compacted on the source set. */
	quic_conn_id_retire(ids, 1, 1);
	KUNIT_EXPECT_PTR_EQ(test, quic_conn_id_find(ids, 1, 1), NULL);
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 7);
	KUNIT_EXPECT_EQ(test, quic_conn_id_first_number(ids, 1), 0);
	KUNIT_EXPECT_EQ(test, quic_conn_id_next_number(ids, 1), 8);

	/* Replenish keeps the peer window at max_count: seqno 8, prior 1. */
	KUNIT_ASSERT_EQ(test, quic_outq_transmit_new_conn_id(sk, 1, 0, 0, true,
							     GFP_KERNEL), 0);
	frame = list_first_entry_or_null(&quic_outq(sk)->control_list,
					 struct quic_frame, list);
	KUNIT_ASSERT_NOT_NULL(test, frame);
	KUNIT_EXPECT_EQ(test, frame->type, QUIC_FRAME_PATH_NEW_CONNECTION_ID);
	p = frame->data;
	len = frame->len;
	KUNIT_ASSERT_TRUE(test, quic_get_var(&p, &len, &type));
	KUNIT_ASSERT_TRUE(test, quic_get_var(&p, &len, &path_id));
	KUNIT_ASSERT_TRUE(test, quic_get_var(&p, &len, &seqno));
	KUNIT_ASSERT_TRUE(test, quic_get_var(&p, &len, &prior));
	KUNIT_EXPECT_EQ(test, path_id, 1);
	KUNIT_EXPECT_EQ(test, seqno, 8);
	KUNIT_EXPECT_EQ(test, prior, 1);
	KUNIT_EXPECT_LE(test, seqno - prior + 1, ids->max_count);

	/* The destination set keeps a tombstone instead of compacting. */
	ids = quic_dest(sk);
	ids->max_count = 8;
	for (i = 0; i < 8; i++)
		KUNIT_ASSERT_EQ(test, mp_add_cid(ids, 1, i), 0);
	quic_conn_id_retire(ids, 1, 1);
	KUNIT_EXPECT_NOT_NULL(test, quic_conn_id_find(ids, 1, 1));
	KUNIT_EXPECT_EQ(test, ids->use_count[1], 7);
}

static void mp_no_viable_test(struct kunit *test)
{
	struct quic_path_group *paths = quic_paths(test->priv);
	struct quic_path *path = quic_mp_path(paths, 1);
	struct sock *sk = test->priv;

	sk->sk_state = QUIC_SS_ESTABLISHED;
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	quic_mp_path(paths, 0)->abandoned = 1;
	path->used = 1;
	path->validation_probes = QUIC_MP_MAX_PATH_PROBES;
	path->expires = 1;
	/* No reply path remains: the timer must close, not spin forever. */
	KUNIT_ASSERT_TRUE(test, quic_mp_retransmit_probe(sk, GFP_KERNEL));
	KUNIT_EXPECT_TRUE(test, quic_is_closed(sk));
	KUNIT_EXPECT_TRUE(test, path->abandoned);
	KUNIT_EXPECT_EQ(test, path->expires, 0);
	KUNIT_EXPECT_EQ(test, quic_outq(sk)->close_errcode,
			QUIC_TRANSPORT_ERROR_NO_VIABLE_PATH);
}

static void mp_gap_test(struct kunit *test)
{
	struct quic_outqueue *outq = quic_outq(test->priv);
	struct quic_packet_sent *s0, *s1, *s2;
	struct sock *sk = test->priv;
	struct quic_pnspace *space, *base;

	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, quic_mp_prepare_path(sk, 1), 0);
	base = quic_pnspace(sk, QUIC_CRYPTO_APP, 0);
	space = quic_pnspace(sk, QUIC_CRYPTO_APP, 1);
	space->time = quic_ktime_get_us();
	quic_cong(sk, 1)->time = space->time;

	/* Send order interleaves paths: path1#0, path0#0, path1#1. */
	s0 = kzalloc_obj(*s0);
	s1 = kzalloc_obj(*s1);
	s2 = kzalloc_obj(*s2);
	KUNIT_ASSERT_NOT_NULL(test, s0);
	KUNIT_ASSERT_NOT_NULL(test, s1);
	KUNIT_ASSERT_NOT_NULL(test, s2);
	s0->number = 0;
	s1->number = 0;
	s2->number = 1;
	s0->path_id = 1;
	s1->path_id = 0;
	s2->path_id = 1;
	s0->len = 100;
	s1->len = 100;
	s2->len = 100;
	s0->sent_time = space->time - 1000;
	s1->sent_time = space->time - 1000;
	s2->sent_time = space->time - 1000;
	space->inflight = 200;
	base->inflight = 100;
	outq->inflight = 300;
	quic_outq_packet_sent_tail(sk, s0);
	quic_outq_packet_sent_tail(sk, s1);
	quic_outq_packet_sent_tail(sk, s2);

	/* ACK only path1#1: the gap marks path1#0, not the path0 packet. */
	quic_outq_transmitted_sack(sk, QUIC_CRYPTO_APP, 1, 1, 1, 1, 0, NULL,
				   GFP_KERNEL);
	KUNIT_EXPECT_TRUE(test, s0->gap);
	KUNIT_EXPECT_FALSE(test, s1->gap);
	KUNIT_EXPECT_EQ(test, space->inflight, 100);
	KUNIT_EXPECT_EQ(test, base->inflight, 100);
}

static void mp_pmtu_test(struct kunit *test)
{
	struct quic_path_group *paths = quic_paths(test->priv);
	struct sock *sk = test->priv;
	u8 slot = quic_mp_slot(1);
	struct quic_path *path;
	u32 mss;

	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_source(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, mp_add_cid(quic_dest(sk), 1, 0), 0);
	KUNIT_ASSERT_EQ(test, quic_mp_prepare_path(sk, 1), 0);
	quic_path_daddr(paths, slot)->v4.sin_family = AF_INET;
	quic_path_daddr(paths, slot)->v4.sin_port = htons(4420);
	path = quic_mp_path(paths, 1);
	sk->sk_state = QUIC_SS_ESTABLISHED;
	paths->mtu_info = 1400;
	paths->mtu_path = slot;
	quic_packet_rcv_err_pmtu(sk);
	KUNIT_EXPECT_EQ(test, path->pmtu, 1400);
	mss = 1400 - quic_encap_len(quic_path_daddr(paths, slot));
	KUNIT_EXPECT_EQ(test, quic_cong(sk, 1)->mss, mss);
	sk->sk_state = QUIC_SS_CLOSED;
}

static struct kunit_case mp_test_cases[] = {
	KUNIT_CASE(mp_cid_count_test),
	KUNIT_CASE(mp_reset_token_test),
	KUNIT_CASE(mp_frame_level_test),
	KUNIT_CASE(mp_transport_param_test),
	KUNIT_CASE(mp_control_test),
	KUNIT_CASE(mp_cid_frame_test),
	KUNIT_CASE(mp_cid_replenish_test),
	KUNIT_CASE(mp_cid_hole_test),
	KUNIT_CASE(mp_no_viable_test),
	KUNIT_CASE(mp_gap_test),
	KUNIT_CASE(mp_pmtu_test),
	KUNIT_CASE(mp_abandon_test),
	KUNIT_CASE(mp_probe_timeout_test),
	KUNIT_CASE(mp_cid_wait_test),
	KUNIT_CASE(mp_validation_test),
	KUNIT_CASE(mp_stream_defer_test),
	KUNIT_CASE(mp_recovery_test),
	KUNIT_CASE(mp_ecn_test),
	KUNIT_CASE(mp_ack_test),
	KUNIT_CASE(mp_nonce_test),
	KUNIT_CASE(mp_invalid_ack_test),
	{}
};

static struct kunit_suite mp_suite = {
	.name = "quic-multipath",
	.init = mp_test_init,
	.exit = mp_test_exit,
	.test_cases = mp_test_cases,
};

kunit_test_suite(mp_suite);

MODULE_DESCRIPTION("Test QUIC Kernel API functions");
MODULE_LICENSE("GPL");
