#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Run the full ovpn test suite over an MPTCP transport (IPPROTO_MPTCP
# sockets instead of plain TCP).

OVPN_PROTO="TCP"
export OVPN_MPTCP=1

source test.sh
