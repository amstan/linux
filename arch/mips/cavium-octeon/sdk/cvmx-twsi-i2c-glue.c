// SPDX-License-Identifier: GPL-2.0
/*
 * octeon_i2c_cvmx2i2c() glue for the vendor cvmx-twsi.c API.
 *
 * The vendor kernel fills this cvmx-bus-to-adapter lookup from its
 * own i2c driver's probe.  The mainline i2c-octeon driver keeps no
 * cvmx bus numbers, so the lookup answers -ENODEV, and cvmx-twsi
 * stays idle: the board quirks in cvmx-helper-board.c that reference
 * TWSI (a QLM switch mux other boards carry) never run on the
 * NIC225E, and the card's SFP and sensor access goes through
 * userspace i2c-dev.
 */
#include <linux/errno.h>
#include "octeon.h"

int octeon_i2c_cvmx2i2c(unsigned int cvmx_twsi_bus_num)
{
	return -ENODEV;
}
EXPORT_SYMBOL(octeon_i2c_cvmx2i2c);
