// SPDX-License-Identifier: GPL-2.0
/*
 * Populate the vendor octeon_feature_map[].
 *
 * The vendor fills the map from its cvmx-sysinfo.c and setup.c; both
 * stay mainline here, so the sdk world calls octeon_feature_init() on
 * its own.  core_initcall runs after prom has set up sysinfo and
 * before any module resolves against the map.
 */
#include <linux/init.h>
#include "cvmx.h"		/* vendor include convention: octeon-feature.h is not standalone */
#include "octeon-feature.h"

static int __init sdk_octeon_feature_late_init(void)
{
	octeon_feature_init();
	return 0;
}
core_initcall(sdk_octeon_feature_late_init);
