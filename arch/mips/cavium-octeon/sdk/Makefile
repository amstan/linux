# SPDX-License-Identifier: GPL-2.0
#
# Vendor SDK-3.1.2 executive, self-contained: every quoted include
# resolves inside this directory.
#
# CVMX_BUILD_FOR_LINUX_KERNEL selects the vendor's kernel branch,
# USE_RUNTIME_MODEL_CHECKS likewise.  The CVMX_ENABLE_* values are
# the SDK Kconfig defaults of the shipped vendor kernel.
#
# CVMX_BUILD_FOR_LINUX_KERNEL selects the vendor kernel branch (parity with
# linux-3.10-vsw arch/mips/Makefile:172); USE_RUNTIME_MODEL_CHECKS likewise.
# The CVMX_ENABLE_* values are the SDK Kconfig defaults the shipped kernel was
# built with (=0, see the V1 .cmd lines; linux-3.10-vsw arch/mips/Makefile:177-189).
ccflags-y += -DCVMX_BUILD_FOR_LINUX_KERNEL=1 -DUSE_RUNTIME_MODEL_CHECKS=1 \
	-DCVMX_ENABLE_PARAMETER_CHECKING=0 -DCVMX_ENABLE_CSR_ADDRESS_CHECKING=0 \
	-DCVMX_ENABLE_POW_CHECKS=0
# cvmx-atomic.h uses the saa/saad instructions, so this subtree
# compiles -march=octeon3, matching the card; the rest of the
# kernel keeps the stock -march.  filter-out rather than append:
# the compiler driver forwards both -march expansions to gas, and
# gas rejects -mips64r2 alongside octeon3.
KBUILD_CFLAGS := $(filter-out -march=octeon,$(KBUILD_CFLAGS))
KBUILD_CFLAGS += -march=octeon3

obj-y += octeon-fpa3.o
obj-y += cvmx-bootmem.o cvmx-helper.o cvmx-helper-board.o cvmx-helper-util.o
obj-y += cvmx-pko.o cvmx-cmd-queue.o cvmx-helper-errata.o
obj-y += cvmx-helper-loop.o cvmx-helper-rgmii.o cvmx-helper-sgmii.o
obj-y += cvmx-helper-xaui.o cvmx-helper-npi.o
obj-y += cvmx-agl.o cvmx-helper-agl.o cvmx-srio.o cvmx-helper-srio.o
obj-y += cvmx-helper-pko.o cvmx-helper-spi.o cvmx-spi4000.o
obj-y += cvmx-twsi.o cvmx-twsi-i2c-glue.o
obj-y += octeon-feature.o octeon-feature-init.o
obj-y += cvmx-helper-ilk.o cvmx-ilk.o cvmx-pko-internal-ports-range.o
obj-y += cvmx-appcfg-transport.o cvmx-global-resources.o cvmx-range.o
obj-y += cvmx-fpa-resource.o cvmx-pki-resources.o cvmx-pko3-resources.o
obj-y += cvmx-pko3.o cvmx-pko3-queue.o cvmx-pki.o
obj-y += cvmx-helper-cfg.o cvmx-helper-pki.o cvmx-helper-pko3.o
obj-y += cvmx-bgx.o cvmx-helper-bgx.o cvmx-qlm.o cvmx-qlm-tables.o
obj-y += cvmx-ipd.o cvmx-helper-ipd.o cvmx-sso-resources.o
