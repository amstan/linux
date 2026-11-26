#
# Makefile for the Cavium network device drivers.
#
# The glue resolves against the vendored sdk headers
# (arch/mips/cavium-octeon/sdk): its '#include <asm/octeon/X.h>' became
# quoted-relative "X.h" and -I supplies the sdk path; the defines mirror
# sdk/Makefile (vendor kernel semantics).
ccflags-y += -I $(srctree)/arch/mips/cavium-octeon/sdk \
	-DCVMX_BUILD_FOR_LINUX_KERNEL=1 -DUSE_RUNTIME_MODEL_CHECKS=1 \
	-DCVMX_ENABLE_PARAMETER_CHECKING=0 -DCVMX_ENABLE_CSR_ADDRESS_CHECKING=0 \
	-DCVMX_ENABLE_POW_CHECKS=0

obj-$(CONFIG_OCTEON3_OVS_ETHERNET)	+= ovs-octeon3-ethernet.o

# API fix: gcc-14+ made int<->pointer conversions ERRORS (C23 default).
# The transcribed convention keeps pointers in `undefined8` locals: raw
# offset arithmetic compiles as-is and struct layouts are used only for
# clarity.  On n64 every affected site is a bit-identical 64-bit move,
# so the correct adaptation is the DEMOTION here, not thousands of
# hand-edits.  -Werror=implicit-function-declaration is NOT waived: an
# int-return assumption truncates pointers on n64 — those sites get
# real includes.
CFLAGS_ovs-octeon3-ethernet.o += -Wno-error=int-conversion \
	-Wno-error=incompatible-pointer-types -Wno-error=discarded-qualifiers
