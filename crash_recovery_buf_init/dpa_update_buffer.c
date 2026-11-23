/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Liu, Changcheng <changcheng.liu@aliyun.com>
 */

#define FLEXIO_DEV_VER_USED FLEXIO_DEV_VER(26, 10, 0)
#include <stdint.h>
#include <libflexio-dev/flexio_dev.h>
#include <dpaintrin.h>

/* Distinct words make partial dumps distinguishable from uniform byte patterns. */
__dpa_rpc__
uint64_t fill_dpa_dump_buffer(uint64_t daddr, uint64_t bsize)
{
	volatile uint64_t *buffer = (volatile uint64_t *)daddr;
	uint64_t i;

	for (i = 0; i < bsize / sizeof(*buffer); i++)
		buffer[i] = i + 1;

	/* Order the completed pattern writes before returning from the RPC. */
	__dpa_thread_fence(__DPA_MEMORY, __DPA_RW, __DPA_RW);
	return 0;
}
