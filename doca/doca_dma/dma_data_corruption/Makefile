# SPDX-License-Identifier: Apache-2.0
# Copyright(c) 2026 Liu, Changcheng <changcheng.liu@aliyun.com>

ifneq ($(wildcard /root/jerrliu/install/doca/),)
DOCA_PREFIX ?= /root/jerrliu/install/doca
else
DOCA_PREFIX ?= /opt/mellanox/doca
endif
DOCA_LIBDIR ?= $(DOCA_PREFIX)/lib/aarch64-linux-gnu

CFLAGS ?= -O2

.PHONY: all clean

all: copy rdma_mlx5_0 rdma_mlx5_bond_0

copy: doca_dma_copy.c Makefile
	$(CC) $(CPPFLAGS) -DDOCA_ALLOW_EXPERIMENTAL_API -I"$(DOCA_PREFIX)/include" \
		$(CFLAGS) $(LDFLAGS) -L"$(DOCA_LIBDIR)" \
		-Wl,-rpath-link,"$(DOCA_LIBDIR)" -Wl,-rpath,"$(DOCA_LIBDIR)" \
		-o $@ $< -ldoca_dma -ldoca_common $(LDLIBS)

rdma_mlx5_0 rdma_mlx5_bond_0: %: %.c rdma_copy_common.h Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< -lmlx5 -libverbs $(LDLIBS)

clean:
	$(RM) copy rdma_mlx5_0 rdma_mlx5_bond_0
