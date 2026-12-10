/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Liu, Changcheng <changcheng.liu@aliyun.com>
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <doca_buf.h>
#include <doca_buf_inventory.h>
#include <doca_ctx.h>
#include <doca_dev.h>
#include <doca_dma.h>
#include <doca_mmap.h>
#include <doca_pe.h>

#define CHECK(call) do { \
    doca_error_t err = (call); \
    if (err != DOCA_SUCCESS) { \
        fprintf(stderr, "%s: %s\n", #call, doca_error_get_descr(err)); \
        exit(1); \
    } \
} while (0)

struct completion { bool done; doca_error_t status; };

static void completed(struct doca_dma_task_memcpy *dma_task, union doca_data task_data,
                      union doca_data ctx_data)
{
    (void)ctx_data;
    struct completion *result = task_data.ptr;
    struct doca_task *task = doca_dma_task_memcpy_as_task(dma_task);
    result->status = doca_task_get_status(task);
    result->done = true;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    struct doca_devinfo **devices;
    struct doca_dev *dev = NULL;
    uint32_t count;
    CHECK(doca_devinfo_create_list(&devices, &count));
    for (uint32_t i = 0; i < count; i++) {
        char name[128] = {0};
        if (doca_devinfo_get_ibdev_name(devices[i], name, sizeof(name)) == DOCA_SUCCESS &&
            strcmp(name, argv[1]) == 0 && doca_dev_open(devices[i], &dev) == DOCA_SUCCESS)
            break;
    }
    doca_devinfo_destroy_list(devices);
    if (!dev) { fprintf(stderr, "Cannot open %s\n", argv[1]); return 2; }

    const size_t memory_size = 65536;
    unsigned char *memory;
    if (posix_memalign((void **)&memory, 65536, memory_size) != 0) return 2;
    memset(memory, 0xA5, memory_size);
    unsigned char *src = memory;
    unsigned char *dst = memory + 4096;

    const size_t len = 1024;
    memset(src, 0x51, len);

    struct doca_pe *pe;
    CHECK(doca_pe_create(&pe));

    struct doca_mmap *map;
    CHECK(doca_mmap_create(&map));
    CHECK(doca_mmap_add_dev(map, dev));
    CHECK(doca_mmap_set_permissions(map, DOCA_ACCESS_FLAG_LOCAL_READ_WRITE));
    CHECK(doca_mmap_set_memrange(map, memory, memory_size));
    CHECK(doca_mmap_start(map));

    struct doca_buf_inventory *inventory;
    CHECK(doca_buf_inventory_create(4, &inventory));
    CHECK(doca_buf_inventory_start(inventory));


    struct doca_dma *dma;
    CHECK(doca_dma_create(dev, &dma));
    CHECK(doca_dma_task_memcpy_set_conf(dma, completed, completed, 4));

    struct doca_ctx *ctx = doca_dma_as_ctx(dma);
    CHECK(doca_pe_connect_ctx(pe, ctx));
    CHECK(doca_ctx_start(ctx));

    struct doca_buf *src_buf, *dst_buf;
    struct doca_dma_task_memcpy *copy;
    struct completion result = {0};
    CHECK(doca_buf_inventory_buf_get_by_data(inventory, map, src, len, &src_buf));
    CHECK(doca_buf_inventory_buf_get_by_addr(inventory, map, dst, len, &dst_buf));
    CHECK(doca_dma_task_memcpy_alloc_init(dma, src_buf, dst_buf,
                                         (union doca_data){.ptr = &result}, &copy));

    struct doca_task *task = doca_dma_task_memcpy_as_task(copy);
    CHECK(doca_task_submit(task));
    while (!result.done) {
        if (doca_pe_progress(pe) == 0) usleep(50);
    }
    CHECK(result.status);
    printf("%s len=%zu", argv[1], len);
    size_t differences = 0;
    for (size_t off = 0; off < len; off++) {
        if (src[off] != dst[off]) {
            if (differences < 8)
                printf(" offset[%zu]=%02x->%02x", off, src[off], dst[off]);
            ++differences;
        }
    }
    printf(" differences=%zu\n", differences);
    doca_task_free(task);

    CHECK(doca_buf_dec_refcount(dst_buf, NULL));
    CHECK(doca_buf_dec_refcount(src_buf, NULL));
    CHECK(doca_ctx_stop(ctx));
    CHECK(doca_dma_destroy(dma));
    CHECK(doca_pe_destroy(pe));
    CHECK(doca_buf_inventory_destroy(inventory));
    CHECK(doca_mmap_destroy(map));
    CHECK(doca_dev_close(dev));
    free(memory);
    return 0;
}
