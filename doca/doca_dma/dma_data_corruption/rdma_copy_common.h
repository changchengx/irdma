/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Liu, Changcheng <changcheng.liu@aliyun.com>
 */

#ifndef RDMA_COPY_COMMON_H
#define RDMA_COPY_COMMON_H

#include <errno.h>
#include <infiniband/mlx5dv.h>
#include <infiniband/verbs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { PORT = 1, BUFFER_SIZE = 65536, COPY_SIZE = 1024 };

static void check(int error, const char *operation)
{
    if (error != 0) {
        fprintf(stderr, "%s: %s\n", operation, strerror(error > 0 ? error : -error));
        exit(2);
    }
}

static struct ibv_context *open_device(const char *name)
{
    struct ibv_device **devices = ibv_get_device_list(NULL);
    if (!devices)
        check(errno, "ibv_get_device_list");

    struct ibv_context *context = NULL;
    int error = ENODEV;
    for (size_t i = 0; devices[i]; ++i) {
        if (strcmp(name, ibv_get_device_name(devices[i])) == 0) {
            struct mlx5dv_context_attr attr = { .flags = MLX5DV_CONTEXT_FLAGS_DEVX };
            context = mlx5dv_open_device(devices[i], &attr);
            error = errno;
            break;
        }
    }
    ibv_free_device_list(devices);
    if (!context)
        check(error, name);
    return context;
}

/* mlx5 PRM QP modify mailbox offsets and lengths. */
enum {
    MLX5_RST_TO_INIT = 0x502,
    MLX5_INIT_TO_RTR = 0x503,
    MLX5_RTR_TO_RTS = 0x504,
    MLX5_QPN = 0x48,
    MLX5_QPC = 0xc0,
    MLX5_QPC_PATH = MLX5_QPC + 0xc0,
    MLX5_MODIFY_QP_IN_SIZE = 0x110,
    MLX5_MODIFY_QP_OUT_SIZE = 0x10,
};

/* DevX mailbox fields are numbered in big-endian bit order. */
static void set_field(uint8_t *mailbox, unsigned bit, unsigned width, uint32_t value)
{
    for (unsigned i = 0; i < width; ++i) {
        unsigned index = bit + i;
        if (value & (UINT32_C(1) << (width - i - 1)))
            mailbox[index / 8] |= (uint8_t)(0x80u >> (index % 8));
    }
}

static void modify_qp_devx(struct ibv_qp *qp, uint16_t opcode,
                           uint8_t input[MLX5_MODIFY_QP_IN_SIZE])
{
    uint8_t output[MLX5_MODIFY_QP_OUT_SIZE] = {0};
    set_field(input, 0, 16, opcode);
    set_field(input, MLX5_QPN, 24, qp->qp_num);
    int error = mlx5dv_devx_qp_modify(qp, input, MLX5_MODIFY_QP_IN_SIZE,
                                    output, sizeof(output));
    if (error) {
        fprintf(stderr, "DevX QP command %#x: firmware status=%#x syndrome=%02x%02x%02x%02x\n",
                opcode, output[0], output[4], output[5], output[6], output[7]);
        check(error, "mlx5dv_devx_qp_modify");
    }
}

static void connect_force_loopback(struct ibv_qp *qp)
{
    uint8_t input[MLX5_MODIFY_QP_IN_SIZE] = {0};
    set_field(input, MLX5_QPC_PATH + 0x128, 8, PORT); /* vhca_port_num */
    set_field(input, MLX5_QPC + 0x13, 2, 3); /* migrated path */
    set_field(input, MLX5_QPC + 0x491, 1, 1); /* remote write enable */
    modify_qp_devx(qp, MLX5_RST_TO_INIT, input);

    memset(input, 0, sizeof(input));
    set_field(input, MLX5_QPC + 0x40, 3, IBV_MTU_4096);
    set_field(input, MLX5_QPC + 0x43, 5, 30); /* log_msg_max */
    set_field(input, MLX5_QPC + 0xa8, 24, qp->qp_num); /* remote QPN */
    set_field(input, MLX5_QPC + 0x4a3, 5, 12); /* min_rnr_nak */
    set_field(input, MLX5_QPC_PATH, 1, 1); /* force loopback */
    modify_qp_devx(qp, MLX5_INIT_TO_RTR, input);

    memset(input, 0, sizeof(input));
    set_field(input, MLX5_QPC_PATH + 0x40, 5, 14); /* ack_timeout */
    set_field(input, MLX5_QPC + 0x38d, 3, 1); /* retry_count */
    set_field(input, MLX5_QPC + 0x390, 3, 1); /* rnr_retry */
    modify_qp_devx(qp, MLX5_RTR_TO_RTS, input);

    struct ibv_qp_attr state = {0};
    struct ibv_qp_init_attr caps = {0};
    check(ibv_query_qp(qp, &state, IBV_QP_STATE, &caps), "ibv_query_qp");
    if (state.qp_state != IBV_QPS_RTS)
        check(EPROTO, "DevX QP failed to reach RTS");
}

static void wait_for_write(struct ibv_cq *cq)
{
    struct ibv_wc wc;
    for (int attempt = 0; attempt < 5000; ++attempt) {
        int count = ibv_poll_cq(cq, 1, &wc);
        if (count < 0)
            check(EIO, "ibv_poll_cq");
        if (count > 0) {
            if (wc.status != IBV_WC_SUCCESS) {
                fprintf(stderr, "RDMA WRITE completion: %s (vendor error %#x)\n",
                        ibv_wc_status_str(wc.status), wc.vendor_err);
                exit(2);
            }
            if (wc.opcode != IBV_WC_RDMA_WRITE)
                check(EPROTO, "Unexpected completion opcode");
            return;
        }
        const struct timespec delay = { .tv_nsec = 1000000 };
        nanosleep(&delay, NULL);
    }
    check(ETIMEDOUT, "RDMA WRITE completion");
}

static int run_rdma_copy(const char *device)
{
    struct ibv_context *context = open_device(device);

    void *memory;
    check(posix_memalign(&memory, BUFFER_SIZE, BUFFER_SIZE), "posix_memalign");
    memset(memory, 0xA5, BUFFER_SIZE);
    unsigned char *src = memory;
    unsigned char *dst = src + 4096;
    memset(src, 0x51, COPY_SIZE);

    struct ibv_pd *pd = ibv_alloc_pd(context);
    if (!pd)
        check(errno, "ibv_alloc_pd");
    struct ibv_mr *mr = ibv_reg_mr(pd, memory, BUFFER_SIZE,
                                 IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE);
    if (!mr)
        check(errno, "ibv_reg_mr");
    struct ibv_cq *cq = ibv_create_cq(context, 4, NULL, NULL, 0);
    if (!cq)
        check(errno, "ibv_create_cq");
    struct ibv_qp_init_attr attr = {
        .send_cq = cq,
        .recv_cq = cq,
        .cap = { .max_send_wr = 2, .max_recv_wr = 1, .max_send_sge = 1, .max_recv_sge = 1 },
        .qp_type = IBV_QPT_RC,
    };
    struct ibv_qp *qp = ibv_create_qp(pd, &attr);
    if (!qp)
        check(errno, "ibv_create_qp");
    connect_force_loopback(qp);

    struct ibv_sge source = {
        .addr = (uintptr_t)src,
        .length = COPY_SIZE,
        .lkey = mr->lkey,
    };
    struct ibv_send_wr write = {
        .sg_list = &source,
        .num_sge = 1,
        .opcode = IBV_WR_RDMA_WRITE,
        .send_flags = IBV_SEND_SIGNALED,
        .wr.rdma = { .remote_addr = (uintptr_t)dst, .rkey = mr->rkey },
    };
    struct ibv_send_wr *bad_wr;
    check(ibv_post_send(qp, &write, &bad_wr), "ibv_post_send");
    wait_for_write(cq);

    size_t differences = 0;
    printf("%s forced-loopback RDMA WRITE len=%d", device, COPY_SIZE);
    for (size_t offset = 0; offset < COPY_SIZE; ++offset) {
        if (src[offset] == dst[offset])
            continue;
        if (differences < 8)
            printf(" offset[%zu]=%02x->%02x", offset, src[offset], dst[offset]);
        ++differences;
    }
    printf(" differences=%zu\n", differences);

    check(ibv_destroy_qp(qp), "ibv_destroy_qp");
    check(ibv_destroy_cq(cq), "ibv_destroy_cq");
    check(ibv_dereg_mr(mr), "ibv_dereg_mr");
    check(ibv_dealloc_pd(pd), "ibv_dealloc_pd");
    check(ibv_close_device(context), "ibv_close_device");
    free(memory);
    return differences != 0;
}

#endif
