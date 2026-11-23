/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Liu, Changcheng <changcheng.liu@aliyun.com>
 */

#define FLEXIO_VER_USED FLEXIO_VER(26, 10, 0)
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <infiniband/verbs.h>
#include <libflexio/flexio.h>

#define DEVICE_NAME "mlx5_0"
#define BUFFER_SIZE (64 * 1024)
#define INITIAL_BYTE 0x11

#define RECOVERY_FILE "dump_buffer_file"
#define TEMP_FILE "dump_buffer_file.tmp"

extern struct flexio_app *dpa_dump_buffer_app;
extern flexio_func_t fill_dpa_dump_buffer;

struct application {
	int dirfd;
	void *source;
	void *dump;
	struct ibv_context *ctx;
	struct ibv_pd *pd;
	struct ibv_mr *mr;
	struct flexio_process *process;
	flexio_uintptr_t daddr;
};

static int system_error(const char *operation)
{
	perror(operation);
	return -1;
}

static int flexio_error(flexio_status status, const char *operation)
{
	if (status == FLEXIO_STATUS_SUCCESS)
		return 0;
	fprintf(stderr, "%s failed: %d\n", operation, status);
	return -1;
}

/* Existing A is validated and mapped read-only. A fresh B is sized and writable. */
static void *map_file(int dirfd, const char *name, int create)
{
	int flags = create ? O_RDWR | O_CREAT | O_EXCL : O_RDONLY;
	int protection = create ? PROT_READ | PROT_WRITE : PROT_READ;
	int fd = openat(dirfd, name, flags | O_NOFOLLOW | O_CLOEXEC, 0644);
	struct stat st;
	void *addr = MAP_FAILED;
	int saved_errno;

	if (fd < 0)
		return MAP_FAILED;
	if (create && ftruncate(fd, BUFFER_SIZE))
		goto out;
	if (fstat(fd, &st))
		goto out;
	if (!S_ISREG(st.st_mode) || st.st_size != BUFFER_SIZE) {
		errno = EINVAL;
		goto out;
	}
	addr = mmap(NULL, BUFFER_SIZE, protection, MAP_SHARED, fd, 0);
out:
	saved_errno = errno;
	if (close(fd) && addr != MAP_FAILED) {
		saved_errno = errno;
		munmap(addr, BUFFER_SIZE);
		addr = MAP_FAILED;
	}
	errno = saved_errno;
	return addr;
}

static void *create_temp(int dirfd)
{
	/* Discard an abandoned B without truncating an inode that might alias A. */
	if (unlinkat(dirfd, TEMP_FILE, 0) && errno != ENOENT)
		return MAP_FAILED;
	return map_file(dirfd, TEMP_FILE, 1);
}

static int prepare_buffers(struct application *app)
{
	app->source = map_file(app->dirfd, RECOVERY_FILE, 0);
	if (app->source == MAP_FAILED) {
		if (errno != ENOENT)
			return system_error("open recovery file (expected regular 64 KiB file)");
		/* Publish a complete initial A before any DPA buffer can dump into B. */
		app->source = create_temp(app->dirfd);
		if (app->source == MAP_FAILED)
			return system_error("create initial recovery file");
		memset(app->source, INITIAL_BYTE, BUFFER_SIZE);
		if (renameat(app->dirfd, TEMP_FILE, app->dirfd, RECOVERY_FILE))
			return system_error("publish initial recovery file");
		if (mprotect(app->source, BUFFER_SIZE, PROT_READ))
			return system_error("protect recovery mapping");
	}
	app->dump = create_temp(app->dirfd);
	if (app->dump == MAP_FAILED)
		return system_error("create temporary dump file");
	return 0;
}

static int initialize_dpa(struct application *app)
{
	struct ibv_device **devices = ibv_get_device_list(NULL);
	struct flexio_mem source = {
		.mem_type = FLEXIO_MEMTYPE_HOST,
		.haddr = (uintptr_t)app->source,
	};
	struct flexio_mem destination = { .mem_type = FLEXIO_MEMTYPE_DPA };
	int i;

	if (!devices)
		return system_error("ibv_get_device_list");
	for (i = 0; devices[i]; i++) {
		if (!strcmp(ibv_get_device_name(devices[i]), DEVICE_NAME)) {
			app->ctx = ibv_open_device(devices[i]);
			break;
		}
	}
	ibv_free_device_list(devices);
	if (!app->ctx) {
		fprintf(stderr, "Cannot open RDMA device %s\n", DEVICE_NAME);
		return -1;
	}
	if (flexio_error(flexio_version_set(FLEXIO_VER_USED), "flexio_version_set"))
		return -1;
	app->pd = ibv_alloc_pd(app->ctx);
	if (!app->pd)
		return system_error("ibv_alloc_pd");
	if (flexio_error(flexio_process_create(app->ctx, dpa_dump_buffer_app, NULL, &app->process),
			 "flexio_process_create"))
		return -1;
	app->mr = ibv_reg_mr(app->pd, app->dump, BUFFER_SIZE,
			     IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE);
	if (!app->mr)
		return system_error("ibv_reg_mr");
	if (flexio_error(flexio_recoverable_buf_dev_alloc(app->process, BUFFER_SIZE,
						       app->mr->lkey, &app->daddr),
			 "flexio_recoverable_buf_dev_alloc"))
		return -1;
	destination.daddr = app->daddr;
	return flexio_error(flexio_memcpy(app->process, &source, &destination, BUFFER_SIZE),
			    "flexio_memcpy");
}

/* Shared by success and error paths; never unmap/deregister the dump too early. */
static int cleanup(struct application *app)
{
	int failed = 0;
	int rc;

	if (app->process && flexio_error(flexio_process_destroy(app->process),
					 "flexio_process_destroy"))
		return -1; /* Leave dependent resources alive for kernel teardown. */
	if (app->mr && (rc = ibv_dereg_mr(app->mr)) != 0) {
		fprintf(stderr, "ibv_dereg_mr: %s\n", strerror(rc));
		return -1;
	}
	if (app->dump != MAP_FAILED && munmap(app->dump, BUFFER_SIZE))
		failed = system_error("unmap dump buffer");
	if (app->source != MAP_FAILED && munmap(app->source, BUFFER_SIZE))
		failed = system_error("unmap recovery buffer");
	if (app->pd && (rc = ibv_dealloc_pd(app->pd)) != 0) {
		fprintf(stderr, "ibv_dealloc_pd: %s\n", strerror(rc));
		return -1;
	}
	if (app->ctx && ibv_close_device(app->ctx))
		failed = system_error("ibv_close_device");
	if (app->dirfd >= 0 && close(app->dirfd))
		failed = system_error("close SHM directory");
	return failed;
}

int main(int argc, char **argv)
{
	struct application app = { .dirfd = -1, .source = MAP_FAILED, .dump = MAP_FAILED };
	const char *directory = argc > 1 ? argv[1] : "/dev/shm";
	uint64_t result;
	int status = EXIT_FAILURE;

	if (argc > 2) {
		fprintf(stderr, "Usage: %s [existing-shm-directory]\n", argv[0]);
		return EXIT_FAILURE;
	}
	app.dirfd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (app.dirfd < 0) {
		system_error("open SHM directory");
		goto out;
	}
	/* One destination is guaranteed; the source's dump must already be complete. */
	if (prepare_buffers(&app) || initialize_dpa(&app))
		goto out;
	/* Commit B as A only after A -> DPA succeeds. The dump mapping keeps its inode. */
	if (renameat(app.dirfd, TEMP_FILE, app.dirfd, RECOVERY_FILE)) {
		system_error("commit dump file");
		goto out;
	}
	printf("Committed %s\n", RECOVERY_FILE);
	fflush(stdout);
	if (flexio_error(flexio_process_call(app.process, &fill_dpa_dump_buffer, &result,
					   app.daddr, (uint64_t)BUFFER_SIZE), "flexio_process_call"))
		goto out;
	if (result) {
		fprintf(stderr, "DPA fill failed: %" PRIu64 "\n", result);
		goto out;
	}
	status = EXIT_SUCCESS;
out:
	if (cleanup(&app))
		status = EXIT_FAILURE;
	return status;
}
