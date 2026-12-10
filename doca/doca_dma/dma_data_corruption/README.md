# DMA corruption reproducers

On the DPU, build the three programs with the libibverbs, libmlx5, and DOCA development files installed. The Makefile uses `/root/jerrliu/install/doca` if that directory exists and falls back to the system installation at `/opt/mellanox/doca` otherwise. Set `DOCA_PREFIX` to use a different installation.

```bash
cd /root/jerrliu/dma_data_corruption
make
./copy mlx5_bond_0
./rdma_mlx5_0
./rdma_mlx5_bond_0
```

| Source | Executable | DMA path |
| --- | --- | --- |
| `doca_dma_copy.c` | `copy` | DOCA DMA on the device supplied as an argument |
| `rdma_mlx5_0.c` | `rdma_mlx5_0` | rdma-core RDMA WRITE on `mlx5_0` |
| `rdma_mlx5_bond_0.c` | `rdma_mlx5_bond_0` | rdma-core RDMA WRITE on `mlx5_bond_0` |

Both rdma-core tests use DevX to configure a forced-loopback RC queue pair and libibverbs to post a 1024-byte RDMA WRITE. All three programs compare two DPU-local buffers after completion.

On the affected build, bytes 46 and 47 change from `51 51` to `03 d8`. Check `differences` in the output. The rdma-core tests exit with status 1 when they detect a mismatch. The DOCA test can report a mismatch and exit with status 0.
