<!--
SPDX-License-Identifier: Apache-2.0
Copyright(c) 2026 Liu, Changcheng <changcheng.liu@aliyun.com>
-->

# FlexIO crash-dump recovery

Build on BF3:

```bash
dpacc dpa_update_buffer.c -o dpa_dump_buffer.a -mcpu=nv-dpa-bf3 -hostcc=gcc -hostcc-options="-fPIC" --app-name dpa_dump_buffer_app -I/opt/mellanox/flexio/include
gcc -g -O2 -Wall -Wextra -o dump_buffer_check crash_buffer_create.c dpa_dump_buffer.a -I/opt/mellanox/flexio/include -L/opt/mellanox/flexio/lib -lflexio -libverbs -lmlx5 -Wl,-rpath,/opt/mellanox/flexio/lib
```

DPACC supplies the device runtime; do not add `-lflexio-dev`. SDK experimental
API warnings remain enabled.

```bash
mkdir -p /dev/shm/dump-buf
./dump_buffer_check /dev/shm/dump-buf
```

The directory argument is optional and defaults to `/dev/shm`. Each buffer uses:

- A: `dump_buffer_file`, the 64 KiB recovery file.
- B: `dump_buffer_file.tmp`, the new DPA dump destination.

The program maps A read-only and registers B's writable mapping for automatic
DPA dumping. It copies A directly into DPA memory using `flexio_memcpy`. Only
after the copy succeeds does it atomically rename B over A and enable the DPA
fill RPC. The registered mapping continues to refer to the renamed inode.
On exit, a common cleanup path destroys the FlexIO process before deregistering
or unmapping the dump buffer, including when initialization or the RPC fails.

If A is missing, first startup publishes a complete seed filled with byte
`0x11` before enabling any DPA dumping. An existing A must be a regular 64 KiB
file. A crash before the commit rename preserves A; a crash afterward dumps to
the replacement A. Abandoned B files are discarded on retry. Readers holding
the old A mapping must reopen/remap A after replacement.

The launcher guarantees one source and one destination for each buffer, so no
lock, generation file, or ready file is needed. The source's dump must finish
before the destination reads A; any abandoned B's dump must finish before B is
discarded. This executable does not coordinate that handoff or detect another
process's dump completion. Use a separate directory for each independent buffer.

This protocol handles process crashes in SHM. It does not promise reboot or
power-loss persistence, and uses no `fsync`/`msync`. It also does not make later
interrupted DPA updates transactional. Old `.ver<N>`/generation files are not
read or deleted; migrate a committed snapshot to A before running if needed.

Run the BF3 regression checks with GDB and Python 3:

```bash
python3 test_recovery.py ./dump_buffer_check
```

Tests use an isolated directory under `/dev/shm`. They cover first startup,
crashes around copy and rename, dumps following the renamed inode, recovery on
retry, copy-error cleanup, and rejection of malformed recovery files.
