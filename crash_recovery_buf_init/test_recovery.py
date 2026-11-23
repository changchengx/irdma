#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright(c) 2026 Liu, Changcheng <changcheng.liu@aliyun.com>

"""Exercise atomic-rename recovery on a BF3 with gdb installed."""
import pathlib
import struct
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else './dump_buffer_check').resolve()
size = 64 * 1024
pattern = b''.join(struct.pack('=Q', i + 1) for i in range(size // 8))


def run(directory):
    subprocess.run([str(binary), str(directory)], check=True, timeout=30)


def crash(directory, symbol, finish=False):
    commands = ['set pagination off', 'set confirm off', f'break {symbol}', 'run']
    if finish:
        commands.append('finish')
    commands += ['kill', 'quit']
    args = ['gdb', '-q', '-nx', '-batch']
    for command in commands:
        args += ['-ex', command]
    result = subprocess.run(args + ['--args', str(binary), str(directory)],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=45)
    if result.returncode or 'Breakpoint 1,' not in result.stdout:
        raise AssertionError(result.stdout)
    if finish and 'Value returned is' not in result.stdout:
        raise AssertionError(result.stdout)
    print(f'Injected crash at {symbol}' + (' return' if finish else ' entry'), flush=True)


def fail_copy(directory):
    # Return an SDK error and verify that the shared cleanup path destroys the process.
    commands = [
        'set pagination off', 'set confirm off',
        'break flexio_memcpy', 'break flexio_process_destroy', 'run',
        'return (int)1', 'continue', 'continue', 'quit',
    ]
    args = ['gdb', '-q', '-nx', '-batch']
    for command in commands:
        args += ['-ex', command]
    result = subprocess.run(args + ['--args', str(binary), str(directory)],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=45)
    assert result.returncode == 0, result.stdout
    assert 'flexio_memcpy failed:' in result.stdout, result.stdout
    assert 'Breakpoint 2,' in result.stdout, result.stdout
    assert 'exited with code 01' in result.stdout, result.stdout
    print('Injected copy failure; process destruction completed', flush=True)


with tempfile.TemporaryDirectory(prefix='dump-buf-rename-', dir='/dev/shm') as tmp:
    directory = pathlib.Path(tmp)
    original = directory / 'dump_buffer_file'
    candidate = directory / 'dump_buffer_file.tmp'

    # Even the first initialization retains a valid A if the DPA copy is interrupted.
    crash(directory, 'flexio_memcpy')
    assert original.read_bytes() == b'\x11' * size
    assert candidate.exists()
    run(directory)
    assert original.read_bytes() == pattern
    assert not candidate.exists()

    baseline = bytes(range(256)) * (size // 256)
    original.write_bytes(baseline)
    previous_inode = original.stat().st_ino

    fail_copy(directory)
    assert original.stat().st_ino == previous_inode
    assert original.read_bytes() == baseline
    assert candidate.exists()

    # Only B can be overwritten by a dump before the copy succeeds.
    crash(directory, 'flexio_memcpy')
    assert original.stat().st_ino == previous_inode
    assert original.read_bytes() == baseline
    assert candidate.read_bytes() != baseline

    # Copying has completed, but A is still authoritative until rename commits B.
    crash(directory, 'flexio_memcpy', finish=True)
    assert original.stat().st_ino == previous_inode
    assert original.read_bytes() == baseline
    assert candidate.read_bytes() == baseline

    # Stop immediately before and after the actual rename syscall wrapper.
    crash(directory, 'renameat')
    assert original.stat().st_ino == previous_inode
    assert original.read_bytes() == baseline
    assert candidate.read_bytes() == baseline
    crash(directory, 'renameat', finish=True)
    assert original.stat().st_ino != previous_inode
    assert original.read_bytes() == baseline
    assert not candidate.exists()

    # The renamed inode remains the dump destination before application work begins.
    crash(directory, 'flexio_process_call')
    assert original.read_bytes() == baseline
    assert not candidate.exists()
    run(directory)
    assert original.read_bytes() == pattern
    assert not candidate.exists()
    assert {p.name for p in directory.iterdir()} == {'dump_buffer_file'}

    # Reject corrupt A without replacing it or creating another dump destination.
    original.write_bytes(b'bad')
    failed = subprocess.run([str(binary), str(directory)], capture_output=True, timeout=30)
    assert failed.returncode != 0
    assert original.read_bytes() == b'bad'
    assert not candidate.exists()

print('PASS: first startup, pre/post-copy crashes, pre/post-rename crashes, recovery, dump after rename, copy-error cleanup, corrupt input')
