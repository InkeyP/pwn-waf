# PWN-WAF

Ptrace-based syscall tracer & TCP proxy for **AWD CTF** competitions. Monitors all ORW (Open/Read/Write) syscalls, network activity, and process operations. Logs everything with hex+raw dumps. Optionally blocks dangerous patterns (shellcode, execve, reverse shells).

## Features

- **Ptrace mode**: Wraps target binary via ptrace, traces 40+ syscalls with semantic decoding
- **Proxy mode**: TCP proxy with bidirectional traffic capture + pcap output
- **WAF rules**: Keyword blacklist, execve blocking, reverse shell detection
- **Beautiful logs**: Hex dump + raw representation for every data transfer
- **Web viewer**: Single-file HTML log analyzer with filtering, search, and one-click payload copy
- **Zero dependencies**: Static binary, no config files, all settings at compile time
- **Multi-process tracking**: Follows fork/clone/vfork children

## Quick Start

```bash
# Build (default: ptrace mode, traces ./pwn)
make

# Build for specific binary
make ELF_PATH=/home/ctf/pwn

# Build proxy mode
make MODE=proxy LISTEN_PORT=9999 FORWARD_PORT=10001

# Run
./pwn_waf              # zero args, traces ELF
./pwn_waf arg1 arg2    # args passed to target binary
```

## Build Options

| Variable | Default | Description |
|----------|---------|-------------|
| `MODE` | `ptrace` | `ptrace` or `proxy` |
| `ELF_PATH` | `/home/ctf/pwn` | Target binary path (ptrace mode) |
| `ARCH` | `64` | Architecture: `32` or `64` |
| `AUTO_RESTART` | `0` | Auto-restart on child exit |
| `LISTEN_PORT` | `9999` | Proxy listen port |
| `FORWARD_PORT` | `10001` | Proxy forward port |
| `FORWARD_HOST` | `127.0.0.1` | Proxy forward host |
| `SAVE_PCAP` | `1` | Save pcap in proxy mode |
| `LOG_PATH` | `/tmp/waf` | Log directory |
| `TIMEOUT` | `60` | Connection timeout (0=disable) |
| `ENABLE_WAF` | `0` | Enable WAF blocking |
| `BLOCK_EXECVE` | `0` | Block execve/execveat |
| `BLOCK_REVERSE_SHELL` | `0` | Block reverse shell pattern |
| `DEBUG` | `0` | Debug output to stderr |

## Log Viewer

Open `viewer.html` in any browser. Drag & drop `.log` files to analyze.

- Filter by syscall category (ORW / Network / Process / Memory / File)
- Filter by individual syscall name (e.g. `read`, `openat`)
- One-click copy: Hex bytes, Python `b'...'`, Raw text
- Alert highlighting for WAF matches
- Search across all syscall data
- Statistics dashboard

## File Structure

```
main.c            — Entry point, mode dispatch
tracer.c/.h       — Ptrace engine, multi-process tracking
proxy.c/.h        — TCP proxy with select() loop
logger.c/.h       — Hex+raw log output, session management
waf.c/.h          — WAF rules, keyword blacklist, syscall blocking
utils.c/.h        — Child memory read, fd describe, decode helpers
pcap_writer.c/.h  — Minimal pcap writer (no libpcap)
syscall_table.h   — x86_64 syscall number-to-name table
viewer.html       — Web-based log analyzer
Makefile          — Build system
Dockerfile        — Container build
deploy.sh         — AWD deployment helper
demo.c            — Test binary
```

## Monitored Syscalls

**ORW**: read, write, open, openat, pread64, pwrite64, readv, writev, sendfile, splice, tee, copy_file_range

**Network**: socket, connect, bind, listen, accept, sendto, recvfrom, sendmsg, recvmsg

**Process**: execve, execveat, fork, vfork, clone, clone3

**Memory**: mmap, mprotect (alerts on PROT_EXEC)

**File ops**: close, dup/dup2/dup3, lseek, unlink, rename, chmod, chown, mkdir, rmdir, symlink, link, readlink

## License

MIT
