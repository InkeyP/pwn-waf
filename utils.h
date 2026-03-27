#ifndef UTILS_H
#define UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

/* Compile-time defaults (overridden by CMakeLists.txt defines) */
#ifndef LOG_PATH
#define LOG_PATH "/tmp/waf"
#endif
#ifndef ELF
#define ELF "./pwn"
#endif
#ifndef ARCH
#define ARCH 64
#endif
#ifndef AUTO_RESTART
#define AUTO_RESTART 1
#endif
#ifndef LISTEN_PORT
#define LISTEN_PORT 9999
#endif
#ifndef FORWARD_PORT
#define FORWARD_PORT 10001
#endif
#ifndef FORWARD_HOST
#define FORWARD_HOST "127.0.0.1"
#endif
#ifndef SAVE_PCAP
#define SAVE_PCAP 1
#endif
#ifndef TIMEOUT_SEC
#define TIMEOUT_SEC 30
#endif
#ifndef ENABLE_WAF
#define ENABLE_WAF 1
#endif
#ifndef BLOCK_EXECVE
#define BLOCK_EXECVE 1
#endif
#ifndef BLOCK_REVERSE_SHELL
#define BLOCK_REVERSE_SHELL 1
#endif

#define PTRACE_OPTIONS (PTRACE_O_TRACESYSGOOD | \
                        PTRACE_O_TRACEFORK    | \
                        PTRACE_O_TRACEVFORK   | \
                        PTRACE_O_TRACECLONE   | \
                        PTRACE_O_TRACEEXEC)

/* Terminal colors (debug output only) */
#define RESET   "\033[0m"
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define CYAN    "\033[36m"

#ifdef DEBUG
#define DBG(fmt, ...) fprintf(stderr, "[DBG] " fmt "\n", ##__VA_ARGS__)
#else
#define DBG(fmt, ...) ((void)0)
#endif

/* Read child memory using PEEKDATA — sizeof(long) bytes per call */
char *read_child_mem(pid_t pid, unsigned long addr, size_t size);

/* Read null-terminated string from child (up to max_len bytes) */
char *read_child_string(pid_t pid, unsigned long addr, size_t max_len);

/* Describe fd: "stdin", "stdout", "stderr", "socket:...", "file:/flag", "fd:N" */
const char *describe_fd(pid_t pid, int fd);

/* Decode open flags: "O_RDONLY|O_CREAT|O_TRUNC" */
const char *decode_open_flags(int flags);

/* Decode mmap/mprotect prot: "PROT_READ|PROT_WRITE|PROT_EXEC" */
const char *decode_prot(int prot);

/* Decode sockaddr from child memory into "IP:port" string */
int decode_sockaddr(pid_t pid, unsigned long addr, socklen_t addrlen,
                    char *out, size_t out_size);

/* Current time with ms: "14:32:05.123" */
void get_time_ms(char *buf, size_t size);

#endif /* UTILS_H */
