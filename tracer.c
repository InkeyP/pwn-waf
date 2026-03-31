#include "tracer.h"
#include <fcntl.h>
#include <sys/mman.h>

#ifdef WAF_MODE_embed
#include "embedded_elf.h"
extern char **environ;

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
#ifndef SYS_execveat
#define SYS_execveat 322
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#endif /* WAF_MODE_embed */

/* ---- Traced process list management ---- */

static traced_proc_t *proc_find(tracer_t *t, pid_t pid) {
    for (traced_proc_t *p = t->procs; p; p = p->next)
        if (p->pid == pid) return p;
    return NULL;
}

static traced_proc_t *proc_add(tracer_t *t, pid_t pid) {
    traced_proc_t *p = calloc(1, sizeof(traced_proc_t));
    if (!p) return NULL;
    p->pid = pid;
    p->in_syscall = 0;
    p->log = log_session_create(pid);
    p->next = t->procs;
    t->procs = p;
    if (p->log) {
        char info[128];
        snprintf(info, sizeof(info), "SESSION START (tracing %s)", ELF);
        log_banner_start(p->log, info);
    }
    return p;
}

static void proc_remove(tracer_t *t, pid_t pid, int status) {
    traced_proc_t **pp = &t->procs;
    while (*pp) {
        if ((*pp)->pid == pid) {
            traced_proc_t *p = *pp;
            *pp = p->next;
            if (p->log) {
                log_banner_end(p->log, status);
                log_session_close(p->log);
            }
            free(p);
            return;
        }
        pp = &(*pp)->next;
    }
}

/* ---- Register access helpers ---- */

static void read_regs(pid_t pid, unsigned long long *nr, unsigned long long args[6]) {
    struct user_regs_struct regs;
    ptrace(PTRACE_GETREGS, pid, NULL, &regs);
#if ARCH == 64
    *nr   = regs.orig_rax;
    args[0] = regs.rdi;
    args[1] = regs.rsi;
    args[2] = regs.rdx;
    args[3] = regs.r10;
    args[4] = regs.r8;
    args[5] = regs.r9;
#elif ARCH == 32
    *nr   = regs.orig_eax;
    args[0] = regs.ebx;
    args[1] = regs.ecx;
    args[2] = regs.edx;
    args[3] = regs.esi;
    args[4] = regs.edi;
    args[5] = regs.ebp;
#endif
}

static long long get_retval(pid_t pid) {
    struct user_regs_struct regs;
    ptrace(PTRACE_GETREGS, pid, NULL, &regs);
#if ARCH == 64
    return (long long)regs.rax;
#else
    return (long long)regs.eax;
#endif
}

/* ---- Syscall enter logging ---- */

static void handle_syscall_enter(traced_proc_t *p) {
    unsigned long long nr = p->syscall_nr;
    unsigned long long *a = p->args;
    log_session_t *s = p->log;
    if (!s) return;

    const char *name = get_syscall_name(nr);
    log_separator(s, "SYSCALL");

    /* ---- open / openat / creat ---- */
    if (nr == SYS_open) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "open(path=\"%s\", flags=%s, mode=0%llo)",
                 path ? path : "???", decode_open_flags((int)a[1]), a[2]);
        const char *matched = NULL;
        if (path) {
            waf_check_data(path, strlen(path), &matched);
            if (matched) log_alert(s, "sensitive_file", path);
        }
        free(path);
    } else if (nr == SYS_openat) {
        int dirfd = (int)a[0];
        char *path = read_child_string(p->pid, a[1], 256);
        const char *dirfd_s = (dirfd == AT_FDCWD) ? "AT_FDCWD" : describe_fd(p->pid, dirfd);
        log_line(s, "openat(dirfd=%s, path=\"%s\", flags=%s)",
                 dirfd_s, path ? path : "???", decode_open_flags((int)a[2]));
        const char *matched = NULL;
        if (path) {
            waf_check_data(path, strlen(path), &matched);
            if (matched) log_alert(s, "sensitive_file", path);
        }
        free(path);
    } else if (nr == SYS_creat) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "creat(path=\"%s\", mode=0%llo)", path ? path : "???", a[1]);
        free(path);

    /* ---- read / pread64 ---- */
    } else if (nr == SYS_read) {
        log_line(s, "read(fd=%d <%s>, buf=0x%llx, count=0x%llx)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2]);
    } else if (nr == SYS_pread64) {
        log_line(s, "pread64(fd=%d <%s>, buf=0x%llx, count=0x%llx, offset=%lld)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2], (long long)a[3]);

    /* ---- write / pwrite64 (data available on enter) ---- */
    } else if (nr == SYS_write) {
        log_line(s, "write(fd=%d <%s>, buf=0x%llx, count=0x%llx)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2]);
        size_t count = (size_t)a[2];
        if (count > 0 && count < 0x100000) {
            char *data = read_child_mem(p->pid, a[1], count);
            if (data) {
                log_data_dump(s, "DATA OUT", (int)a[0],
                              describe_fd(p->pid, (int)a[0]), data, count);
                const char *matched = NULL;
                if (waf_check_data(data, count, &matched) >= WAF_BLOCK)
                    log_alert(s, "keyword_match", matched);
                free(data);
            }
        }
    } else if (nr == SYS_pwrite64) {
        log_line(s, "pwrite64(fd=%d <%s>, buf=0x%llx, count=0x%llx, offset=%lld)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2], (long long)a[3]);
        size_t count = (size_t)a[2];
        if (count > 0 && count < 0x100000) {
            char *data = read_child_mem(p->pid, a[1], count);
            if (data) {
                log_data_dump(s, "DATA OUT", (int)a[0],
                              describe_fd(p->pid, (int)a[0]), data, count);
                free(data);
            }
        }

    /* ---- close ---- */
    } else if (nr == SYS_close) {
        log_line(s, "close(fd=%d <%s>)", (int)a[0], describe_fd(p->pid, (int)a[0]));

    /* ---- dup / dup2 / dup3 ---- */
    } else if (nr == SYS_dup) {
        log_line(s, "dup(oldfd=%d <%s>)", (int)a[0], describe_fd(p->pid, (int)a[0]));
    } else if (nr == SYS_dup2) {
        log_line(s, "dup2(oldfd=%d <%s>, newfd=%d <%s>)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]),
                 (int)a[1], describe_fd(p->pid, (int)a[1]));
    } else if (nr == SYS_dup3) {
        log_line(s, "dup3(oldfd=%d, newfd=%d, flags=0x%llx)", (int)a[0], (int)a[1], a[2]);

    /* ---- lseek ---- */
    } else if (nr == SYS_lseek) {
        const char *whence_s = "???";
        if (a[2] == SEEK_SET) whence_s = "SEEK_SET";
        else if (a[2] == SEEK_CUR) whence_s = "SEEK_CUR";
        else if (a[2] == SEEK_END) whence_s = "SEEK_END";
        log_line(s, "lseek(fd=%d <%s>, offset=%lld, whence=%s)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), (long long)a[1], whence_s);

    /* ---- mmap ---- */
    } else if (nr == SYS_mmap) {
        log_line(s, "mmap(addr=0x%llx, len=0x%llx, prot=%s, flags=0x%llx, fd=%d, offset=0x%llx)",
                 a[0], a[1], decode_prot((int)a[2]), a[3], (int)a[4], a[5]);

    /* ---- mprotect ---- */
    } else if (nr == SYS_mprotect) {
        log_line(s, "mprotect(addr=0x%llx, len=0x%llx, prot=%s)",
                 a[0], a[1], decode_prot((int)a[2]));
        if (a[2] & PROT_EXEC)
            log_alert(s, "mprotect_exec", "PROT_EXEC set");

    /* ---- sendfile / splice / tee / copy_file_range ---- */
    } else if (nr == SYS_sendfile) {
        log_line(s, "sendfile(out_fd=%d <%s>, in_fd=%d <%s>, offset=0x%llx, count=0x%llx)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]),
                 (int)a[1], describe_fd(p->pid, (int)a[1]), a[2], a[3]);
    } else if (nr == SYS_splice) {
        log_line(s, "splice(fd_in=%d, off_in=0x%llx, fd_out=%d, off_out=0x%llx, len=0x%llx, flags=0x%llx)",
                 (int)a[0], a[1], (int)a[2], a[3], a[4], a[5]);
    } else if (nr == SYS_tee) {
        log_line(s, "tee(fd_in=%d, fd_out=%d, len=0x%llx, flags=0x%llx)",
                 (int)a[0], (int)a[1], a[2], a[3]);
    } else if (nr == SYS_copy_file_range) {
        log_line(s, "copy_file_range(fd_in=%d, off_in=0x%llx, fd_out=%d, off_out=0x%llx, len=0x%llx)",
                 (int)a[0], a[1], (int)a[2], a[3], a[4]);

    /* ---- File ops: unlink, rename, chmod, chown, mkdir, rmdir, symlink, link, readlink ---- */
    } else if (nr == SYS_unlink) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "unlink(path=\"%s\")", path ? path : "???");
        free(path);
    } else if (nr == SYS_unlinkat) {
        char *path = read_child_string(p->pid, a[1], 256);
        log_line(s, "unlinkat(dirfd=%d, path=\"%s\", flags=0x%llx)", (int)a[0], path ? path : "???", a[2]);
        free(path);
    } else if (nr == SYS_rename) {
        char *old = read_child_string(p->pid, a[0], 256);
        char *new_ = read_child_string(p->pid, a[1], 256);
        log_line(s, "rename(old=\"%s\", new=\"%s\")", old ? old : "???", new_ ? new_ : "???");
        free(old); free(new_);
    } else if (nr == SYS_renameat || nr == SYS_renameat2) {
        char *old = read_child_string(p->pid, a[1], 256);
        char *new_ = read_child_string(p->pid, a[3], 256);
        log_line(s, "%s(olddirfd=%d, old=\"%s\", newdirfd=%d, new=\"%s\")",
                 name, (int)a[0], old ? old : "???", (int)a[2], new_ ? new_ : "???");
        free(old); free(new_);
    } else if (nr == SYS_chmod) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "chmod(path=\"%s\", mode=0%llo)", path ? path : "???", a[1]);
        free(path);
    } else if (nr == SYS_fchmod) {
        log_line(s, "fchmod(fd=%d <%s>, mode=0%llo)", (int)a[0], describe_fd(p->pid, (int)a[0]), a[1]);
    } else if (nr == SYS_fchmodat) {
        char *path = read_child_string(p->pid, a[1], 256);
        log_line(s, "fchmodat(dirfd=%d, path=\"%s\", mode=0%llo)", (int)a[0], path ? path : "???", a[2]);
        free(path);
    } else if (nr == SYS_chown) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "chown(path=\"%s\", uid=%lld, gid=%lld)", path ? path : "???", (long long)a[1], (long long)a[2]);
        free(path);
    } else if (nr == SYS_fchown) {
        log_line(s, "fchown(fd=%d <%s>, uid=%lld, gid=%lld)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), (long long)a[1], (long long)a[2]);
    } else if (nr == SYS_mkdir) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "mkdir(path=\"%s\", mode=0%llo)", path ? path : "???", a[1]);
        free(path);
    } else if (nr == SYS_rmdir) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "rmdir(path=\"%s\")", path ? path : "???");
        free(path);
    } else if (nr == SYS_symlink) {
        char *target = read_child_string(p->pid, a[0], 256);
        char *linkpath = read_child_string(p->pid, a[1], 256);
        log_line(s, "symlink(target=\"%s\", linkpath=\"%s\")",
                 target ? target : "???", linkpath ? linkpath : "???");
        free(target); free(linkpath);
    } else if (nr == SYS_link) {
        char *old = read_child_string(p->pid, a[0], 256);
        char *new_ = read_child_string(p->pid, a[1], 256);
        log_line(s, "link(old=\"%s\", new=\"%s\")", old ? old : "???", new_ ? new_ : "???");
        free(old); free(new_);
    } else if (nr == SYS_readlink) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "readlink(path=\"%s\", buf=0x%llx, bufsiz=%llu)",
                 path ? path : "???", a[1], a[2]);
        free(path);

    /* ---- execve / execveat ---- */
    } else if (nr == SYS_execve) {
        char *path = read_child_string(p->pid, a[0], 256);
        log_line(s, "execve(path=\"%s\", argv=0x%llx, envp=0x%llx)",
                 path ? path : "???", a[1], a[2]);
        if (path) log_alert(s, "execve", path);
        free(path);
    } else if (nr == SYS_execveat) {
        char *path = read_child_string(p->pid, a[1], 256);
        log_line(s, "execveat(dirfd=%d, path=\"%s\", argv=0x%llx, envp=0x%llx, flags=0x%llx)",
                 (int)a[0], path ? path : "???", a[2], a[3], a[4]);
        if (path) log_alert(s, "execveat", path);
        free(path);

    /* ---- clone / fork / vfork ---- */
    } else if (nr == SYS_clone) {
        log_line(s, "clone(flags=0x%llx)", a[0]);
    } else if (nr == SYS_clone3) {
        log_line(s, "clone3(cl_args=0x%llx, size=%llu)", a[0], a[1]);
    } else if (nr == SYS_fork) {
        log_line(s, "fork()");
    } else if (nr == SYS_vfork) {
        log_line(s, "vfork()");

    /* ---- Network: socket, connect, bind, listen, accept ---- */
    } else if (nr == SYS_socket) {
        const char *dom = "???";
        if (a[0] == AF_INET) dom = "AF_INET";
        else if (a[0] == AF_INET6) dom = "AF_INET6";
        else if (a[0] == AF_UNIX) dom = "AF_UNIX";
        log_line(s, "socket(domain=%s, type=0x%llx, protocol=%lld)", dom, a[1], (long long)a[2]);
    } else if (nr == SYS_connect) {
        char addr_str[128];
        decode_sockaddr(p->pid, a[1], (socklen_t)a[2], addr_str, sizeof(addr_str));
        log_line(s, "connect(fd=%d, addr=%s)", (int)a[0], addr_str);
        /* Alert on non-loopback connect */
        if (strncmp(addr_str, "127.", 4) != 0 &&
            strncmp(addr_str, "0.0.0.0", 7) != 0 &&
            strncmp(addr_str, "[::1]", 5) != 0 &&
            strncmp(addr_str, "family=", 7) != 0 &&
            strncmp(addr_str, "NULL", 4) != 0)
            log_alert(s, "external_connect", addr_str);
    } else if (nr == SYS_bind) {
        char addr_str[128];
        decode_sockaddr(p->pid, a[1], (socklen_t)a[2], addr_str, sizeof(addr_str));
        log_line(s, "bind(fd=%d, addr=%s)", (int)a[0], addr_str);
    } else if (nr == SYS_listen) {
        log_line(s, "listen(fd=%d, backlog=%d)", (int)a[0], (int)a[1]);
    } else if (nr == SYS_accept || nr == SYS_accept4) {
        log_line(s, "%s(fd=%d)", name, (int)a[0]);

    /* ---- sendto / recvfrom ---- */
    } else if (nr == SYS_sendto) {
        log_line(s, "sendto(fd=%d <%s>, buf=0x%llx, len=0x%llx, flags=0x%llx)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2], a[3]);
        size_t count = (size_t)a[2];
        if (count > 0 && count < 0x100000) {
            char *data = read_child_mem(p->pid, a[1], count);
            if (data) {
                log_data_dump(s, "DATA OUT", (int)a[0],
                              describe_fd(p->pid, (int)a[0]), data, count);
                free(data);
            }
        }
    } else if (nr == SYS_recvfrom) {
        log_line(s, "recvfrom(fd=%d <%s>, buf=0x%llx, len=0x%llx, flags=0x%llx)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2], a[3]);

    /* ---- sendmsg / recvmsg ---- */
    } else if (nr == SYS_sendmsg) {
        log_line(s, "sendmsg(fd=%d <%s>, msg=0x%llx, flags=0x%llx)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2]);
    } else if (nr == SYS_recvmsg) {
        log_line(s, "recvmsg(fd=%d <%s>, msg=0x%llx, flags=0x%llx)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], a[2]);

    /* ---- readv / writev ---- */
    } else if (nr == SYS_readv) {
        log_line(s, "readv(fd=%d <%s>, iov=0x%llx, iovcnt=%lld)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], (long long)a[2]);
    } else if (nr == SYS_writev) {
        log_line(s, "writev(fd=%d <%s>, iov=0x%llx, iovcnt=%lld)",
                 (int)a[0], describe_fd(p->pid, (int)a[0]), a[1], (long long)a[2]);

    /* ---- openat2 ---- */
    } else if (nr == SYS_openat2) {
        char *path = read_child_string(p->pid, a[1], 256);
        log_line(s, "openat2(dirfd=%d, path=\"%s\", how=0x%llx, size=%llu)",
                 (int)a[0], path ? path : "???", a[2], a[3]);
        free(path);

    /* ---- Default: just log name + raw args ---- */
    } else {
        log_line(s, "%s(%llu, %llu, %llu, %llu, %llu, %llu)",
                 name, a[0], a[1], a[2], a[3], a[4], a[5]);
    }

    /* WAF syscall check */
    waf_action_t action = waf_check_syscall(p->pid, nr, a);
    if (action >= WAF_BLOCK) {
        log_alert(s, "blocked_syscall", name);
        waf_block_syscall(p->pid);
    }
}

/* ---- Syscall exit: capture data for read/recv* ---- */

static void handle_syscall_exit(traced_proc_t *p) {
    unsigned long long nr = p->syscall_nr;
    unsigned long long *a = p->args;
    log_session_t *s = p->log;
    if (!s) return;

    long long ret = get_retval(p->pid);

    /* For read/pread64/recvfrom: dump returned data */
    if ((nr == SYS_read || nr == SYS_pread64 || nr == SYS_recvfrom) && ret > 0) {
        size_t count = (size_t)ret;
        if (count < 0x100000) {
            char *data = read_child_mem(p->pid, a[1], count);
            if (data) {
                log_data_dump(s, "DATA IN", (int)a[0],
                              describe_fd(p->pid, (int)a[0]), data, count);
                const char *matched = NULL;
                waf_action_t act = waf_check_data(data, count, &matched);
                if (act >= WAF_BLOCK)
                    log_alert(s, "keyword_match", matched);
                else if (act == WAF_LOG && matched)
                    log_alert(s, "keyword_seen", matched);
                free(data);
            }
        }
    }
}

/* ---- Public API ---- */

void tracer_init(tracer_t *t) {
    t->procs = NULL;
    t->root_pid = 0;
}

pid_t tracer_spawn(tracer_t *t, int argc, char *argv[]) {
#ifndef WAF_MODE_embed
    /* Check ELF exists before forking (not needed in embed mode) */
    if (access(ELF, X_OK) != 0) {
        fprintf(stderr, RED "[-] Cannot execute %s: %s\n" RESET, ELF, strerror(errno));
        exit(1);
    }
#endif

    pid_t pid = fork();
    if (pid == 0) {
        /* Child: set up ptrace and exec */
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        prctl(PR_SET_PDEATHSIG, SIGHUP);

        /* Build argv: [ELF, argv[1], argv[2], ..., NULL] */
        char **new_argv = calloc(argc + 1, sizeof(char *));
        new_argv[0] = ELF;
        for (int i = 1; i < argc; i++)
            new_argv[i] = argv[i];
        new_argv[argc] = NULL;

#ifdef WAF_MODE_embed
        /* === Embed mode: try every possible exec strategy === */

        /* Helper: write embedded ELF to an fd */
        #define EMBED_WRITE_TO_FD(fd) do { \
            size_t _w = 0; \
            while (_w < embedded_elf_len) { \
                ssize_t _n = write((fd), embedded_elf + _w, embedded_elf_len - _w); \
                if (_n <= 0) break; \
                _w += (size_t)_n; \
            } \
            if (_w != embedded_elf_len) { close(fd); fd = -1; } \
        } while(0)

        /* Strategy 1: memfd_create + exec from memory (no disk needed) */
        int memfd = (int)syscall(SYS_memfd_create, "pwn", 0);
        if (memfd >= 0) {
            EMBED_WRITE_TO_FD(memfd);
            if (memfd >= 0) {
                /* 1a: fexecve — glibc wraps execveat(AT_EMPTY_PATH) */
                fexecve(memfd, new_argv, environ);

                /* 1b: /proc/self/fd/N */
                char fd_path[64];
                snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", memfd);
                execv(fd_path, new_argv);

                /* 1c: raw execveat syscall */
                syscall(SYS_execveat, memfd, "", new_argv, environ, AT_EMPTY_PATH);

                /* 1d: /dev/fd/N (some systems have this without /proc) */
                snprintf(fd_path, sizeof(fd_path), "/dev/fd/%d", memfd);
                execv(fd_path, new_argv);

                fprintf(stderr, "[-] memfd exec methods all failed: %s\n", strerror(errno));
                close(memfd);
            } else {
                fprintf(stderr, "[-] memfd write failed\n");
            }
        } else {
            fprintf(stderr, "[-] memfd_create: %s\n", strerror(errno));
        }

        /* Strategy 2: write to temp file (for chroot / old kernels) */
        {
            const char *paths[] = {
                "./.waf_elf",
                "/tmp/.waf_elf",
                "/dev/shm/.waf_elf",
                "/var/tmp/.waf_elf",
                NULL,
            };
            for (int i = 0; paths[i]; i++) {
                int fd = open(paths[i], O_CREAT | O_WRONLY | O_TRUNC, 0755);
                if (fd < 0) {
                    fprintf(stderr, "[-] open(%s): %s\n", paths[i], strerror(errno));
                    continue;
                }
                EMBED_WRITE_TO_FD(fd);
                if (fd >= 0) {
                    close(fd);
                    execv(paths[i], new_argv);
                    fprintf(stderr, "[-] execv(%s): %s\n", paths[i], strerror(errno));
                    unlink(paths[i]);
                }
            }
        }

        #undef EMBED_WRITE_TO_FD
        fprintf(stderr, RED "[-] All embed exec strategies failed\n" RESET);
        _exit(127);
#else
        /* Ptrace mode: chdir to ELF's directory so relative .so paths resolve */
        char elf_copy[4096];
        strncpy(elf_copy, ELF, sizeof(elf_copy) - 1);
        elf_copy[sizeof(elf_copy) - 1] = '\0';
        char *slash = strrchr(elf_copy, '/');
        if (slash && slash != elf_copy) {
            *slash = '\0';
            (void)!chdir(elf_copy);
        }

        execv(ELF, new_argv);
        fprintf(stderr, RED "[-] Failed to execute %s: %s\n" RESET, ELF, strerror(errno));
        _exit(127);
#endif
    }

    if (pid < 0) {
        perror("fork");
        return -1;
    }

    /* Parent: wait for child to stop at execve SIGTRAP */
    int status;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status)) {
        fprintf(stderr, RED "[-] Child exited before tracing (exit code %d)\n" RESET,
                WEXITSTATUS(status));
        return -1;
    }
    if (!WIFSTOPPED(status)) {
        fprintf(stderr, RED "[-] Child in unexpected state (status=0x%x)\n" RESET, status);
        return -1;
    }

    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_OPTIONS);
    t->root_pid = pid;

    /* Add to tracked list */
    proc_add(t, pid);

    /* Resume child */
    ptrace(PTRACE_SYSCALL, pid, NULL, 0);

    DBG("Spawned child PID %d, tracing %s", pid, ELF);
    return pid;
}

void tracer_loop(tracer_t *t) {
    int status;

    while (1) {
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0) {
            if (errno == ECHILD) break;  /* No more children */
            continue;
        }

        /* Process exited */
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            DBG("PID %d exited (status=%d)", pid, status);
            proc_remove(t, pid, status);
            if (pid == t->root_pid) break;
            continue;
        }

        if (!WIFSTOPPED(status)) continue;

        int sig = WSTOPSIG(status);

        /* Syscall stop (SIGTRAP | 0x80) */
        if (sig == (SIGTRAP | 0x80)) {
            traced_proc_t *p = proc_find(t, pid);
            if (!p) {
                /* New process we haven't seen (shouldn't happen often) */
                p = proc_add(t, pid);
            }

            if (!p->in_syscall) {
                /* Syscall enter */
                p->in_syscall = 1;
                read_regs(pid, &p->syscall_nr, p->args);
                handle_syscall_enter(p);
            } else {
                /* Syscall exit */
                p->in_syscall = 0;
                handle_syscall_exit(p);
            }

            ptrace(PTRACE_SYSCALL, pid, NULL, 0);
            continue;
        }

        /* Fork/clone event */
        if ((status >> 8) == (SIGTRAP | (PTRACE_EVENT_FORK << 8)) ||
            (status >> 8) == (SIGTRAP | (PTRACE_EVENT_VFORK << 8)) ||
            (status >> 8) == (SIGTRAP | (PTRACE_EVENT_CLONE << 8))) {
            unsigned long new_pid;
            ptrace(PTRACE_GETEVENTMSG, pid, NULL, &new_pid);
            DBG("PID %d spawned child %lu", pid, new_pid);
            if (!proc_find(t, (pid_t)new_pid))
                proc_add(t, (pid_t)new_pid);
            ptrace(PTRACE_SYSCALL, pid, NULL, 0);
            continue;
        }

        /* Exec event */
        if ((status >> 8) == (SIGTRAP | (PTRACE_EVENT_EXEC << 8))) {
            ptrace(PTRACE_SYSCALL, pid, NULL, 0);
            continue;
        }

        /* Real signal — forward to child */
        int forward_sig = sig;
        if (sig == SIGTRAP) forward_sig = 0;  /* Don't forward debug traps */
        ptrace(PTRACE_SYSCALL, pid, NULL, forward_sig);
    }
}
