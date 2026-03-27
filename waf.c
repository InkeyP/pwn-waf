#include "waf.h"
#include <sys/syscall.h>

void waf_init(void) {
    DBG("WAF initialized, ENABLE_WAF=%d", ENABLE_WAF);
}

#if ENABLE_WAF
static const waf_keyword_t keyword_list[] = {
    { "/bin/sh",              7,  WAF_BLOCK },
    { "/bin/bash",            9,  WAF_BLOCK },
    { "/bin/dash",            9,  WAF_BLOCK },
    { "cat /flag",            9,  WAF_BLOCK },
    { "cat${IFS}",            9,  WAF_BLOCK },
    { "/flag",                5,  WAF_LOG   },
    { "/etc/passwd",          11, WAF_LOG   },
    { "/etc/shadow",          11, WAF_BLOCK },
    { "\x31\xc0\x50\x68",    4,  WAF_BLOCK },  /* push /bin shellcode */
    { "\x6a\x3b\x58",        3,  WAF_BLOCK },  /* push 59; pop rax (execve) */
    { "\x6a\x42\x58",        3,  WAF_BLOCK },  /* push 66; pop rax (x32 execve) */
    { "\x48\x31\xd2\x48",    4,  WAF_BLOCK },  /* xor rdx,rdx; ... */
};

#define KEYWORD_COUNT (sizeof(keyword_list) / sizeof(keyword_list[0]))

static const char *memmem_safe(const char *haystack, size_t hlen,
                               const char *needle, size_t nlen) {
    if (nlen == 0 || nlen > hlen) return NULL;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (memcmp(haystack + i, needle, nlen) == 0)
            return haystack + i;
    }
    return NULL;
}
#endif /* ENABLE_WAF */

waf_action_t waf_check_data(const char *data, size_t len, const char **matched) {
#if ENABLE_WAF
    waf_action_t worst = WAF_LOG;
    for (size_t i = 0; i < KEYWORD_COUNT; i++) {
        if (memmem_safe(data, len, keyword_list[i].pattern,
                        (size_t)keyword_list[i].len)) {
            if (matched) *matched = keyword_list[i].pattern;
            if (keyword_list[i].action > worst)
                worst = keyword_list[i].action;
            if (worst == WAF_KILL) return WAF_KILL;
        }
    }
    return worst;
#else
    (void)data; (void)len; (void)matched;
    return WAF_LOG;
#endif
}

waf_action_t waf_check_syscall(pid_t pid, unsigned long long nr,
                                unsigned long long args[6]) {
#if ENABLE_WAF
    (void)pid; (void)args;

    /* Block execve/execveat */
#if BLOCK_EXECVE
    if (nr == SYS_execve || nr == SYS_execveat) {
        return WAF_BLOCK;
    }
#endif

    /* Block reverse shell: socket + connect to non-loopback */
#if BLOCK_REVERSE_SHELL
    if (nr == SYS_connect) {
        char addr_str[128];
        decode_sockaddr(pid, args[1], (socklen_t)args[2], addr_str, sizeof(addr_str));
        /* If connecting to non-loopback, suspicious */
        if (strncmp(addr_str, "127.", 4) != 0 &&
            strncmp(addr_str, "0.0.0.0", 7) != 0 &&
            strncmp(addr_str, "[::1]", 5) != 0) {
            return WAF_BLOCK;
        }
    }
#endif

    return WAF_LOG;
#else
    (void)pid; (void)nr; (void)args;
    return WAF_LOG;
#endif
}

void waf_block_syscall(pid_t pid) {
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == 0) {
#if ARCH == 64
        regs.orig_rax = (unsigned long long)-1;
        regs.rax = (unsigned long long)-EPERM;
#elif ARCH == 32
        regs.orig_eax = (unsigned long)-1;
        regs.eax = (unsigned long)-EPERM;
#endif
        ptrace(PTRACE_SETREGS, pid, NULL, &regs);
    }
}
