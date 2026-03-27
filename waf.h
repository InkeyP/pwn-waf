#ifndef WAF_H
#define WAF_H

#include "utils.h"

typedef enum { WAF_LOG, WAF_BLOCK, WAF_KILL } waf_action_t;

typedef struct {
    const char *pattern;
    int len;
    waf_action_t action;
} waf_keyword_t;

void waf_init(void);

/* Check syscall args (e.g. block execve) */
waf_action_t waf_check_syscall(pid_t pid, unsigned long long nr,
                                unsigned long long args[6]);

/* Check data buffer for dangerous patterns. Sets *matched to the matched keyword. */
waf_action_t waf_check_data(const char *data, size_t len, const char **matched);

/* Block a syscall by setting orig_rax = -1 and return value to -EPERM */
void waf_block_syscall(pid_t pid);

#endif /* WAF_H */
