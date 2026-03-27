#ifndef TRACER_H
#define TRACER_H

#include "utils.h"
#include "logger.h"
#include "waf.h"
#include "syscall_table.h"

typedef struct traced_proc {
    pid_t pid;
    int in_syscall;
    unsigned long long syscall_nr;
    unsigned long long args[6];
    log_session_t *log;
    struct traced_proc *next;
} traced_proc_t;

typedef struct {
    traced_proc_t *procs;
    pid_t root_pid;
} tracer_t;

void tracer_init(tracer_t *t);
pid_t tracer_spawn(tracer_t *t, int argc, char *argv[]);
void tracer_loop(tracer_t *t);

#endif /* TRACER_H */
