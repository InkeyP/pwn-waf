#ifndef LOGGER_H
#define LOGGER_H

#include "utils.h"

typedef struct {
    int fd;
    pid_t pid;
    char filepath[256];
    int counter;
    struct timespec start_time;
} log_session_t;

void log_init(const char *log_dir);
void log_close(void);

log_session_t *log_session_create(pid_t pid);
log_session_t *log_session_create_proxy(const char *client_info);
void log_session_close(log_session_t *s);

void log_banner_start(log_session_t *s, const char *info);
void log_banner_end(log_session_t *s, int status);
void log_separator(log_session_t *s, const char *label);
void log_line(log_session_t *s, const char *fmt, ...);
void log_data_dump(log_session_t *s, const char *direction, int fd,
                   const char *fd_desc, const char *data, size_t len);
void log_alert(log_session_t *s, const char *rule, const char *detail);

#endif /* LOGGER_H */
