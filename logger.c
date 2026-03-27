#include "logger.h"
#include <stdarg.h>

static char g_log_dir[256];

void log_init(const char *log_dir) {
    strncpy(g_log_dir, log_dir, sizeof(g_log_dir) - 1);
    if (access(g_log_dir, R_OK | W_OK) != 0) {
        mkdir(g_log_dir, 0777);
    }
    DBG("Log directory: %s", g_log_dir);
}

void log_close(void) {
    /* nothing global to close */
}

static void log_raw(log_session_t *s, const char *data, size_t len) {
    if (s && s->fd >= 0)
        (void)!write(s->fd, data, len);
}

static void log_fmt(log_session_t *s, const char *fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) log_raw(s, buf, (size_t)n);
}

log_session_t *log_session_create(pid_t pid) {
    log_session_t *s = calloc(1, sizeof(log_session_t));
    if (!s) return NULL;

    s->pid = pid;
    s->counter = 0;
    clock_gettime(CLOCK_MONOTONIC, &s->start_time);

    char time_str[64];
    get_time_ms(time_str, sizeof(time_str));
    /* Replace : with - for filename */
    for (char *p = time_str; *p; p++) {
        if (*p == ':') *p = '-';
        if (*p == '.') *p = '-';
    }

    snprintf(s->filepath, sizeof(s->filepath), "%.200s/%.32s_pid%d.log",
             g_log_dir, time_str, pid);
    s->fd = open(s->filepath, O_CREAT | O_WRONLY | O_APPEND, 0666);
    if (s->fd < 0) {
        DBG("Failed to open log file: %s", s->filepath);
        free(s);
        return NULL;
    }
    return s;
}

log_session_t *log_session_create_proxy(const char *client_info) {
    log_session_t *s = calloc(1, sizeof(log_session_t));
    if (!s) return NULL;

    s->pid = getpid();
    s->counter = 0;
    clock_gettime(CLOCK_MONOTONIC, &s->start_time);

    char time_str[64];
    get_time_ms(time_str, sizeof(time_str));
    for (char *p = time_str; *p; p++) {
        if (*p == ':') *p = '-';
        if (*p == '.') *p = '-';
    }

    snprintf(s->filepath, sizeof(s->filepath), "%.200s/%.32s_%s.log",
             g_log_dir, time_str, client_info ? client_info : "proxy");
    s->fd = open(s->filepath, O_CREAT | O_WRONLY | O_APPEND, 0666);
    if (s->fd < 0) {
        free(s);
        return NULL;
    }
    return s;
}

void log_session_close(log_session_t *s) {
    if (!s) return;
    if (s->fd >= 0) close(s->fd);
    free(s);
}

void log_banner_start(log_session_t *s, const char *info) {
    char time_str[64];
    get_time_ms(time_str, sizeof(time_str));
    log_fmt(s,
        "================================================================================\n"
        "[%s] [PID:%d] %s\n"
        "================================================================================\n\n",
        time_str, s->pid, info);
}

void log_banner_end(log_session_t *s, int status) {
    char time_str[64];
    get_time_ms(time_str, sizeof(time_str));

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    double dur = (now.tv_sec - s->start_time.tv_sec)
               + (now.tv_nsec - s->start_time.tv_nsec) / 1e9;

    log_fmt(s,
        "\n================================================================================\n"
        "[%s] [PID:%d] SESSION END | status=%d | duration=%.3fs\n"
        "================================================================================\n",
        time_str, s->pid, status, dur);
}

void log_separator(log_session_t *s, const char *label) {
    s->counter++;
    log_fmt(s,
        "--- %s #%d ----------------------------------------------------------------\n",
        label, s->counter);
}

void log_line(log_session_t *s, const char *fmt, ...) {
    char time_str[64];
    get_time_ms(time_str, sizeof(time_str));

    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    log_fmt(s, "[%s] [PID:%d] %s\n", time_str, s->pid, buf);
}

/* Classic hexdump with ASCII sidebar */
static void hexdump(log_session_t *s, const char *data, size_t len) {
    log_fmt(s, "  Hex:\n");
    for (size_t off = 0; off < len; off += 16) {
        char line[128];
        int pos = snprintf(line, sizeof(line), "    %08zx:", off);

        /* Hex bytes */
        for (size_t j = 0; j < 16; j++) {
            if (j == 8) line[pos++] = ' ';
            if (off + j < len)
                pos += snprintf(line + pos, sizeof(line) - pos, " %02x",
                                (unsigned char)data[off + j]);
            else
                pos += snprintf(line + pos, sizeof(line) - pos, "   ");
        }

        /* ASCII sidebar */
        pos += snprintf(line + pos, sizeof(line) - pos, "  |");
        for (size_t j = 0; j < 16 && off + j < len; j++) {
            unsigned char c = (unsigned char)data[off + j];
            line[pos++] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
        }
        line[pos++] = '|';
        line[pos++] = '\n';
        line[pos] = '\0';
        log_raw(s, line, pos);
    }
}

/* Raw representation: printable as-is, \n \r \t named, rest \xNN */
static void rawdump(log_session_t *s, const char *data, size_t len) {
    log_fmt(s, "  Raw:\n    ");
    char buf[8192];
    size_t pos = 0;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)data[i];
        if (pos > sizeof(buf) - 8) {
            log_raw(s, buf, pos);
            pos = 0;
        }
        if (c == '\n')      { buf[pos++] = '\\'; buf[pos++] = 'n'; }
        else if (c == '\r') { buf[pos++] = '\\'; buf[pos++] = 'r'; }
        else if (c == '\t') { buf[pos++] = '\\'; buf[pos++] = 't'; }
        else if (c == '\\') { buf[pos++] = '\\'; buf[pos++] = '\\'; }
        else if (c >= 0x20 && c < 0x7f) { buf[pos++] = (char)c; }
        else { pos += snprintf(buf + pos, sizeof(buf) - pos, "\\x%02x", c); }
    }
    if (pos > 0) log_raw(s, buf, pos);
    log_raw(s, "\n\n", 2);
}

void log_data_dump(log_session_t *s, const char *direction, int fd,
                   const char *fd_desc, const char *data, size_t len) {
    char time_str[64];
    get_time_ms(time_str, sizeof(time_str));

    if (fd >= 0 && fd_desc)
        log_fmt(s, "[%s] [PID:%d] %s | fd=%d <%s> | len=%zu (0x%zx)\n",
                time_str, s->pid, direction, fd, fd_desc, len, len);
    else
        log_fmt(s, "[%s] [PID:%d] %s | len=%zu (0x%zx)\n",
                time_str, s->pid, direction, len, len);

    hexdump(s, data, len);
    rawdump(s, data, len);
}

void log_alert(log_session_t *s, const char *rule, const char *detail) {
    log_fmt(s, "  *** ALERT: %s \"%s\" ***\n\n", rule, detail);
}
