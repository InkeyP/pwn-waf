#include "utils.h"
#include <sys/mman.h>

char *read_child_mem(pid_t pid, unsigned long addr, size_t size) {
    char *buf = malloc(size + sizeof(long));
    if (!buf) return NULL;

    size_t i = 0;
    while (i < size) {
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + i, NULL);
        if (word == -1 && errno != 0) {
            memset(buf + i, 0, size - i);
            break;
        }
        size_t remain = size - i;
        size_t chunk = remain < sizeof(long) ? remain : sizeof(long);
        memcpy(buf + i, &word, chunk);
        i += sizeof(long);
    }
    return buf;
}

char *read_child_string(pid_t pid, unsigned long addr, size_t max_len) {
    char *buf = malloc(max_len + 1);
    if (!buf) return NULL;

    size_t i = 0;
    while (i < max_len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + i, NULL);
        if (word == -1 && errno != 0) break;

        size_t remain = max_len - i;
        size_t chunk = remain < sizeof(long) ? remain : sizeof(long);
        memcpy(buf + i, &word, chunk);

        /* Check for null terminator in this chunk */
        for (size_t j = 0; j < chunk; j++) {
            if (buf[i + j] == '\0') {
                return buf;
            }
        }
        i += sizeof(long);
    }
    buf[max_len] = '\0';
    return buf;
}

const char *describe_fd(pid_t pid, int fd) {
    static __thread char desc[512];

    if (fd == 0) return "stdin";
    if (fd == 1) return "stdout";
    if (fd == 2) return "stderr";

    char link_path[64];
    char target[256];
    snprintf(link_path, sizeof(link_path), "/proc/%d/fd/%d", pid, fd);
    ssize_t len = readlink(link_path, target, sizeof(target) - 1);
    if (len > 0) {
        target[len] = '\0';
        snprintf(desc, sizeof(desc), "%s", target);
        return desc;
    }

    snprintf(desc, sizeof(desc), "fd:%d", fd);
    return desc;
}

const char *decode_open_flags(int flags) {
    static __thread char buf[256];
    buf[0] = '\0';

    int acc = flags & O_ACCMODE;
    if (acc == O_RDONLY) strcat(buf, "O_RDONLY");
    else if (acc == O_WRONLY) strcat(buf, "O_WRONLY");
    else if (acc == O_RDWR) strcat(buf, "O_RDWR");

    if (flags & O_CREAT)  strcat(buf, "|O_CREAT");
    if (flags & O_EXCL)   strcat(buf, "|O_EXCL");
    if (flags & O_TRUNC)  strcat(buf, "|O_TRUNC");
    if (flags & O_APPEND) strcat(buf, "|O_APPEND");
    if (flags & O_NONBLOCK) strcat(buf, "|O_NONBLOCK");
    if (flags & O_CLOEXEC)  strcat(buf, "|O_CLOEXEC");
#ifdef O_DIRECTORY
    if (flags & O_DIRECTORY) strcat(buf, "|O_DIRECTORY");
#endif

    if (buf[0] == '\0') strcpy(buf, "0");
    return buf;
}

const char *decode_prot(int prot) {
    static __thread char buf[128];
    buf[0] = '\0';

    if (prot == 0) return "PROT_NONE";
    if (prot & PROT_READ)  strcat(buf, "PROT_READ|");
    if (prot & PROT_WRITE) strcat(buf, "PROT_WRITE|");
    if (prot & PROT_EXEC)  strcat(buf, "PROT_EXEC|");

    size_t len = strlen(buf);
    if (len > 0 && buf[len - 1] == '|') buf[len - 1] = '\0';
    return buf;
}

int decode_sockaddr(pid_t pid, unsigned long addr, socklen_t addrlen,
                    char *out, size_t out_size) {
    if (addr == 0 || addrlen == 0) {
        snprintf(out, out_size, "NULL");
        return 0;
    }
    if (addrlen > 128) addrlen = 128;

    char *raw = read_child_mem(pid, addr, addrlen);
    if (!raw) {
        snprintf(out, out_size, "???");
        return -1;
    }

    struct sockaddr *sa = (struct sockaddr *)raw;
    if (sa->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in *sin = (struct sockaddr_in *)raw;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        snprintf(out, out_size, "%s:%d", ip, ntohs(sin->sin_port));
    } else if (sa->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)raw;
        char ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip));
        snprintf(out, out_size, "[%s]:%d", ip, ntohs(sin6->sin6_port));
    } else {
        snprintf(out, out_size, "family=%d", sa->sa_family);
    }

    free(raw);
    return 0;
}

void get_time_ms(char *buf, size_t size) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm *tm = localtime(&ts.tv_sec);
    int ms = (int)(ts.tv_nsec / 1000000);
    snprintf(buf, size, "%02d:%02d:%02d.%03d",
             tm->tm_hour, tm->tm_min, tm->tm_sec, ms);
}
