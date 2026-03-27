#include "proxy.h"
#include <signal.h>

static volatile sig_atomic_t g_running = 1;

static void sigchld_handler(int sig) {
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
}

void proxy_init(proxy_t *p) {
    p->pcap_enabled = SAVE_PCAP;

    p->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (p->listen_fd < 0) {
        perror("socket");
        exit(1);
    }

    int opt = 1;
    setsockopt(p->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port = htons(LISTEN_PORT),
    };

    if (bind(p->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        exit(1);
    }

    if (listen(p->listen_fd, 128) < 0) {
        perror("listen");
        exit(1);
    }

    signal(SIGCHLD, sigchld_handler);
    DBG("Proxy listening on port %d, forwarding to %s:%d",
        LISTEN_PORT, FORWARD_HOST, FORWARD_PORT);
}

static void proxy_handle(int client_fd, struct sockaddr_in *client_addr,
                          int pcap_enabled) {
    /* Connect to backend */
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        close(client_fd);
        _exit(1);
    }

    struct sockaddr_in server_addr = {
        .sin_family = AF_INET,
        .sin_port = htons(FORWARD_PORT),
    };
    inet_pton(AF_INET, FORWARD_HOST, &server_addr.sin_addr);

    if (connect(server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        DBG("Failed to connect to backend %s:%d", FORWARD_HOST, FORWARD_PORT);
        close(server_fd);
        close(client_fd);
        _exit(1);
    }

    /* Create log session */
    char client_info[128];
    snprintf(client_info, sizeof(client_info), "%s:%d",
             inet_ntoa(client_addr->sin_addr), ntohs(client_addr->sin_port));

    log_session_t *session = log_session_create_proxy(client_info);

    if (session) {
        char banner[256];
        snprintf(banner, sizeof(banner), "CONNECTION from %s -> %s:%d",
                 client_info, FORWARD_HOST, FORWARD_PORT);
        log_banner_start(session, banner);
    }

    /* Pcap writer */
    pcap_writer_t pcap = { .fd = -1 };
    if (pcap_enabled && session) {
        char pcap_path[512];
        snprintf(pcap_path, sizeof(pcap_path), "%.*s.pcap",
                 (int)(strlen(session->filepath) - 4), session->filepath);
        pcap_open(&pcap, pcap_path, client_addr, &server_addr);
    }

    /* Relay loop using select() */
    char buf[65536];
    fd_set rfds;
    int maxfd = (client_fd > server_fd ? client_fd : server_fd) + 1;

    struct timeval timeout;

    while (1) {
        FD_ZERO(&rfds);
        FD_SET(client_fd, &rfds);
        FD_SET(server_fd, &rfds);

#if TIMEOUT_SEC > 0
        timeout.tv_sec = TIMEOUT_SEC;
        timeout.tv_usec = 0;
        int ret = select(maxfd, &rfds, NULL, NULL, &timeout);
#else
        int ret = select(maxfd, &rfds, NULL, NULL, NULL);
#endif
        if (ret <= 0) break;  /* timeout or error */

        /* Client -> Server */
        if (FD_ISSET(client_fd, &rfds)) {
            ssize_t n = read(client_fd, buf, sizeof(buf));
            if (n <= 0) break;

            if (session) {
                log_separator(session, "PACKET");
                log_data_dump(session, "DATA IN (C->S)", -1, NULL, buf, (size_t)n);

                const char *matched = NULL;
                waf_action_t act = waf_check_data(buf, (size_t)n, &matched);
                if (act >= WAF_BLOCK) {
                    log_alert(session, "keyword_match", matched);
                    break;  /* Drop connection */
                }
            }

            if (pcap.fd >= 0)
                pcap_write_packet(&pcap, 0, buf, (size_t)n);

            (void)!write(server_fd, buf, (size_t)n);
        }

        /* Server -> Client */
        if (FD_ISSET(server_fd, &rfds)) {
            ssize_t n = read(server_fd, buf, sizeof(buf));
            if (n <= 0) break;

            if (session) {
                log_separator(session, "PACKET");
                log_data_dump(session, "DATA OUT (S->C)", -1, NULL, buf, (size_t)n);
            }

            if (pcap.fd >= 0)
                pcap_write_packet(&pcap, 1, buf, (size_t)n);

            (void)!write(client_fd, buf, (size_t)n);
        }
    }

    if (session) {
        log_banner_end(session, 0);
        log_session_close(session);
    }

    pcap_close(&pcap);
    close(server_fd);
    close(client_fd);
    _exit(0);
}

void proxy_run(proxy_t *p) {
    while (g_running) {
        struct sockaddr_in client_addr;
        socklen_t addrlen = sizeof(client_addr);

        int client_fd = accept(p->listen_fd, (struct sockaddr *)&client_addr, &addrlen);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue;
        }

        DBG("Connection from %s:%d",
            inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));

        pid_t pid = fork();
        if (pid == 0) {
            close(p->listen_fd);
            proxy_handle(client_fd, &client_addr, p->pcap_enabled);
            /* proxy_handle calls _exit */
        } else if (pid > 0) {
            close(client_fd);
        } else {
            perror("fork");
            close(client_fd);
        }
    }

    close(p->listen_fd);
}
