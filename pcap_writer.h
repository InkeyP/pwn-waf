#ifndef PCAP_WRITER_H
#define PCAP_WRITER_H

#include "utils.h"

typedef struct {
    int fd;
    uint32_t seq_c2s;
    uint32_t seq_s2c;
    struct in_addr client_ip, server_ip;
    uint16_t client_port, server_port;
} pcap_writer_t;

/* Open a new pcap file with global header */
void pcap_open(pcap_writer_t *w, const char *path,
               struct sockaddr_in *client, struct sockaddr_in *server);

/* Write one packet: IP + TCP + payload.  direction: 0=C->S, 1=S->C */
void pcap_write_packet(pcap_writer_t *w, int direction,
                       const void *data, size_t len);

void pcap_close(pcap_writer_t *w);

#endif /* PCAP_WRITER_H */
