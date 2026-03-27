#include "pcap_writer.h"
#include <netinet/ip.h>

/* PCAP file format structures (no libpcap dependency) */

#pragma pack(push, 1)

typedef struct {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t linktype;
} pcap_hdr_t;

typedef struct {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_pkthdr_t;

typedef struct {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
} ip_hdr_t;

typedef struct {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
    uint8_t  doff_flags;  /* data offset (4 bits) + reserved (4 bits) */
    uint8_t  flags;
    uint16_t window;
    uint16_t check;
    uint16_t urg_ptr;
} tcp_hdr_t;

#pragma pack(pop)

#define LINKTYPE_RAW 101  /* Raw IP */

static uint16_t ip_checksum(const void *data, size_t len) {
    const uint16_t *p = data;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

void pcap_open(pcap_writer_t *w, const char *path,
               struct sockaddr_in *client, struct sockaddr_in *server) {
    w->fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0666);
    if (w->fd < 0) return;

    w->client_ip   = client->sin_addr;
    w->client_port = client->sin_port;  /* network byte order */
    w->server_ip   = server->sin_addr;
    w->server_port = server->sin_port;
    w->seq_c2s = 1000;
    w->seq_s2c = 2000;

    pcap_hdr_t hdr = {
        .magic = 0xa1b2c3d4,
        .version_major = 2,
        .version_minor = 4,
        .thiszone = 0,
        .sigfigs = 0,
        .snaplen = 65535,
        .linktype = LINKTYPE_RAW,
    };
    (void)!write(w->fd, &hdr, sizeof(hdr));
}

void pcap_write_packet(pcap_writer_t *w, int direction,
                       const void *data, size_t len) {
    if (w->fd < 0) return;

    size_t ip_len = sizeof(ip_hdr_t) + sizeof(tcp_hdr_t) + len;
    size_t total = sizeof(pcap_pkthdr_t) + ip_len;
    char *buf = calloc(1, total);
    if (!buf) return;

    /* Timestamp */
    struct timeval tv;
    gettimeofday(&tv, NULL);

    pcap_pkthdr_t *pkthdr = (pcap_pkthdr_t *)buf;
    pkthdr->ts_sec   = (uint32_t)tv.tv_sec;
    pkthdr->ts_usec  = (uint32_t)tv.tv_usec;
    pkthdr->incl_len = (uint32_t)ip_len;
    pkthdr->orig_len = (uint32_t)ip_len;

    ip_hdr_t *ip = (ip_hdr_t *)(buf + sizeof(pcap_pkthdr_t));
    tcp_hdr_t *tcp = (tcp_hdr_t *)((char *)ip + sizeof(ip_hdr_t));
    char *payload = (char *)tcp + sizeof(tcp_hdr_t);

    /* IP header */
    ip->ver_ihl  = 0x45;  /* IPv4, 20 byte header */
    ip->tos      = 0;
    ip->tot_len  = htons((uint16_t)ip_len);
    ip->id       = htons(0);
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->protocol = IPPROTO_TCP;

    if (direction == 0) {
        /* Client -> Server */
        ip->saddr = w->client_ip.s_addr;
        ip->daddr = w->server_ip.s_addr;
        tcp->sport = w->client_port;
        tcp->dport = w->server_port;
        tcp->seq   = htonl(w->seq_c2s);
        tcp->ack   = htonl(w->seq_s2c);
        w->seq_c2s += (uint32_t)len;
    } else {
        /* Server -> Client */
        ip->saddr = w->server_ip.s_addr;
        ip->daddr = w->client_ip.s_addr;
        tcp->sport = w->server_port;
        tcp->dport = w->client_port;
        tcp->seq   = htonl(w->seq_s2c);
        tcp->ack   = htonl(w->seq_c2s);
        w->seq_s2c += (uint32_t)len;
    }

    ip->check = ip_checksum(ip, sizeof(ip_hdr_t));

    /* TCP header */
    tcp->doff_flags = 0x50;  /* 20 byte header (5 * 4) */
    tcp->flags      = 0x18;  /* PSH + ACK */
    tcp->window     = htons(65535);
    tcp->check      = 0;     /* skip TCP checksum for simplicity */
    tcp->urg_ptr    = 0;

    /* Payload */
    memcpy(payload, data, len);

    (void)!write(w->fd, buf, total);
    free(buf);
}

void pcap_close(pcap_writer_t *w) {
    if (w->fd >= 0) {
        close(w->fd);
        w->fd = -1;
    }
}
