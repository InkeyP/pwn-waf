#ifndef PROXY_H
#define PROXY_H

#include "utils.h"
#include "logger.h"
#include "waf.h"
#include "pcap_writer.h"

typedef struct {
    int listen_fd;
    int pcap_enabled;
} proxy_t;

void proxy_init(proxy_t *p);
void proxy_run(proxy_t *p);

#endif /* PROXY_H */
