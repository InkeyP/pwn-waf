#include "utils.h"

#if defined(WAF_MODE_ptrace) || defined(WAF_MODE_embed)
#include "tracer.h"
#endif

#ifdef WAF_MODE_proxy
#include "proxy.h"
#endif

/* Always need these */
#include "logger.h"
#include "waf.h"

int main(int argc, char* argv[]) {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    log_init(LOG_PATH);
    waf_init();

#if defined(WAF_MODE_ptrace) || defined(WAF_MODE_embed)
    tracer_t tracer;
    tracer_init(&tracer);

    do {
        tracer_spawn(&tracer, argc, argv);
        tracer_loop(&tracer);
    } while (AUTO_RESTART);

#elif defined(WAF_MODE_proxy)
    (void)argc; (void)argv;
    proxy_t proxy;
    proxy_init(&proxy);
    proxy_run(&proxy);

#else
#error "Define WAF_MODE_ptrace, WAF_MODE_embed, or WAF_MODE_proxy via Makefile"
#endif

    log_close();
    return 0;
}
