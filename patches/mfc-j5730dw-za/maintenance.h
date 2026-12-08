#ifndef BH17_MAINTENANCE_H
#define BH17_MAINTENANCE_H

#include "web_request.h"

struct bh17_maintenance_request {
    uint32_t job;
    uint32_t token;
};

enum bh17_maintenance_result {
    BH17_MAINTENANCE_QUEUED,
    BH17_MAINTENANCE_BUSY,
    BH17_MAINTENANCE_STALE,
    BH17_MAINTENANCE_BLOCKED,
    BH17_MAINTENANCE_UNAVAILABLE,
    BH17_MAINTENANCE_UNCERTAIN
};

int bh17_parse_maintenance(const char *, int, const char *, const char *,
                          const char *, const unsigned char *, size_t,
                          struct bh17_maintenance_request *);
uint32_t bh17_maintenance_token(void);
int bh17_maintenance_blocked(void);
enum bh17_maintenance_result bh17_maintenance_run(const struct bh17_maintenance_request *);

#endif
