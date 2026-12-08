#ifndef BH17_POLICIES_H
#define BH17_POLICIES_H

#include <stdint.h>
#include <stddef.h>

#ifndef BH17_COUNT_BASED_LOW_MASK
#define BH17_COUNT_BASED_LOW_MASK 15u
#endif
#ifndef BH17_CONTINUE_EMPTY_MASK
#define BH17_CONTINUE_EMPTY_MASK 15u
#endif

#if BH17_COUNT_BASED_LOW_MASK < 0 || BH17_COUNT_BASED_LOW_MASK > 15 || \
    BH17_CONTINUE_EMPTY_MASK < 0 || BH17_CONTINUE_EMPTY_MASK > 15
#error Invalid ink policy color mask
#endif

#define BH17_POLICY_STATE 0x41c00d88u
struct bh17_rules { uint32_t packed, revision; };
enum bh17_rules_result {
    BH17_RULES_OK, BH17_RULES_BUSY, BH17_RULES_STALE,
    BH17_RULES_UNAVAILABLE, BH17_RULES_INVALID, BH17_RULES_UNCERTAIN
};
struct bh17_rule_request {
    uint32_t color, low, empty;
    struct bh17_rules expected;
};
struct bh17_rules bh17_rules_get(void);
unsigned bh17_rules_cached_packed(void);
enum bh17_rules_result bh17_rules_save(const struct bh17_rule_request *);
unsigned bh17_rules_status(void);
int bh17_rules_blocked(void);
int bh17_parse_rules(const char *, int, const char *, const char *, const char *,
                     const unsigned char *, size_t, struct bh17_rule_request *);
void bh17_counter_flags(uint8_t *);

#endif
