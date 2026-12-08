#include "maintenance.h"

#define WORD(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define HALF(a) (*(volatile uint16_t *)(uintptr_t)(a))
#define TOKEN WORD(0x41c00d9c)

typedef int (*noarg_fn)(void);
typedef int (*one_fn)(uint32_t);
typedef int (*lock_fn)(uint32_t, uint32_t);
typedef int (*check_fn)(uint32_t, uint32_t, uint32_t *);
typedef int (*event_fn)(const uint32_t *, uint32_t);

static int matches(const unsigned char *bytes, size_t size, const char *text)
{
    size_t i;
    for (i = 0; i < size; ++i) if (!text[i] || bytes[i] != (unsigned char)text[i]) return 0;
    return text[size] == 0;
}

int bh17_parse_maintenance(const char *method, int authenticated, const char *origin,
                          const char *host, const char *type, const unsigned char *body,
                          size_t length, struct bh17_maintenance_request *out)
{
    static const char *const fields[] = {"cfw_action", "cfw_job", "cfw_token", "cfw_confirm"};
    uint32_t values[4] = {0};
    unsigned seen = 0, field;
    size_t start = 0, end, sep, i;
    if (!out || cfw_validate_form_request(method, authenticated, origin, host, type, body, length)
        != CFW_REQUEST_OK) return 0;
    while (start < length) {
        end = start;
        while (end < length && body[end] != '&') ++end;
        sep = start;
        while (sep < end && body[sep] != '=') ++sep;
        if (sep == start || sep == end || sep + 1 == end) return 0;
        for (field = 0; field < 4; ++field)
            if (matches(body + start, sep - start, fields[field])) break;
        if (field == 4 || (seen & (1u << field))) return 0;
        seen |= 1u << field;
        if (field == 0) {
            if (!matches(body + sep + 1, end - sep - 1, "run_maintenance")) return 0;
        } else {
            for (i = sep + 1; i < end; ++i) {
                if (i - sep > 10 || body[i] < '0' || body[i] > '9' ||
                    values[field] > (UINT32_MAX - (body[i] - '0')) / 10u) return 0;
                values[field] = values[field] * 10u + body[i] - '0';
            }
        }
        if (end == length) break;
        start = end + 1;
        if (start == length) return 0;
    }
    if (seen != 15 || values[1] < 1 || values[1] > 9 || values[3] != 1) return 0;
    out->job = values[1]; out->token = values[2];
    return 1;
}

uint32_t bh17_maintenance_token(void) { return TOKEN; }
int bh17_maintenance_blocked(void) { return TOKEN == UINT32_MAX; }

enum bh17_maintenance_result bh17_maintenance_run(const struct bh17_maintenance_request *request)
{
    static const uint32_t resources[] = {0x24, 0x1f, 0x1a};
    uint32_t mutex = WORD(0x42867648), blocked = 0, event = 7, group;
    unsigned i;
    enum bh17_maintenance_result result = BH17_MAINTENANCE_UNAVAILABLE;
    if (!request || request->job < 1 || request->job > 9 || bh17_maintenance_blocked() ||
        !mutex || !WORD(0x428675e4) || !WORD(0x42867638)) return result;
    if (((lock_fn)(uintptr_t)0x40f8b0e4)(mutex, 0) != 0) return BH17_MAINTENANCE_BUSY;
    if (TOKEN != request->token) {
        result = BH17_MAINTENANCE_STALE;
    } else if (TOKEN >= UINT32_MAX - 1 || HALF(0x428675e0) >= 32) {
        result = BH17_MAINTENANCE_UNAVAILABLE;
    } else if (HALF(0x428675e2) || WORD(0x428675e8)) {
        result = BH17_MAINTENANCE_BUSY;
    } else {
        group = ((one_fn)(uintptr_t)0x407dd651)(0x3520) == 1 ?
            WORD(0x4283b8b0) : WORD(0x4283b940);
        if (((check_fn)(uintptr_t)0x40aab1bb)(0x3520, group, &blocked) != 0 || blocked) {
            result = BH17_MAINTENANCE_BLOCKED;
        } else {
            for (i = 0; i < sizeof resources / sizeof resources[0]; ++i)
                if (((one_fn)(uintptr_t)0x40505eaf)(resources[i]) != -41) break;
            if (i != sizeof resources / sizeof resources[0]) {
                result = BH17_MAINTENANCE_BUSY;
            } else {
                ++TOKEN;
                if (((one_fn)(uintptr_t)0x40773783)(request->job) == 0) {
                    if (((event_fn)(uintptr_t)0x40777143)(&event, sizeof event) == 0) {
                        result = BH17_MAINTENANCE_QUEUED;
                    } else if (((noarg_fn)(uintptr_t)0x407738f7)() != 0) {
                        result = BH17_MAINTENANCE_UNCERTAIN;
                    }
                }
            }
        }
    }
    if (result == BH17_MAINTENANCE_UNCERTAIN) TOKEN = UINT32_MAX;
    if (((one_fn)(uintptr_t)0x40f8b10c)(mutex) != 0) {
        TOKEN = UINT32_MAX;
        return BH17_MAINTENANCE_UNCERTAIN;
    }
    return result;
}
