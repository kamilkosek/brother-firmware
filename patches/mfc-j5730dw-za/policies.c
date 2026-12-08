#include "policies.h"

#define WORD(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define BYTE(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define STORAGE_FAILED 6u
#define DEFAULT_RULES (BH17_COUNT_BASED_LOW_MASK | (BH17_CONTINUE_EMPTY_MASK << 4))
typedef int (*take_fn)(unsigned, uint32_t, unsigned);
typedef int (*one_fn)(uint32_t);
typedef int (*open_fn)(const char *, unsigned);
typedef int (*io_fn)(int, void *, unsigned);
typedef int (*noarg_fn)(void);
typedef int (*commit_fn)(const char *);

struct rule_cache { uint32_t packed, revision, slot, loaded, status; };
struct record { uint32_t magic, revision, packed, checksum; };
_Static_assert(sizeof(struct rule_cache) == 20, "Policy cache must fit its startup reservation");
static volatile struct rule_cache *cache(void)
{
    return (volatile struct rule_cache *)(uintptr_t)BH17_POLICY_STATE;
}

static uint32_t checksum(const struct record *r)
{
    const uint8_t *bytes = (const uint8_t *)r;
    uint32_t crc = UINT32_MAX;
    unsigned i, j;
    for (i = 0; i < 12; ++i) {
        crc ^= bytes[i];
        for (j = 0; j < 8; ++j) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static const char *path(unsigned slot)
{
    return slot ? "A:\\inkrule1.dat" : "A:\\inkrule0.dat";
}

/* -1 is an I/O failure, 0 is absent, 1 is valid, 2 is damaged. */
static int read_record(unsigned slot, struct record *r)
{
    uint8_t extra;
    int count, tail, closed;
    int fd = ((open_fn)(uintptr_t)0x404feadb)(path(slot), 0);
    if (fd < 0) return ((noarg_fn)(uintptr_t)0x409ff777)() == 2 ? 0 : -1;
    count = ((io_fn)(uintptr_t)0x404ff0a3)(fd, r, sizeof *r);
    tail = count == sizeof *r ? ((io_fn)(uintptr_t)0x404ff0a3)(fd, &extra, 1) : 0;
    closed = ((one_fn)(uintptr_t)0x404fea71)((uint32_t)fd);
    if (count < 0 || tail < 0 || closed != 0) return -1;
    if (count != sizeof *r || tail != 0 || r->magic != 0x31524349u ||
        !r->revision || r->packed > 255 || r->checksum != checksum(r)) return 2;
    return 1;
}

static enum bh17_rules_result storage_lock(void)
{
    uint32_t state[3] = {0};
    uint32_t bus = WORD(0x4282f880), filesystem = WORD(0x4282f88c);
    if (cache()->status == STORAGE_FAILED) return BH17_RULES_UNCERTAIN;
    if (!bus || !filesystem || WORD(0x4282f888) != 0 || BYTE(0x42832e41) != 0 ||
        !WORD(0x428546d4) ||
        ((int (*)(uint32_t *))(uintptr_t)0x40f8a9b4)(state) != 0 || (state[0] & ~8u))
        return BH17_RULES_UNAVAILABLE;
    if (((take_fn)(uintptr_t)0x40a9a28f)(filesystem, 0, 10) != 0) return BH17_RULES_BUSY;
    if (((take_fn)(uintptr_t)0x40a9a28f)(bus, 0, 10) == 0) return BH17_RULES_OK;
    if (((one_fn)(uintptr_t)0x40a9a31d)(filesystem) != 0) {
        cache()->status = STORAGE_FAILED;
        return BH17_RULES_UNCERTAIN;
    }
    return BH17_RULES_BUSY;
}

static int storage_unlock(void)
{
    int bus = ((one_fn)(uintptr_t)0x40a9a31d)(WORD(0x4282f880));
    int filesystem = ((one_fn)(uintptr_t)0x40a9a31d)(WORD(0x4282f88c));
    if (bus != 0 || filesystem != 0) { cache()->status = STORAGE_FAILED; return 0; }
    return 1;
}

static int load_locked(void)
{
    struct record records[2];
    int a = read_record(0, &records[0]);
    int b = read_record(1, &records[1]);
    unsigned slot;
    if (a < 0 || b < 0) return 0;
    if (a == 1 && b == 1 && records[0].revision == records[1].revision &&
        records[0].packed != records[1].packed) return 0;
    slot = b == 1 && (a != 1 || records[1].revision > records[0].revision);
    cache()->packed = a == 1 || b == 1 ? records[slot].packed :
        (a == 0 && b == 0 ? DEFAULT_RULES : 0);
    cache()->revision = a == 1 || b == 1 ? records[slot].revision : 0;
    cache()->slot = a == 1 || b == 1 ? slot : 1;
    cache()->status = a == 2 || b == 2 ? BH17_RULES_UNCERTAIN : BH17_RULES_OK;
    cache()->loaded = 1;
    return 1;
}

struct bh17_rules bh17_rules_get(void)
{
    struct bh17_rules rules = {0, 0};
    if (!cache()->loaded && storage_lock() == BH17_RULES_OK) {
        if (!load_locked()) cache()->status = BH17_RULES_UNAVAILABLE;
        storage_unlock();
    }
    if (cache()->loaded) {
        rules.packed = cache()->packed;
        rules.revision = cache()->revision;
    }
    return rules;
}

unsigned bh17_rules_cached_packed(void)
{
    return cache()->loaded ? cache()->packed : 0;
}

unsigned bh17_rules_status(void)
{
    if (cache()->status == STORAGE_FAILED) return BH17_RULES_UNCERTAIN;
    return cache()->loaded ? cache()->status : BH17_RULES_UNAVAILABLE;
}

int bh17_rules_blocked(void)
{
    return cache()->status == STORAGE_FAILED;
}

enum bh17_rules_result bh17_rules_save(const struct bh17_rule_request *request)
{
    struct record next, check;
    enum bh17_rules_result result = BH17_RULES_BUSY;
    unsigned slot, bits;
    int fd, count, closed, readback;
    if (!request || request->color > 3 || request->low > 1 || request->empty > 1 ||
        request->expected.packed > 255) return BH17_RULES_INVALID;
    result = storage_lock();
    if (result != BH17_RULES_OK) return result;
    if ((!cache()->loaded || cache()->status == BH17_RULES_UNCERTAIN) && !load_locked()) {
        result = BH17_RULES_UNAVAILABLE; goto done;
    }
    if (cache()->packed != request->expected.packed || cache()->revision != request->expected.revision) {
        result = BH17_RULES_STALE; goto done;
    }
    bits = (1u << request->color) | (16u << request->color);
    next.packed = (cache()->packed & ~bits) | (request->low << request->color) |
        (request->empty << (request->color + 4));
    if (next.packed == cache()->packed && cache()->revision && cache()->status == BH17_RULES_OK) {
        result = BH17_RULES_OK; goto done;
    }
    if (cache()->revision == UINT32_MAX) { result = BH17_RULES_INVALID; goto done; }
    next.magic = 0x31524349u;
    next.revision = cache()->revision + 1;
    next.checksum = checksum(&next);
    slot = cache()->slot ^ 1u;
    fd = ((open_fn)(uintptr_t)0x404feadb)(path(slot), 0x19);
    if (fd < 0) { result = BH17_RULES_UNAVAILABLE; goto done; }
    count = ((io_fn)(uintptr_t)0x404ff02d)(fd, &next, sizeof next);
    closed = ((one_fn)(uintptr_t)0x404fea71)((uint32_t)fd);
    result = BH17_RULES_UNCERTAIN;
    if (count != sizeof next || closed != 0) goto uncertain;
    readback = read_record(slot, &check);
    if (readback != 1 || check.revision != next.revision || check.packed != next.packed)
        goto uncertain;
    if (((commit_fn)(uintptr_t)0x40a00185)(path(slot)) != 0) goto uncertain;
    readback = read_record(slot, &check);
    if (readback != 1 || check.revision != next.revision || check.packed != next.packed)
        goto uncertain;
    cache()->packed = next.packed;
    cache()->revision = next.revision;
    cache()->slot = slot;
    cache()->status = BH17_RULES_OK;
    result = BH17_RULES_OK;
    goto done;
uncertain:
    cache()->status = STORAGE_FAILED;
done:
    if (!storage_unlock()) result = BH17_RULES_UNCERTAIN;
    return result;
}

void bh17_counter_flags(uint8_t *out)
{
    struct bh17_rules rules = bh17_rules_get();
    unsigned flags;
    if (bh17_rules_blocked()) {
        out[2] = BYTE(0x4283597e) & 15u;
        out[3] = (BYTE(0x42835982) & 15u) & (uint8_t)~out[2];
        return;
    }
    flags = (unsigned)((noarg_fn)(uintptr_t)0x404d2f6d)();
    unsigned empty = (flags & 15u) & ~(rules.packed >> 4);
    out[2] = (uint8_t)empty;
    out[3] = (uint8_t)((flags >> 4) & ~empty);
}
