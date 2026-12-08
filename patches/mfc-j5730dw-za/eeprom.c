#include "eeprom.h"
#include <stddef.h>

#define BYTE(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define WORD(a) (*(volatile uint32_t *)(uintptr_t)(a))
typedef int (*take_fn)(uint32_t, uint32_t, uint32_t);
typedef int (*give_fn)(uint32_t);
typedef int (*physical_fn)(unsigned, unsigned, uint8_t *, unsigned);

static int physical(unsigned address, unsigned length, uint8_t *bytes, unsigned write)
{
    return ((physical_fn)(uintptr_t)0x40473a85)(address, length, bytes, write) == 1;
}

static int equal(const uint8_t *a, const uint8_t *b, unsigned length)
{
    unsigned i;
    for (i = 0; i < length; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static void cache(unsigned address, const uint8_t *bytes, unsigned length)
{
    unsigned i;
    if (BYTE(0x4282f846)) {
        volatile uint8_t *destination = (volatile uint8_t *)(uintptr_t)(WORD(0x4282f85c) + address);
        for (i = 0; i < length; ++i) destination[i] = bytes[i];
    }
}

static int verified(unsigned address, unsigned length, const uint8_t *bytes)
{
    uint8_t check[5];
    int written = physical(address, length, (uint8_t *)bytes, 1);
    int read = physical(address, length, check, 0);
    if (read) cache(address, check, length);
    else BYTE(0x4282f846) = 0;
    return written && read && equal(bytes, check, length);
}

enum bh17_eeprom_result bh17_eeprom_end(struct bh17_eeprom_transaction *t)
{
    if (!t || !t->locked) return BH17_EEPROM_INVALID;
    t->ready = 0;
    if (((give_fn)(uintptr_t)0x40a9a31d)(t->semaphore) != 0) return BH17_EEPROM_UNLOCK_FAILED;
    t->locked = 0;
    return BH17_EEPROM_OK;
}

enum bh17_eeprom_result bh17_eeprom_begin(struct bh17_eeprom_transaction *t, unsigned color)
{
    static const uint16_t totals[4] = {0x9f, 0xa9, 0xa4, 0xae};
    static const uint16_t sensors[4] = {0xb3, 0xbb, 0xb7, 0xbf};
    uint32_t capacity, cache_address;
    enum bh17_eeprom_result result;
    if (!t || t->locked || color >= 4) return BH17_EEPROM_INVALID;
    t->locked = t->ready = t->attempted = 0;
    t->semaphore = WORD(0x41ecde04);
    if (!t->semaphore || t->semaphore > 255) return BH17_EEPROM_INVALID;
    if (((take_fn)(uintptr_t)0x40a9a28f)(t->semaphore, 0, 10) != 0) return BH17_EEPROM_BUSY;
    t->locked = 1;
    capacity = WORD(0x4282f858);
    cache_address = WORD(0x4282f85c);
    result = BH17_EEPROM_INVALID;
    if (BYTE(0x4282f844) != 1 || BYTE(0x41ecde10) < 1 || BYTE(0x41ecde10) > 6 ||
        capacity < 0xc3 || capacity > 0x8000 || WORD(0x41ecde08) != capacity ||
        WORD(0x41ecde0c) != 0 || (BYTE(0x4282f846) &&
        (!cache_address || cache_address > UINT32_MAX - 0x8000))) goto failed;
    t->total_address = totals[color];
    t->sensor_address = sensors[color];
    t->color = (uint8_t)color;
    result = BH17_EEPROM_IO;
    if (!physical(t->total_address, 5, t->previous, 0) ||
        !physical(t->sensor_address, 4, t->previous + 5, 0)) goto failed;
    t->ready = 1;
    return BH17_EEPROM_OK;
failed:
    if (bh17_eeprom_end(t) != BH17_EEPROM_OK) return BH17_EEPROM_UNLOCK_FAILED;
    return result;
}

enum bh17_eeprom_result bh17_eeprom_restore(struct bh17_eeprom_transaction *t)
{
    int restored = 1;
    if (!t || !t->locked || !t->ready) return BH17_EEPROM_INVALID;
    if ((t->attempted & 1) && !verified(t->total_address, 5, t->previous)) restored = 0;
    if ((t->attempted & 2) && !verified(t->sensor_address, 4, t->previous + 5)) restored = 0;
    if ((t->attempted & 4) && !verified(0x596, 1, t->previous + 9)) restored = 0;
    if ((t->attempted & 8) && !verified(0x515, 1, t->previous + 10)) restored = 0;
    if (!restored) {
        BYTE(0x4282f846) = 0;
        return BH17_EEPROM_UNCERTAIN;
    }
    t->attempted = 0;
    return BH17_EEPROM_RESTORED;
}

enum bh17_eeprom_result bh17_eeprom_commit(struct bh17_eeprom_transaction *t, const uint8_t counters[9])
{
    if (!t || !t->locked || !t->ready || t->attempted || !counters) return BH17_EEPROM_INVALID;
    if (!equal(t->previous, counters, 5)) {
        t->attempted |= 1;
        if (!verified(t->total_address, 5, counters)) return bh17_eeprom_restore(t);
    }
    if (!equal(t->previous + 5, counters + 5, 4)) {
        t->attempted |= 2;
        if (!verified(t->sensor_address, 4, counters + 5)) return bh17_eeprom_restore(t);
    }
    cache(t->total_address, counters, 5);
    cache(t->sensor_address, counters + 5, 4);
    return BH17_EEPROM_OK;
}

enum bh17_eeprom_result bh17_eeprom_calibrate(struct bh17_eeprom_transaction *t,
                                             const uint8_t counters[9], unsigned near)
{
    static const unsigned physical_order[4] = {0, 2, 1, 3};
    unsigned physical_index, bit, pair;
    uint8_t latch, warning;
    enum bh17_eeprom_result result;
    if (!t || !t->locked || !t->ready || t->color >= 4 || near > 1 || t->attempted || !counters)
        return BH17_EEPROM_INVALID;
    if (WORD(0x4282f858) < 0x597) return BH17_EEPROM_INVALID;
    if (!physical(0x596, 1, t->previous + 9, 0) ||
        !physical(0x515, 1, t->previous + 10, 0)) return BH17_EEPROM_IO;
    physical_index = physical_order[t->color];
    bit = 1u << physical_index;
    pair = 3u << (2 * physical_index);
    latch = (uint8_t)((t->previous[9] & ~bit) | (near ? 0 : bit));
    warning = (uint8_t)((t->previous[10] & ~pair) | (near ? 1u << (2 * physical_index) : 0));
    result = bh17_eeprom_commit(t, counters);
    if (result != BH17_EEPROM_OK) return result;
    if (latch != t->previous[9]) {
        t->attempted |= 4;
        if (!verified(0x596, 1, &latch)) return bh17_eeprom_restore(t);
    }
    if (warning != t->previous[10]) {
        t->attempted |= 8;
        if (!verified(0x515, 1, &warning)) return bh17_eeprom_restore(t);
    }
    cache(0x596, &latch, 1);
    cache(0x515, &warning, 1);
    return BH17_EEPROM_OK;
}
