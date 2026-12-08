#include "native_backend.h"
#include "eeprom.h"
#include "resources.h"
#include "policies.h"

#define BYTE(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define WORD(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define QUAD(a) (*(volatile uint64_t *)(uintptr_t)(a))
typedef uint32_t (*color_fn)(unsigned);

static const unsigned colors[4] = {0, 0x11, 0x12, 0x13};
static const unsigned physical[4] = {0, 2, 1, 3};
static const unsigned raw_bits[4] = {8, 4, 2, 1};
static const uint32_t flag_addresses[7] = {
    0x42835982, 0x4282ed37, 0x4282ed8b, 0x4282ed27,
    0x4282ecf3, 0x4283597e, 0x42835985
};

static uint64_t decode(const uint8_t *bytes, unsigned count)
{
    uint64_t value = 0;
    while (count--) value = (value << 8) | *bytes++;
    return value;
}

static void encode(uint8_t *bytes, unsigned count, uint64_t value)
{
    while (count) { bytes[--count] = (uint8_t)value; value >>= 8; }
}

static unsigned gated(unsigned i)
{
    unsigned bit = 1u << i;
    return (BYTE(0x4283597e) & bit) || (BYTE(0x4283598b) & raw_bits[i]) ||
        (BYTE(0x42835b3a) & (0x80u >> i));
}

static unsigned calibration_gated(unsigned i, unsigned allow_counter_empty)
{
    unsigned kind = BYTE(0x42835a78 + 3 - i);
    if (!allow_counter_empty || bh17_rules_blocked() ||
        !(bh17_rules_cached_packed() & (16u << i)) || (kind != 1 && kind != 2))
        return gated(i);
    return (BYTE(0x4283598b) & raw_bits[i]) ||
        (BYTE(0x42835b3a) & (0x80u >> i));
}

static void model(unsigned i, struct cfw_native_level *state)
{
    state->threshold = ((color_fn)(uintptr_t)0x40a65df1)(colors[i]);
    state->low_threshold = ((color_fn)(uintptr_t)0x40a65f67)(colors[i]);
    state->baseline = ((color_fn)(uintptr_t)0x40a66023)(colors[i]);
    state->near = (BYTE(0x42835982) & (1u << i)) != 0;
    state->gated_empty = gated(i) != 0;
}

int cfw_read_state(unsigned i, struct cfw_native_level *state)
{
    struct bh17_eeprom_transaction t = {0};
    if (!state || i >= 4) return 0;
    model(i, state);
    if (bh17_eeprom_begin(&t, i) != BH17_EEPROM_OK) return 0;
    state->total = decode(t.previous, 5);
    state->sensor = (uint32_t)decode(t.previous + 5, 4);
    return bh17_eeprom_end(&t) == BH17_EEPROM_OK;
}

struct snapshot {
    uint64_t total, pending;
    uint32_t sensor;
    uint8_t fraction[3], flags[7], debounce, kind[2];
};

static unsigned flag_mask(unsigned i, unsigned field)
{
    unsigned bit = 1u << i;
    if (field == 0) return bit;
    if (field < 4) return raw_bits[i];
    if (field == 4) return 1u << physical[i];
    if (field == 5) return bit | (bit << 4);
    return bit << 4;
}

static void snapshot(unsigned i, struct snapshot *s)
{
    unsigned j;
    s->total = QUAD(0x42212ef8 + 8 * i);
    s->sensor = WORD(0x42212f80 + 4 * i);
    s->pending = QUAD(0x42213050 + 8 * i);
    s->fraction[0] = BYTE(0x42212f18 + i);
    s->fraction[1] = BYTE(0x42212f90 + i);
    s->fraction[2] = BYTE(0x42213070 + i);
    for (j = 0; j < 7; ++j) s->flags[j] = BYTE(flag_addresses[j]) & flag_mask(i, j);
    s->debounce = BYTE(0x4282ecdc + i);
    s->kind[0] = BYTE(0x42835a78 + 3 - i);
    s->kind[1] = BYTE(0x42835b14 + 3 - i);
}

static int unchanged(unsigned i, const struct snapshot *s, unsigned allow_counter_empty)
{
    struct snapshot now;
    unsigned j;
    snapshot(i, &now);
    if (s->total != now.total || s->sensor != now.sensor || s->pending != now.pending ||
        s->kind[0] != now.kind[0] || s->kind[1] != now.kind[1] ||
        calibration_gated(i, allow_counter_empty)) return 0;
    for (j = 0; j < 3; ++j) if (s->fraction[j] != now.fraction[j]) return 0;
    for (j = 0; j < 7; ++j) if (s->flags[j] != now.flags[j]) return 0;
    return 1;
}

static void publish(unsigned i, const struct snapshot *s)
{
    unsigned j, mask;
    QUAD(0x42212ef8 + 8 * i) = s->total;
    WORD(0x42212f80 + 4 * i) = s->sensor;
    QUAD(0x42213050 + 8 * i) = s->pending;
    BYTE(0x42212f18 + i) = s->fraction[0];
    BYTE(0x42212f90 + i) = s->fraction[1];
    BYTE(0x42213070 + i) = s->fraction[2];
    for (j = 0; j < 7; ++j) {
        mask = flag_mask(i, j);
        BYTE(flag_addresses[j]) = (uint8_t)((BYTE(flag_addresses[j]) & ~mask) | s->flags[j]);
    }
    BYTE(0x4282ecdc + i) = s->debounce;
}

enum cfw_save_result cfw_save_level(const struct cfw_level_request *request)
{
    struct bh17_reservation reservation = {0};
    struct bh17_eeprom_transaction t = {0};
    struct cfw_native_level state, plan;
    struct snapshot old, next;
    enum cfw_save_result result = CFW_SAVE_INVALID;
    enum bh17_eeprom_result storage;
    enum bh17_reserve_result reserved;
    unsigned mask, i = 0, j, allow_counter_empty;
    uint8_t counters[9], percent;
    if (!request || !request->mask_explicit) return result;
    mask = request->selected_mask;
    if (!mask || mask > 8 || (mask & (mask - 1)) || !(request->expected_mask & mask)) return result;
    while ((1u << i) != mask) ++i;
    allow_counter_empty = bh17_rules_get().packed & (16u << i);
    result = CFW_SAVE_BUSY;
    reserved = bh17_reserve_printer(&reservation);
    if (reserved != BH17_RESERVE_OK) {
        if (reserved == BH17_RESERVE_UNCERTAIN) result = CFW_SAVE_ROLLBACK_FAILED;
        goto finish;
    }
    model(i, &state);
    storage = bh17_eeprom_begin(&t, i);
    if (storage != BH17_EEPROM_OK) {
        if (storage != BH17_EEPROM_BUSY) result = CFW_SAVE_IO_ROLLED_BACK;
        if (storage == BH17_EEPROM_UNLOCK_FAILED) result = CFW_SAVE_ROLLBACK_FAILED;
        goto finish;
    }
    state.total = decode(t.previous, 5);
    state.sensor = (uint32_t)decode(t.previous + 5, 4);
    snapshot(i, &old);
    result = CFW_SAVE_STALE;
    if (state.total != request->expected_total[i] || state.total != old.total || state.sensor != old.sensor)
        goto finish;
    result = CFW_SAVE_DEVICE_FAULT;
    state.gated_empty = calibration_gated(i, allow_counter_empty) != 0;
    if (state.gated_empty) goto finish;
    result = CFW_SAVE_INVALID;
    if (cfw_calibration_plan(&state, request->remaining[i], &plan) != CFW_NATIVE_OK ||
        (state.baseline && state.near != plan.near && request->remaining[i] != 100)) goto finish;
    if (cfw_native_display(&plan, &percent) != CFW_NATIVE_OK || percent != request->remaining[i]) goto finish;
    next = old;
    next.total = plan.total;
    next.sensor = plan.sensor;
    next.pending = 0;
    for (j = 0; j < 3; ++j) next.fraction[j] = 0;
    next.flags[0] = plan.near ? mask : 0;
    for (j = 1; j < 4; ++j) next.flags[j] = plan.near ? raw_bits[i] : 0;
    next.flags[4] = plan.near ? 0 : 1u << physical[i];
    next.flags[5] = next.flags[6] = plan.near ? mask << 4 : 0;
    next.debounce = 3;
    encode(counters, 5, plan.total);
    encode(counters + 5, 4, plan.sensor);
    storage = bh17_eeprom_calibrate(&t, counters, plan.near);
    result = CFW_SAVE_IO_ROLLED_BACK;
    if (storage != BH17_EEPROM_OK) {
        if (storage == BH17_EEPROM_UNCERTAIN) result = CFW_SAVE_ROLLBACK_FAILED;
        goto finish;
    }
    if (!bh17_critical_enter()) goto rollback;
    if (!bh17_calibration_active() || !unchanged(i, &old, allow_counter_empty)) {
        if (!bh17_critical_leave()) { result = CFW_SAVE_ROLLBACK_FAILED; goto finish; }
        goto rollback;
    }
    publish(i, &next);
    if (!bh17_critical_leave()) { result = CFW_SAVE_ROLLBACK_FAILED; goto finish; }
    result = CFW_SAVE_OK;
    goto finish;
rollback:
    if (bh17_eeprom_restore(&t) != BH17_EEPROM_RESTORED) result = CFW_SAVE_ROLLBACK_FAILED;
finish:
    if (t.locked && bh17_eeprom_end(&t) != BH17_EEPROM_OK) result = CFW_SAVE_ROLLBACK_FAILED;
    if (reservation.held && !bh17_release_printer(&reservation)) result = CFW_SAVE_ROLLBACK_FAILED;
    return result;
}
