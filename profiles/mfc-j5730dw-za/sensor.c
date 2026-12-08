#include "eeprom.h"
#include "resources.h"
#include "policies.h"
#include <stdint.h>

#define BYTE(a) (*(volatile uint8_t *)(uintptr_t)(a))
typedef int (*status_fn)(void);
typedef uint32_t (*color_fn)(unsigned);
typedef void (*read_fn)(unsigned, unsigned, void *);

int cfw_count_based_sensor(unsigned index)
{
    static const unsigned order[4] = {0, 2, 1, 3};
    static const unsigned colors[4] = {0, 0x11, 0x12, 0x13};
    struct bh17_eeprom_transaction transaction = {0};
    enum bh17_eeprom_result result;
    uint64_t total = 0;
    uint32_t threshold, low_threshold;
    unsigned i, logical, rules;
    uint8_t latch = 0;
    int full;
    if (index >= 4) return 0;
    logical = order[index];
    if (bh17_rules_blocked()) return (BYTE(0x42835982) & (1u << logical)) == 0;
    if (((status_fn)(uintptr_t)0x40a6f3e3)() != -1) {
        uint32_t sample = ((color_fn)(uintptr_t)0x40a704b7)(index);
        BYTE(0x4282ed84 + index) = (uint8_t)sample;
        full = sample >= 0x77;
    } else {
        ((read_fn)(uintptr_t)0x40a6949d)(0x596, 1, &latch);
        full = (latch & (1u << index)) != 0;
    }
    if (bh17_calibration_active()) return (BYTE(0x42835982) & (1u << logical)) == 0;
    rules = bh17_rules_get().packed;
    if (bh17_rules_blocked()) return (BYTE(0x42835982) & (1u << logical)) == 0;
    if (!(rules & (1u << logical))) return full;
    threshold = ((color_fn)(uintptr_t)0x40a65df1)(colors[logical]);
    low_threshold = ((color_fn)(uintptr_t)0x40a65f67)(colors[logical]);
    if (threshold <= low_threshold) return full;
    result = bh17_eeprom_begin(&transaction, logical);
    if (result == BH17_EEPROM_BUSY) return (BYTE(0x42835982) & (1u << logical)) == 0;
    if (result != BH17_EEPROM_OK) return full;
    for (i = 0; i < 5; ++i) total = (total << 8) | transaction.previous[i];
    if (bh17_eeprom_end(&transaction) != BH17_EEPROM_OK) return full;
    return total < threshold - low_threshold;
}
