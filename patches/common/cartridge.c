#include "cartridge.h"
#include "cartridge_target.h"

unsigned cfw_chip_observation(unsigned color)
{
    if (color >= 4) return 0;
    return ((volatile uint32_t *)(uintptr_t)CFW_CHIP_OBSERVATIONS_ADDRESS)[color];
}

void cfw_chip_response(unsigned kind, uint8_t *response)
{
    if (kind < 32 && (CFW_CHIP_ACTIVE_KINDS & (1u << kind))) {
#if CFW_CHIP_FALLBACK_STATUS_COUNT
        static const uint8_t fallback[] = CFW_CHIP_FALLBACK_STATUSES;
#endif
        unsigned enabled = cfw_cartridge_continue_colors();
        unsigned color;
        for (color = 0; color < 4; ++color) {
            if (response[color] == CFW_CHIP_INACTIVE_STATUS) continue;
            ((volatile uint32_t *)(uintptr_t)CFW_CHIP_OBSERVATIONS_ADDRESS)[color] =
                0x10000u | (kind << 8) | response[color];
            if (!(enabled & (1u << color))) continue;
#if CFW_CHIP_FALLBACK_STATUS_COUNT
            for (unsigned i = 0; i < CFW_CHIP_FALLBACK_STATUS_COUNT; ++i) {
                if (response[color] == fallback[i]) {
                    response[color] = CFW_CHIP_COUNTER_STATUS;
                    break;
                }
            }
#endif
            if ((CFW_CHIP_COUNT_KINDS & (1u << kind)) && response[color] == CFW_CHIP_VALID_STATUS) {
                uint8_t *count = response + CFW_CHIP_COUNT_OFFSET + CFW_CHIP_COUNT_STRIDE * color;
                unsigned high = 0, byte;
                for (byte = 1; byte < CFW_CHIP_COUNT_SIZE; ++byte) high |= count[byte];
                if (high == 0 && count[0] < CFW_CHIP_MINIMUM_REMAINING)
                    count[0] = CFW_CHIP_MINIMUM_REMAINING;
            }
        }
    }
    native_chip_response(kind, response);
}

static unsigned continue_mask(const uint8_t *response)
{
    static const unsigned bits[4] = CFW_CHIP_NATIVE_BITS;
    unsigned enabled = cfw_cartridge_continue_colors();
    unsigned color, mask = 0;
    for (color = 0; color < 4; ++color) {
        unsigned status = response[CFW_CHIP_MESSAGE_STATUS_OFFSET + color];
        if ((enabled & (1u << color)) &&
            (status == CFW_CHIP_VALID_STATUS || status == CFW_CHIP_COUNTER_STATUS))
            mask |= bits[color];
    }
    return mask;
}

void cfw_chip_count(const uint8_t *response, uint8_t *flags)
{
    static const unsigned colors[4] = CFW_CHIP_NATIVE_COLORS;
    static const unsigned errors[4] = CFW_CHIP_ERROR_KEYS;
    static const unsigned bits[4] = CFW_CHIP_NATIVE_BITS;
    unsigned mask, color;
    native_chip_count(response, flags);
    mask = continue_mask(response);
    flags[2] &= (uint8_t)~(mask << 4);
    for (color = 0; color < 4; ++color) {
        unsigned bit = bits[color];
        uint8_t previous = 0;
        if (!(mask & bit) ||
            (((flags[0] | flags[1] | flags[2] | flags[3]) & bit) | (flags[3] & (bit << 4))) ||
            (*(volatile uint8_t *)(uintptr_t)CFW_CHIP_ABSENT_COLORS_ADDRESS & bit)) continue;
        /* Startup restores this stored fault after the count check. */
        ((void (*)(unsigned, unsigned, void *))(uintptr_t)CFW_CHIP_READ_ERROR)(errors[color], 1, &previous);
        if (previous == 1)
            ((void (*)(unsigned, unsigned))(uintptr_t)CFW_CHIP_SET_ERROR)(colors[color], 0);
    }
}

void cfw_chip_faults(const uint8_t *response, uint8_t *empty, uint8_t *flags)
{
    unsigned mask = continue_mask(response);
    flags[2] &= (uint8_t)~(mask << 4);
    /* Recompute selected latches; native validation reasserts other faults. */
    *empty &= (uint8_t)~mask;
    native_chip_faults(response, empty, flags);
}
