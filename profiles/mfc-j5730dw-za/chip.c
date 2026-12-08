#include "cartridge.h"
#include "policies.h"

unsigned cfw_cartridge_continue_colors(void)
{
    struct bh17_rules rules = bh17_rules_get();
    return bh17_rules_blocked() ? 0 : (rules.packed >> 4) & 15u;
}
