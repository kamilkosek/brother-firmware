#include "resources.h"
#include "native_backend.h"
#include <stddef.h>

#define WORD(a) (*(volatile uint32_t *)(uintptr_t)(a))
typedef int (*noarg_fn)(void);
typedef int (*one_fn)(uint32_t);
typedef int (*lock_fn)(uint32_t, uint32_t);
typedef int (*reserve_fn)(unsigned, uint32_t *, uint32_t);
typedef int (*system_fn)(uint32_t *);

static uint32_t marker(void)
{
    return (uint32_t)(uintptr_t)&cfw_save_level;
}

static int manager_lock(void)
{
    uint32_t mutex = WORD(0x4283b840);
    return WORD(0x4283b844) == 1 && mutex &&
        ((lock_fn)(uintptr_t)0x40f8b0e4)(mutex, 0) == 0;
}

static int manager_unlock(void)
{
    return ((one_fn)(uintptr_t)0x40f8b10c)(WORD(0x4283b840)) == 0;
}

enum bh17_reserve_result bh17_reserve_printer(struct bh17_reservation *r)
{
    int task, result;
    if (!r || r->held) return BH17_RESERVE_BUSY;
    task = ((noarg_fn)(uintptr_t)0x40f8ab94)();
    if (task <= 0 || task > 65535 || !manager_lock()) return BH17_RESERVE_BUSY;
    r->owner = (uint32_t)task;
    result = ((reserve_fn)(uintptr_t)0x4063a383)(1, &r->owner, marker());
    r->held = result == 0;
    if (!manager_unlock()) return BH17_RESERVE_UNCERTAIN;
    return r->held ? BH17_RESERVE_OK : BH17_RESERVE_BUSY;
}

int bh17_release_printer(struct bh17_reservation *r)
{
    int result;
    if (!r || !r->held || !manager_lock()) return 0;
    result = ((one_fn)(uintptr_t)0x4063a43b)(r->owner);
    if (result == 0) r->held = 0;
    return manager_unlock() && result == 0;
}

int bh17_calibration_active(void)
{
    uint32_t owner, slot;
    if (WORD(0x42161244) != 2) return 0;
    owner = WORD(0x42161248);
    slot = owner >> 16;
    if (slot >= 256) return 0;
    slot = 0x423664f4 + slot * 16;
    return WORD(slot) == 1 && (WORD(slot + 4) & 65535) == (owner & 65535) &&
        WORD(slot + 8) == 1 && WORD(slot + 12) == marker();
}

int bh17_critical_enter(void)
{
    uint32_t state[3] = {0};
    if (((system_fn)(uintptr_t)0x40f8a9b4)(state) != 0 || (state[0] & ~8u)) return 0;
    return ((noarg_fn)(uintptr_t)0x40f8b488)() == 0;
}

int bh17_critical_leave(void)
{
    return ((noarg_fn)(uintptr_t)0x40f8b614)() == 0;
}
