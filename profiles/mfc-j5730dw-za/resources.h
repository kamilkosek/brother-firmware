#ifndef BH17_RESOURCES_H
#define BH17_RESOURCES_H

#include <stdint.h>

struct bh17_reservation { uint32_t owner; uint8_t held; };
enum bh17_reserve_result {
    BH17_RESERVE_UNCERTAIN = -1,
    BH17_RESERVE_BUSY = 0,
    BH17_RESERVE_OK = 1
};
enum bh17_reserve_result bh17_reserve_printer(struct bh17_reservation *);
int bh17_release_printer(struct bh17_reservation *);
int bh17_calibration_active(void);
int bh17_critical_enter(void);
int bh17_critical_leave(void);

#endif
