#ifndef BH17_EEPROM_H
#define BH17_EEPROM_H

#include <stdint.h>

enum bh17_eeprom_result {
    BH17_EEPROM_OK, BH17_EEPROM_INVALID, BH17_EEPROM_BUSY,
    BH17_EEPROM_IO, BH17_EEPROM_RESTORED, BH17_EEPROM_UNCERTAIN,
    BH17_EEPROM_UNLOCK_FAILED
};

struct bh17_eeprom_transaction {
    uint32_t semaphore;
    uint16_t total_address, sensor_address;
    uint8_t previous[11];
    uint8_t locked, attempted, ready, color;
};

/* Zero-initialize the transaction. The caller must exclude native accounting
 * until after RAM publication; the native EEPROM lock guards must be patched. */
enum bh17_eeprom_result bh17_eeprom_begin(struct bh17_eeprom_transaction *, unsigned color);
enum bh17_eeprom_result bh17_eeprom_commit(struct bh17_eeprom_transaction *, const uint8_t counters[9]);
enum bh17_eeprom_result bh17_eeprom_calibrate(struct bh17_eeprom_transaction *, const uint8_t counters[9], unsigned near);
enum bh17_eeprom_result bh17_eeprom_restore(struct bh17_eeprom_transaction *);
enum bh17_eeprom_result bh17_eeprom_end(struct bh17_eeprom_transaction *);

#endif
