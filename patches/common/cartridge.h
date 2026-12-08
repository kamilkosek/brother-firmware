#ifndef CFW_CARTRIDGE_H
#define CFW_CARTRIDGE_H

#include <stdint.h>

/* The target supplies four logical color bits, or zero when rules are blocked. */
unsigned cfw_cartridge_continue_colors(void);
unsigned cfw_chip_observation(unsigned color);
void cfw_chip_response(unsigned kind, uint8_t *response);
void cfw_chip_count(const uint8_t *response, uint8_t *flags);
void cfw_chip_faults(const uint8_t *response, uint8_t *empty, uint8_t *flags);

#endif
