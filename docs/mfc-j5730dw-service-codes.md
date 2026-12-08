# ZA maintenance code catalogue

The exact MFC-J5730DW ZA application contains 68 non-empty entries in its
standard two-digit dispatch table. This is the complete table for codes 00-99,
not a claim that every entry works on this model. Code 100 is an internal
navigation handler, not a two-digit code. The separate Special Maintenance
namespace entered through 00 has 36 non-empty entries, listed below.

Names come from the [model-family service manual](https://www.ifixit.com/Document/OZOgF4AWdYWWYSyi/brother-mfc-j2330dw-j2730dw-j5330dw-j5335dw-j5730dw-j5830dw-j5930dw-service-manual.pdf). Undocumented entries
have deliberately not been assigned guessed meanings. Code 45 is documented
for the J5930DW only; code 37 is exclusive to the end-user maintenance mode.
Firmware presence does not override these restrictions.

The web cleaning buttons use a separate verified nine-job scheduler. General
service-code launches have not been bound to the web page: their native entry
also coordinates maintenance state, the panel application and completion.
Calling a handler directly from HTTP would bypass that lifecycle.

## Panel access

When Ready, hold Home for about five seconds, tap the blank area at the bottom,
then enter `*2864`. Enter `99` at the initial maintenance menu to return to standby.
End-user mode uses `*0#`. Follow the service manual for each operation;
initialization, region, firmware and calibration codes change stored data.
Use the catalogue as a reference; an entry alone does not establish a tested operation.

Mode 76 has its own submenu. These selectors are not standalone maintenance codes:

| Selector | Purge operation |
| --- | --- |
| 1 | Normal |
| 2 | Periodical reset |
| 3 | Power |
| 4 | Initial fill |
| 5 | User reset |
| 6 | Tube refill |
| 7 | Periodic expelling |
| 8 | Periodic suction |
| D | Ink replacement |
| F | Power reset |

## Standard codes

| Code | Function | Entry / completion (Thumb) |
| --- | --- | --- |
| 01 | EEPROM initialization | `0x404512db` / `0x4045132f` |
| 02 | Create head calibration data | `0x406df105` / `0x406dfa59` |
| 03 | Undocumented ZA function | `0x40491a73` / `0x40491a89` |
| 05 | Undocumented ZA function | `0x406e0477` / `0x406e1517` |
| 07 | Undocumented ZA function | `0x4045208f` / `0x4045248d` |
| 08 | ADF performance test | `0x406dfe2d` / `0x406e0473` |
| 09 | Print quality / nozzle test | `0x40958d1f` / `0x40958d9f` |
| 10 | Worker switch settings | `0x4045320f` / `0x40453221` |
| 11 | Print worker switch data | `0x40453559` / `0x404535e3` |
| 12 | LCD test | `0x404526f7` / `0x404527e3` |
| 13 | Control panel key test | `0x4045249b` / `0x404526df` |
| 16 | Undocumented ZA function | `0x4045502b` / `0x4045505b` |
| 17 | Undocumented ZA function | `0x4044c761` / `0x4044cbf7` |
| 20 | Undocumented ZA function | `0x40577543` / `0x4057770d` |
| 21 | Undocumented ZA function | `0x40577a07` / `0x40577ab9` |
| 23 | Undocumented ZA function | `0x40577df1` / `0x40577ef9` |
| 24 | Undocumented ZA function | `0x40578071` / `0x4057841b` |
| 25 | Undocumented ZA function | `0x40451997` / `0x404519b3` |
| 26 | Undocumented ZA function | `0x40578885` / `0x40578b37` |
| 27 | Undocumented ZA function | `0x40577ba1` / `0x40577c7f` |
| 28 | Firmware update from USB | `0x40491e75` / `0x40492235` |
| 29 | Undocumented ZA function | `0x40575317` / `0x40575427` |
| 30 | Undocumented ZA function | `0x40454119` / `0x40454607` |
| 32 | Sensor test | `0x40451379` / `0x404515bb` |
| 34 | Undocumented ZA function | `0x405754ff` / `0x405755ab` |
| 37 | Print dial log (end-user mode only) | `0x404536ad` / `0x4045373f` |
| 40 | Undocumented ZA function | `0x40450ad5` / `0x40450b13` |
| 41 | Undocumented ZA function | `0x4049770f` / `0x40497773` |
| 44 | Undocumented ZA function | `0x40578fa3` / `0x40579235` |
| 45 | PCL/PS settings (J5930DW only) | `0x4057b961` / `0x4057bd79` |
| 46 | Machine information backup | `0x40492bab` / `0x404933c7` |
| 51 | Undocumented ZA function | `0x4045505f` / `0x4045508d` |
| 53 | Transfer received fax data / logs | `0x4044d0e9` / `0x4044d673` |
| 54 | Scan position adjustment | `0x406e28ef` / `0x406e2ae7` |
| 55 | Acquire white/black reference data | `0x406e16ab` / `0x406e1701` |
| 57 | Cartridge IC communication check | `0x4095a07f` / `0x4095a493` |
| 58 | Paper feed correction | `0x4095bbe3` / `0x4095c409` |
| 59 | CIS travel / type settings | `0x406e17dd` / `0x406e2779` |
| 61 | Print files from USB | `0x4095f891` / `0x4096007f` |
| 63 | Move carriage to adjustment position | `0x4095c7cd` / `0x4095c947` |
| 64 | Undocumented ZA function | `0x40496eeb` / `0x40497617` |
| 65 | Print alignment correction | `0x4095abad` / `0x4095b981` |
| 66 | Borderless margin adjustment | `0x4057d2e9` / `0x4057d3ff` |
| 68 | Head data update / calibration backup | `0x40498461` / `0x404997ef` |
| 69 | Carriage speed check | `0x4095a4cf` / `0x4095aa39` |
| 74 | Destination / region settings | `0x40451d6b` / `0x4045247f` |
| 75 | Move carriage to flushing position | `0x40499a13` / `0x40499a65` |
| 76 | Purge menu | `0x4095958b` / `0x4095992b` |
| 77 | Maintenance report | `0x40958f47` / `0x40958fc3` |
| 78 | Touch panel adjustment | `0x404946b5` / `0x40494c6b` |
| 80 | Equipment logs / counters | `0x40496bc9` / `0x40496ca1` |
| 81 | Undocumented ZA function | `0x4095caaf` / `0x4095cae7` |
| 82 | Machine error display | `0x4045328b` / `0x404534ab` |
| 84 | Undocumented ZA function | `0x4049828b` / `0x40498295` |
| 85 | Undocumented ZA function | `0x404982b1` / `0x4049830b` |
| 86 | Undocumented ZA function | `0x4057a8d1` / `0x4057a8f5` |
| 87 | Transmit log over telephone line | `0x4044c347` / `0x4044c3a9` |
| 88 | Assurance mode switches | `0x4045324d` / `0x4045325f` |
| 90 | Undocumented ZA function | `0x404534b9` / `0x404534e3` |
| 91 | Partial EEPROM initialization | `0x4045133d` / `0x4045136b` |
| 92 | Undocumented ZA function | `0x40452dd9` / `0x40452de7` |
| 93 | Undocumented ZA function | `0x40453193` / `0x404531a5` |
| 94 | Undocumented ZA function | `0x404531d1` / `0x404531e3` |
| 95 | Undocumented ZA function | `0x404538b7` / `0x404538e1` |
| 96 | Undocumented ZA function | `0x404517ff` / `0x40451859` |
| 97 | Undocumented ZA function | `0x40499977` / `0x4049999b` |
| 98 | Undocumented ZA function | `0x4045185d` / `0x40451903` |
| 99 | Exit maintenance mode | `0x40451907` / `0x40451993` |

## Special Maintenance namespace

These 36 entries are stored in the original initialized data table at
`0x428334f8`. They belong to a separate namespace entered with `00`;
for example, special 02 is distinct from standard 02. Their purpose and model
availability are unverified. Some entries may be stubs rather than usable
operations. None has a web start binding.

| Special code | Entry / completion (Thumb) |
| --- | --- |
| 00 / 02 | `0x4057a4f7` / `0x4057a4f9` |
| 00 / 07 | `0x405796b9` / `0x405796f5` |
| 00 / 13 | `0x404527fb` / `0x4045281f` |
| 00 / 15 | `0x40454c0b` / `0x40454c71` |
| 00 / 16 | `0x409600bd` / `0x409602b1` |
| 00 / 17 | `0x40454d71` / `0x40454ff3` |
| 00 / 18 | `0x40454ff7` / `0x40455027` |
| 00 / 20 | `0x40493621` / `0x4049365f` |
| 00 / 21 | `0x406e42cd` / `0x406e48db` |
| 00 / 22 | `0x406e48dd` / `0x406e499d` |
| 00 / 24 | `0x40493775` / `0x4049377f` |
| 00 / 25 | `0x404946b5` / `0x40495f6b` |
| 00 / 27 | `0x40961587` / `0x4096161f` |
| 00 / 28 | `0x4095ce5f` / `0x4095cec5` |
| 00 / 29 | `0x40960447` / `0x40961121` |
| 00 / 30 | `0x4045462d` / `0x40454a27` |
| 00 / 31 | `0x4057a9a1` / `0x4057aabd` |
| 00 / 33 | `0x40454a8d` / `0x40454b2f` |
| 00 / 36 | `0x40959135` / `0x409593bd` |
| 00 / 41 | `0x40575dbd` / `0x40575dd7` |
| 00 / 42 | `0x40575f5f` / `0x40576053` |
| 00 / 43 | `0x4057608f` / `0x40576279` |
| 00 / 44 | `0x405763d9` / `0x4057655d` |
| 00 / 45 | `0x4057677f` / `0x40576959` |
| 00 / 46 | `0x40576a85` / `0x40576c23` |
| 00 / 47 | `0x40576d6d` / `0x40576e5f` |
| 00 / 48 | `0x40575df3` / `0x40575df5` |
| 00 / 49 | `0x40575df9` / `0x40575ed5` |
| 00 / 51 | `0x40576ea7` / `0x40576fb3` |
| 00 / 56 | `0x406e2be7` / `0x406e3e8b` |
| 00 / 58 | `0x4095f429` / `0x4095f465` |
| 00 / 67 | `0x4095da8d` / `0x4095ea97` |
| 00 / 69 | `0x4095cffd` / `0x4095d2e5` |
| 00 / 79 | `0x40959a07` / `0x40959f19` |
| 00 / 81 | `0x4095f529` / `0x4095f5b1` |
| 00 / 83 | `0x4057cb9b` / `0x4057ce35` |
