#include <stdint.h>
#include "panel.h"

typedef int (*output_fn)(uint32_t, const char *);
typedef int (*auth_fn)(uint32_t, uint32_t *);
typedef int (*env_fn)(uint32_t, const char *, char *, uint32_t);
typedef int (*total_fn)(unsigned, unsigned char *, unsigned);
typedef uint32_t (*color_fn)(unsigned);
typedef int (*renderer_fn)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
typedef int (*page_fn)(uint32_t, renderer_fn, const char *, const char *, uint32_t);

static int emit(uint32_t context, const char *text)
{
    return ((output_fn)(uintptr_t)0x409f266f)(context, text);
}

static int number(uint32_t context, uint64_t value)
{
    static const uint64_t places[] = {UINT64_C(1000000000000), UINT64_C(100000000000),
        UINT64_C(10000000000), UINT64_C(1000000000), UINT64_C(100000000),
        UINT64_C(10000000), UINT64_C(1000000), UINT64_C(100000), UINT64_C(10000),
        UINT64_C(1000), UINT64_C(100), UINT64_C(10), UINT64_C(1)};
    char text[14];
    unsigned index, used = 0;
    if (value > UINT64_C(0xffffffffff)) return -1;
    for (index = 0; index < sizeof places / sizeof places[0]; ++index) {
        char digit = '0';
        while (value >= places[index]) {
            value -= places[index];
            ++digit;
        }
        if (used || digit != '0' || places[index] == 1) text[used++] = digit;
    }
    text[used] = 0;
    return emit(context, text);
}

static int diagnostic_renderer(uint32_t context, uint32_t p2, uint32_t p3,
                               uint32_t p4, uint32_t p5, uint32_t p6)
{
    static const unsigned colors[4] = {0, 0x11, 0x12, 0x13};
    static const char *const names[4] = {"Black", "Yellow", "Cyan", "Magenta"};
    uint32_t logged = 0;
    char method[16] = {0};
    unsigned i, j;
    int result = ((renderer_fn)(uintptr_t)0x40e5e3bd)(context, p2, p3, p4, p5, p6);
    if (result != 0) return result;
    if (emit(context, BH17_PANEL_START "Ink counter diagnostics</h2>") != 0) return -1;
    if (((auth_fn)(uintptr_t)0x409d2ce5)(context, &logged) != 0 || logged != 1) {
        return emit(context, "<p>Sign in to view consumption counters.</p></section>");
    }
    if (((env_fn)(uintptr_t)0x40e820bf)(context, "REQUEST_METHOD", method, sizeof method) != 0 ||
        method[0] != 'G' || method[1] != 'E' || method[2] != 'T' || method[3] != 0) {
        return emit(context, "<p>Reload this page to view counters. Calibration is unavailable.</p></section>");
    }
    if (emit(context, "<p>Read-only diagnostic build. Refresh while the printer is idle.</p>"
             "<table><tr><th>Color</th><th>Total consumption</th>"
             "<th>Consumption since low ink</th><th>Native level (%)</th></tr>") != 0) return -1;
    for (i = 0; i < 4; ++i) {
        unsigned char raw[5] = {0};
        uint64_t total = 0;
        uint32_t sensor, percent;
        if (((total_fn)(uintptr_t)0x40a025c9)(colors[i], raw, sizeof raw) != 5) {
            return emit(context, "</table><p>Native counter read failed.</p></section>");
        }
        for (j = 0; j < sizeof raw; ++j) total = (total << 8) | raw[j];
        sensor = ((color_fn)(uintptr_t)0x40a02621)(colors[i]);
        percent = ((color_fn)(uintptr_t)0x40a66141)(colors[i]);
        if (percent > 100) {
            return emit(context, "</table><p>Native level is invalid.</p></section>");
        }
        if (emit(context, "<tr><td>") != 0 || emit(context, names[i]) != 0 ||
            emit(context, "</td><td>") != 0 || number(context, total) != 0 ||
            emit(context, "</td><td>") != 0 || number(context, sensor) != 0 ||
            emit(context, "</td><td>") != 0 || number(context, percent) != 0 ||
            emit(context, "</td></tr>") != 0) return -1;
    }
    return emit(context, "</table><p>These values are reported by the native firmware. "
                "No calibration has been applied.</p></section>");
}

int bh17_diagnostic_page(uint32_t context)
{
    return ((page_fn)(uintptr_t)0x409d2e9b)(context, diagnostic_renderer,
                (const char *)(uintptr_t)0x419e8874, "", 1);
}
