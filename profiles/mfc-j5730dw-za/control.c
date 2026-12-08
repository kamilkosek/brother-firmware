#include "native_backend.h"
#include "panel.h"
#include "policies.h"
#include "maintenance.h"
#include "service_codes.h"
#include "cartridge.h"

typedef int (*output_fn)(uint32_t, const char *);
typedef int (*auth_fn)(uint32_t, uint32_t *);
typedef int (*env_fn)(uint32_t, const char *, char *, uint32_t);
typedef const char *(*header_fn)(uint32_t, const char *);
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
        while (value >= places[index]) { value -= places[index]; ++digit; }
        if (used || digit != '0' || places[index] == 1) text[used++] = digit;
    }
    text[used] = 0;
    return emit(context, text);
}

static const uint32_t *http_request(uint32_t context)
{
    const uint32_t *request = (const uint32_t *)(uintptr_t)context;
    const uint32_t *unit;
    if (!request || request[0] != 0x013106c1 || !request[8]) return NULL;
    unit = (const uint32_t *)(uintptr_t)request[8];
    return (const uint32_t *)(uintptr_t)unit[11];
}

static const char *header(const uint32_t *http, const char *name)
{
    return ((header_fn)(uintptr_t)0x40dae9b3)(http[18], name);
}

static int length(const char *text, uint32_t *out)
{
    uint32_t value = 0;
    unsigned i;
    if (!text) return 0;
    for (i = 0; text[i]; ++i) {
        if (i >= 4 || text[i] < '0' || text[i] > '9') return 0;
        value = value * 10 + (unsigned)(text[i] - '0');
        if (value > 1024) return 0;
    }
    if (!value) return 0;
    *out = value;
    return 1;
}

static int renderer(uint32_t context, uint32_t p2, uint32_t p3,
                    uint32_t p4, uint32_t p5, uint32_t p6)
{
    static const char *const names[4] = {"Black", "Yellow", "Cyan", "Magenta"};
    static const char *const fields[4] = {"cfw_bk", "cfw_y", "cfw_c", "cfw_m"};
    static const char *const expected[4] = {"cfw_expect_bk", "cfw_expect_y", "cfw_expect_c", "cfw_expect_m"};
    static const unsigned colors[4] = {0, 0x11, 0x12, 0x13};
    static const char *const messages[] = {
        "Saved and read back.",
        "Printer is busy. Wait until idle, then reload and try again.",
        "Counters changed. Reload before saving.",
        "Select one color and a target from 1 to 100.",
        "A cartridge or blocking condition prevents calibration.",
        "Storage check failed. No change was confirmed.",
        "Storage state is uncertain. Stop calibrating and check the printer."
    };
    struct cfw_level_request desired;
    struct bh17_rule_request rule_request;
    struct bh17_maintenance_request maintenance_request;
    struct bh17_rules rules;
    struct cfw_native_level state[4];
    uint32_t levels[4], logged = 0;
    char method[16] = {0};
    unsigned i;
    int attempted = 0, method_ok, original;
    int rules_attempted = 0;
    int maintenance_attempted = 0;
    enum bh17_maintenance_result maintenance_result = BH17_MAINTENANCE_UNAVAILABLE;
    enum bh17_rules_result rule_result = BH17_RULES_INVALID;
    enum cfw_request_result request_result = CFW_REQUEST_BODY;
    enum cfw_save_result saved = CFW_SAVE_INVALID;
    if (bh17_maintenance_blocked())
        return emit(context, BH17_PANEL_START "Ink control</h2><p>Maintenance request state is uncertain. "
                    "Check the printer before sending another request.</p></section>");
    if (bh17_rules_blocked())
        return emit(context, BH17_PANEL_START "Ink control</h2><p>Settings storage state is uncertain. "
                    "Stop changing settings and check the printer.</p></section>");
    if (((auth_fn)(uintptr_t)0x409d2ce5)(context, &logged) != 0) logged = 0;
    method_ok = ((env_fn)(uintptr_t)0x40e820bf)(context, "REQUEST_METHOD", method, sizeof method) == 0;
    if (logged == 1 && method_ok && method[0] == 'P' && method[1] == 'O' &&
        method[2] == 'S' && method[3] == 'T' && method[4] == 0) {
        const uint32_t *http = http_request(context);
        uint32_t declared;
        if (http && http[20] && length(header(http, "Content-Length"), &declared) &&
            http[22] >= http[20] && http[22] - http[20] >= declared) {
            request_result = cfw_validate_level_request(method, logged, header(http, "Origin"),
                header(http, "Host"), header(http, "Content-Type"),
                (const unsigned char *)(uintptr_t)http[20], declared, &desired);
            if (request_result == CFW_REQUEST_OK) {
                attempted = 1;
                saved = cfw_save_level(&desired);
            } else if (bh17_parse_rules(method, logged, header(http, "Origin"),
                header(http, "Host"), header(http, "Content-Type"),
                (const unsigned char *)(uintptr_t)http[20], declared, &rule_request)) {
                rules_attempted = 1;
                rule_result = bh17_rules_save(&rule_request);
            } else if (bh17_parse_maintenance(method, logged, header(http, "Origin"),
                header(http, "Host"), header(http, "Content-Type"),
                (const unsigned char *)(uintptr_t)http[20], declared, &maintenance_request)) {
                maintenance_attempted = 1;
                maintenance_result = bh17_maintenance_run(&maintenance_request);
            }
        }
    }
    if (bh17_maintenance_blocked())
        return emit(context, BH17_PANEL_START "Ink control</h2><p>Maintenance request state is uncertain. "
                    "Check the printer before sending another request.</p></section>");
    if (attempted && saved == CFW_SAVE_ROLLBACK_FAILED)
        return emit(context, BH17_PANEL_START "Ink control</h2><p>Storage state is uncertain. "
                    "Stop calibrating and check the printer.</p></section>");
    if (rules_attempted && rule_result == BH17_RULES_UNCERTAIN)
        return emit(context, BH17_PANEL_START "Ink control</h2><p>Rule storage is uncertain. "
                    "Stop changing settings and check the printer.</p></section>");
    if (logged == 1) rules = bh17_rules_get();
    if (bh17_rules_blocked())
        return emit(context, BH17_PANEL_START "Ink control</h2><p>Settings storage state is uncertain. "
                    "Stop changing settings and check the printer.</p></section>");
    original = ((renderer_fn)(uintptr_t)0x40e5e3bd)(context, p2, p3, p4, p5, p6);
    if (original != 0) return original;
    if (emit(context, BH17_PANEL_START "Ink control</h2>") != 0) return -1;
    if (logged != 1) return emit(context, "<p>Sign in to calibrate ink levels.</p></section>");
    if (maintenance_attempted) {
        static const char *const maintenance_messages[] = {
            "Cleaning requested. Wait for the printer to finish; refreshing does not start another cleaning.",
            "Cleaning not requested. The printer is busy; wait until it is ready.",
            "Cleaning not requested. This form has already been used; refresh before trying again.",
            "Cleaning not requested. Resolve the error shown on the printer first.",
            "Cleaning not requested. Maintenance is unavailable."
        };
        if (emit(context, "<p role=status><strong>") != 0 ||
            emit(context, maintenance_messages[maintenance_result]) != 0 ||
            emit(context, "</strong></p>") != 0) return -1;
    } else if (rules_attempted) {
        static const char *const rule_messages[] = {
            "Rules saved and read back. Ink level was not recalibrated.",
            "Rules not saved. Printer is busy; refresh and try again.",
            "Rules not saved. Settings changed; refresh before saving.",
            "Rules not saved. Settings storage is unavailable.",
            "Rules not saved. Invalid settings.",
            "Rule storage is uncertain. Refresh and check settings after restarting."
        };
        if (emit(context, "<p role=status><strong>") != 0 || emit(context, names[rule_request.color]) != 0 ||
            emit(context, ": ") != 0 || emit(context, rule_messages[rule_result <= BH17_RULES_UNCERTAIN ?
                 rule_result : BH17_RULES_UNCERTAIN]) != 0 || emit(context, "</strong></p>") != 0) return -1;
    } else if (attempted) {
        if (emit(context, "<p role=status><strong>") != 0) return -1;
        for (i = 0; i < 4; ++i)
            if (desired.selected_mask == (1u << i) &&
                (emit(context, names[i]) != 0 || emit(context, ": ") != 0)) return -1;
        if ((saved != CFW_SAVE_OK && emit(context, "Not saved. ") != 0) ||
            emit(context, messages[(unsigned)saved < 7 ? saved : CFW_SAVE_ROLLBACK_FAILED]) != 0 ||
            emit(context, "</strong></p>") != 0) return -1;
    } else if (!method_ok || method[0] != 'G' || method[1] != 'E' || method[2] != 'T' || method[3] != 0) {
        if (emit(context, "<p>Request rejected. Nothing was saved.</p>") != 0) return -1;
    }
    for (i = 0; i < 4; ++i) {
        if (!cfw_read_state(i, &state[i])) return emit(context, "<p>Cannot read counters. Reload this page.</p></section>");
        levels[i] = ((color_fn)(uintptr_t)0x40a66141)(colors[i]);
        if (levels[i] > 100 || state[i].total > UINT64_C(0xffffffffff))
            return emit(context, "<p>Invalid native counter state.</p></section>");
    }
    if (emit(context, "<h3>Ink level calibration</h3>"
             "<p>Enter the actual remaining ink (1-100%), tick the confirmation for that color, "
             "then click its Save button. Ticking the box does not save anything.</p>"
             "<datalist id=ink-level-presets><option value=25><option value=50>"
             "<option value=75><option value=100></datalist>"
             "<table><tr><th>Color</th><th>Current %</th><th>New level and confirmation</th></tr>") != 0) return -1;
    for (i = 0; i < 4; ++i) {
        unsigned j;
        if (emit(context, "<tr><td>") != 0 || emit(context, names[i]) != 0 ||
            emit(context, "</td><td>") != 0 || number(context, levels[i]) != 0 ||
            emit(context, "</td><td><form method=post action=\"/general/status.html\">"
                 "<input type=hidden name=cfw_action value=set_levels>"
                 "<input type=hidden name=cfw_mask value=") != 0 || number(context, 1u << i) != 0 ||
            emit(context, "><input type=hidden name=") != 0 || emit(context, expected[i]) != 0 ||
            emit(context, " value=") != 0 || number(context, state[i].total) != 0 ||
            emit(context, ">") != 0) return -1;
        for (j = 0; j < 4; ++j) {
            if (j == i) continue;
            if (emit(context, "<input type=hidden name=") != 0 || emit(context, fields[j]) != 0 ||
                emit(context, " value=") != 0 || number(context, levels[j]) != 0 ||
                emit(context, ">") != 0) return -1;
        }
        if (emit(context, "<label>New level <input type=number min=1 max=100 required "
                 "list=ink-level-presets name=") != 0 || emit(context, fields[i]) != 0 ||
            emit(context, " value=") != 0 || number(context, levels[i]) != 0 ||
            emit(context, "> %</label><label><input type=checkbox name=cfw_confirm value=1 required>"
                 " Actual ink checked</label><button type=submit>Save ") != 0 ||
            emit(context, names[i]) != 0 || emit(context, " level</button></form></td></tr>") != 0) return -1;
    }
    if (emit(context, "</table><h3>Low and empty rules</h3>"
             "<p>Choose rules for one color, then click Save rules. Selections alone do not save. "
             "Rules take effect after Save and are reloaded on restart. Continue only while actual ink remains; "
             "Continue bypasses printer and chip counter-empty stops. "
             "Level calibration does not write to the chip. Other cartridge faults still apply.</p>") != 0) return -1;
    if (bh17_rules_status() != BH17_RULES_OK && emit(context,
        "<p>Settings storage is unavailable or damaged. Active fallback rules are shown; "
        "check the save result before relying on persistence.</p>") != 0) return -1;
    if (emit(context, "<table><tr><th>Color</th><th>Rules</th></tr>") != 0) return -1;
    for (i = 0; i < 4; ++i) {
        if (emit(context, "<tr><td>") != 0 || emit(context, names[i]) != 0 ||
            emit(context, "</td><td><form method=post action=\"/general/status.html\">"
                 "<input type=hidden name=cfw_action value=set_rules>"
                 "<input type=hidden name=cfw_color value=") != 0 || number(context, i) != 0 ||
            emit(context, "><input type=hidden name=cfw_rules value=") != 0 || number(context, rules.packed) != 0 ||
            emit(context, "><input type=hidden name=cfw_revision value=") != 0 || number(context, rules.revision) != 0 ||
            emit(context, "><label>Low ink <select name=cfw_low><option value=1") != 0 ||
            emit(context, rules.packed & (1u << i) ? " selected" : "") != 0 ||
            emit(context, ">Counter<option value=0") != 0 ||
            emit(context, rules.packed & (1u << i) ? "" : " selected") != 0 ||
            emit(context, ">Native sensor</select></label><label>Calculated empty "
                 "<select name=cfw_empty><option value=1") != 0 ||
            emit(context, rules.packed & (16u << i) ? " selected" : "") != 0 ||
            emit(context, ">Continue<option value=0") != 0 ||
            emit(context, rules.packed & (16u << i) ? "" : " selected") != 0 ||
            emit(context, ">Native stop</select></label><button type=submit>Save ") != 0 ||
            emit(context, names[i]) != 0 || emit(context, " rules</button></form></td></tr>") != 0) return -1;
    }
    if (emit(context, "</table><p><a href=\"/general/status.html\">Refresh readings (does not save)</a></p>"
             "<details><summary>Counter details and active rules</summary>"
             "<p>Total used is the internal consumption counter, not milliliters or pages. "
             "Since low ink counts consumption after the low-ink transition.</p>"
             "<table><tr><th>Color</th><th>Total used (raw)</th><th>Since low ink (raw)</th>"
             "<th>Low-ink source</th><th>When calculated empty</th></tr>") != 0) return -1;
    for (i = 0; i < 4; ++i) {
        if (emit(context, "<tr><td>") != 0 || emit(context, names[i]) != 0 ||
            emit(context, "</td><td>") != 0 || number(context, state[i].total) != 0 ||
            emit(context, "</td><td>") != 0 || number(context, state[i].sensor) != 0 ||
            emit(context, "</td><td>") != 0 ||
            emit(context, rules.packed & (1u << i) ? "Counter" : "Native sensor") != 0 ||
            emit(context, "</td><td>") != 0 ||
            emit(context, rules.packed & (16u << i) ? "Continue" : "Native stop") != 0 ||
            emit(context, "</td></tr>") != 0) return -1;
    }
    if (emit(context, "</table><p>Native chip replies (before policy): ") != 0) return -1;
    for (i = 0; i < 4; ++i) {
        unsigned observation = cfw_chip_observation(i);
        if ((i && emit(context, "; ") != 0) || emit(context, names[i]) != 0 ||
            emit(context, " ") != 0) return -1;
        if (!observation) {
            if (emit(context, "pending") != 0) return -1;
        } else if (number(context, observation & 255) != 0 || emit(context, " (reply ") != 0 ||
                   number(context, (observation >> 8) & 255) != 0 || emit(context, ")") != 0) return -1;
    }
    if (emit(context, ". Continue uses native counter mode for configured chip reply errors. "
             "Other read and identification errors remain active.</p><p>Resource diagnostics: task ") != 0 ||
        number(context, ((uint32_t (*)(void))(uintptr_t)0x40f8ab94)()) != 0 ||
        emit(context, ", manager ") != 0 || number(context, *(volatile uint32_t *)0x4283b844) != 0 ||
        emit(context, ", resources ") != 0 || number(context, *(volatile uint32_t *)0x42161244) != 0 ||
        emit(context, "/") != 0 || number(context, *(volatile uint32_t *)0x42161254) != 0) return -1;
    if (emit(context, "</p></details><h3>Print head cleaning</h3>"
             "<p>Cleaning uses ink. Start with Normal. Colors cleans Cyan, Magenta and Yellow together. "
             "Black cleaning can also use some color ink.</p>"
             "<form method=post action=\"/general/status.html\">"
             "<input type=hidden name=cfw_action value=run_maintenance>"
             "<input type=hidden name=cfw_token value=") != 0 ||
        number(context, bh17_maintenance_token()) != 0 ||
        emit(context, "><label>Cleaning <select name=cfw_job required>"
             "<option value=\"\">Choose a cleaning</option>"
             "<option value=2>Normal / Black</option><option value=3>Normal / Colors</option>"
             "<option value=1>Normal / All</option>"
             "<option value=5>Strong / Black</option><option value=6>Strong / Colors</option>"
             "<option value=4>Strong / All</option>"
             "<option value=8>Strongest / Black</option><option value=9>Strongest / Colors</option>"
             "<option value=7>Strongest / All</option></select></label>"
             "<label><input type=checkbox name=cfw_confirm value=1 required> Actual ink checked</label>"
             "<button type=submit>Start cleaning</button></form>"
             "<p>Selecting or ticking does not start cleaning. Click Start cleaning once, then wait "
             "until the printer is ready. Use the Refresh readings link to check progress.</p>") != 0) return -1;
    if (emit(context,
             "<details><summary>ZA service codes (68 standard, 36 special)</summary>"
             "<p>Reference only: this list does not start an operation. Entries marked Undocumented "
             "have an internal handler, but their purpose and availability on this model are unverified.</p>"
             "<p>When ready, hold Home for about 5 seconds, tap the blank area at the bottom, "
             "then enter *2864. Enter 99 at the maintenance menu to return to standby.</p>"
             "<p>Code 37 requires end-user mode (*0#). Code 45 is for J5930DW only. "
             "Initialization, firmware, region and calibration codes can change stored data. "
             "Special codes use a separate namespace; see the list below.</p>"
             "<table><tr><th>Code</th><th>Operation</th></tr>") != 0) return -1;
    for (unsigned i = 0; i < sizeof bh17_service_codes / sizeof bh17_service_codes[0]; ++i) {
        unsigned code = bh17_service_codes[i].code;
        if (emit(context, "<tr><td>") != 0 ||
            (code < 10 && emit(context, "0") != 0) || number(context, code) != 0 ||
            emit(context, "</td><td>") != 0 || emit(context, bh17_service_codes[i].name) != 0 ||
            emit(context, "</td></tr>") != 0) return -1;
    }
    if (emit(context, "</table><p>Special Maintenance (00), 36 internal entries: "
             "02, 07, 13, 15, 16, 17, 18, 20, 21, 22, 24, 25, 27, 28, 29, 30, 31, 33, 36, 41, 42, 43, 44, 45, 46, 47, 48, 49, 51, 56, 58, 67, 69, 79, 81, 83. "
             "Their purposes and model availability are unverified; some may be stubs.</p>"
             "<p>09: load paper and press Mono Start. "
             "75: follow the cover prompts; closing the scanner cover returns the carriage home. "
             "76: select a purge type and color, then press Mono Start. "
             "Any Cyan, Magenta or Yellow selection cleans all three colors.</p>") != 0) return -1;
    if (emit(context,
             "<p>Mode 76 purge codes: 1 Normal (NP); 2 Periodical reset (RP); 3 Power (PP); "
             "4 Initial fill (uIP); 5 User reset (RP3); 6 Tube refill (eIP); "
             "7 Periodic expelling (RP2); 8 Periodic suction (SP); D Ink replacement (CPP); "
             "F Power reset (QPP).</p>"
             "<p>Initial fill and tube refill use about 27 ml of ink across all four colors. "
             "Use them only when needed for ink delivery. Cleaning adds to waste-ink counts. "
             "Resetting a waste-ink counter does not empty or replace the absorber.</p>"
             "</details>"
             "</section>") != 0) return -1;
    return 0;
}

int bh17_control_page(uint32_t context)
{
    return ((page_fn)(uintptr_t)0x409d2e9b)(context, renderer,
        (const char *)(uintptr_t)0x419e8874, "", 1);
}
