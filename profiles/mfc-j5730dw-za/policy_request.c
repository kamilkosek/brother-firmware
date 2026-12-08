#include "policies.h"
#include "web_request.h"

static int matches(const unsigned char *bytes, size_t size, const char *text)
{
    size_t i;
    for (i = 0; i < size; ++i) if (!text[i] || bytes[i] != (unsigned char)text[i]) return 0;
    return text[size] == 0;
}

int bh17_parse_rules(const char *method, int authenticated, const char *origin,
                    const char *host, const char *type, const unsigned char *body,
                    size_t length, struct bh17_rule_request *out)
{
    static const char *const fields[] = {
        "cfw_action", "cfw_color", "cfw_low", "cfw_empty", "cfw_rules", "cfw_revision"
    };
    uint32_t values[6] = {0};
    unsigned seen = 0, field;
    size_t start = 0, end, sep, i;
    if (!out || cfw_validate_form_request(method, authenticated, origin, host, type, body, length)
        != CFW_REQUEST_OK) return 0;
    while (start < length) {
        end = start;
        while (end < length && body[end] != '&') ++end;
        sep = start;
        while (sep < end && body[sep] != '=') ++sep;
        if (sep == start || sep == end || sep + 1 == end) return 0;
        for (field = 0; field < 6; ++field)
            if (matches(body + start, sep - start, fields[field])) break;
        if (field == 6 || (seen & (1u << field))) return 0;
        seen |= 1u << field;
        if (field == 0) {
            if (!matches(body + sep + 1, end - sep - 1, "set_rules")) return 0;
        } else {
            for (i = sep + 1; i < end; ++i) {
                if (i - sep > 10 || body[i] < '0' || body[i] > '9' ||
                    values[field] > (UINT32_MAX - (body[i] - '0')) / 10u) return 0;
                values[field] = values[field] * 10u + body[i] - '0';
            }
        }
        if (end == length) break;
        start = end + 1;
        if (start == length) return 0;
    }
    if (seen != 63 || values[1] > 3 || values[2] > 1 || values[3] > 1 || values[4] > 255) return 0;
    out->color = values[1]; out->low = values[2]; out->empty = values[3];
    out->expected.packed = values[4]; out->expected.revision = values[5];
    return 1;
}
