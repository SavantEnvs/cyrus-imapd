/* JSCalendar <-> iCalendar conversion (imap/jscalendar.c), as JMAP CalendarEvent/get converts a
 * stored, client-uploaded iCalendar object (CalDAV PUT, iMIP) and CalendarEvent/set converts it
 * back: icalparser_parse_string -> jscal_from_ical -> jscal_to_ical. */
#include <config.h>
#include <stdlib.h>
#include <string.h>

#include <jansson.h>
#include <libical/ical.h>

#include "imap/jmap_util.h"
#include "imap/jscalendar.h"

#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fuzz_config_init(NULL);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *s = fuzz_cstr(data, size);
    icalcomponent *ical = icalparser_parse_string(s);

    if (ical && icalcomponent_isa(ical) == ICAL_VCALENDAR_COMPONENT) {
        for (int convprops = 0; convprops <= 1; convprops++) {
            jscal_cfg_t cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.use_icalendar_convprops = convprops;
            json_t *jcal = jscal_from_ical(&cfg, ical);
            if (!jcal) continue;

            struct jmap_parser parser = JMAP_PARSER_INITIALIZER;
            icalcomponent *out = jscal_to_ical(&cfg, jcal, &parser);
            if (out) {
                char *str = icalcomponent_as_ical_string_r(out);
                free(str);
                icalcomponent_free(out);
            }
            jmap_parser_fini(&parser);
            json_decref(jcal);
        }
    }
    if (ical) icalcomponent_free(ical);
    free(s);
    return 0;
}
