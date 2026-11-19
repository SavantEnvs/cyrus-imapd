/* JSContact <-> vCard conversion (imap/jscontact.c), as JMAP ContactCard/get converts a stored,
 * client-uploaded vCard (CardDAV PUT) and ContactCard/set converts it back:
 * vcard_parse_string -> jscontact_from_vcard -> jscontact_to_vcard. */
#include <config.h>
#include <stdlib.h>
#include <string.h>

#include <jansson.h>

#include "imap/jmap_util.h"
#include "imap/jscontact.h"
#include "imap/vcard_support.h"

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
    vcardcomponent *card = vcard_parse_string(s);

    if (card) {
        for (int convprops = 0; convprops <= 1; convprops++) {
            jscontact_ctx_t ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.set_vcard_convprops = convprops;
            json_t *jcard = jscontact_from_vcard(&ctx, card);
            if (!jcard) continue;

            struct jmap_parser parser = JMAP_PARSER_INITIALIZER;
            jscontact_ctx_t back;
            memset(&back, 0, sizeof(back));
            vcardcomponent *out = jscontact_to_vcard(&back, jcard, &parser);
            if (out) {
                char *str = vcardcomponent_as_vcard_string_r(out);
                free(str);
                vcardcomponent_free(out);
            }
            jmap_parser_fini(&parser);
            json_decref(jcard);
        }
        vcardcomponent_free(card);
    }
    free(s);
    return 0;
}
