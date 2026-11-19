/* Sieve script evaluation (sieve/bc_eval.c, comparator.c, the tests and actions), as lmtpd runs a
 * user's script on every delivery (imap/lmtp_sieve.c): the script is compiled, emitted, loaded and
 * run with sieve_execute_bytecode against a message.
 *
 * Input: <sieve script> NUL <RFC 5322 message>. Without a NUL the message is empty.
 * The interpreter registers stub callbacks modelled on sieve/test.c (every action succeeds,
 * vacation has never responded, :include fails); the message context reads headers and body
 * from the message file exactly as test.c does. */
#include <config.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sieve/sieve_interface.h"
#include "imap/message.h"
#include "imap/spool.h"
#include "lib/strarray.h"
#include "lib/util.h"
#include "lib/xmalloc.h"
#include "lib/xstrlcpy.h"

#include "fuzz_common.h"

typedef struct {
    FILE *data;
    int size;
    struct message_content content;
    int cache_full;
    hdrcache_t cache;
    strarray_t *env_from;
    strarray_t *env_to;
} message_data_t;

static sieve_interp_t *interp;
static char bc_path[4096], msg_path[4096];
static strarray_t e_from = STRARRAY_INITIALIZER, e_to = STRARRAY_INITIALIZER;

static void fill_cache(message_data_t *m)
{
    struct protstream *pin = prot_new(fileno(m->data), 0);
    prot_rewind(pin);
    spool_fill_hdrcache(pin, NULL, m->cache, NULL);
    prot_free(pin);
    m->cache_full = 1;
}

static int getenvelope(void *mc, const char *field, const char ***contents)
{
    message_data_t *m = mc;
    if (!strcasecmp(field, "from")) { *contents = (const char **)m->env_from->data; return SIEVE_OK; }
    if (!strcasecmp(field, "to")) { *contents = (const char **)m->env_to->data; return SIEVE_OK; }
    *contents = NULL;
    return SIEVE_FAIL;
}

static int getheader(void *mc, const char *phead, const char ***body)
{
    message_data_t *m = mc;
    if (!m->cache_full) fill_cache(m);
    *body = spool_getheader(m->cache, phead);
    return *body ? SIEVE_OK : SIEVE_FAIL;
}

static void getheaders_cb(const char *name, const char *value, const char *raw, void *rock)
{
    struct buf *contents = rock;
    if (raw) buf_appendcstr(contents, raw);
    else buf_printf(contents, "%s: %s\r\n", name, value);
}

static int getheadersection(void *mc, struct buf **contents)
{
    message_data_t *m = mc;
    if (!m->cache_full) fill_cache(m);
    *contents = buf_new();
    spool_enum_hdrcache(m->cache, &getheaders_cb, *contents);
    return SIEVE_OK;
}

static int addheader(void *mc, const char *head, const char *body, int index)
{
    message_data_t *m = mc;
    if (head == NULL || body == NULL) return SIEVE_FAIL;
    if (!m->cache_full) fill_cache(m);
    if (index < 0) spool_append_header(xstrdup(head), xstrdup(body), m->cache);
    else spool_prepend_header(xstrdup(head), xstrdup(body), m->cache);
    return SIEVE_OK;
}

static int deleteheader(void *mc, const char *head, int index)
{
    message_data_t *m = mc;
    if (head == NULL) return SIEVE_FAIL;
    if (!m->cache_full) fill_cache(m);
    if (!index) spool_remove_header(head, m->cache);
    else spool_remove_header_instance(head, index, m->cache);
    return SIEVE_OK;
}

static int getenvironment(void *sc, const char *keyname, char **res)
{
    (void)sc;
    *res = NULL;
    if (!strcmp(keyname, "domain")) *res = xstrdup("example.org");
    else if (!strcmp(keyname, "host")) *res = xstrdup("mx.example.org");
    else if (!strcmp(keyname, "location")) *res = xstrdup("MDA");
    else if (!strcmp(keyname, "name")) *res = xstrdup("Cyrus LMTP");
    else if (!strcmp(keyname, "phase")) *res = xstrdup("during");
    else if (!strcmp(keyname, "remote-host")) *res = xstrdup("client.example.net");
    else if (!strcmp(keyname, "remote-ip")) *res = xstrdup("192.0.2.1");
    else if (!strcmp(keyname, "version")) *res = xstrdup(CYRUS_VERSION);
    return *res ? SIEVE_OK : SIEVE_FAIL;
}

static int getsize(void *mc, int *size)
{
    *size = ((message_data_t *)mc)->size;
    return SIEVE_OK;
}

static int getbody(void *mc, const char **content_types, sieve_bodypart_t ***parts)
{
    message_data_t *m = mc;
    int r = 0;
    if (!m->content.body)
        r = message_parse_file_buf(m->data, &m->content.map, &m->content.body, NULL);
    /* struct bodypart (message.h) and sieve_bodypart_t are the same layout, as test.c relies on */
    if (!r) message_fetch_part(&m->content, content_types, (struct bodypart ***)parts);
    return !r ? SIEVE_OK : SIEVE_FAIL;
}

static int getinclude(void *sc, const char *script, int isglobal, char *fpath, size_t size)
{
    (void)sc; (void)script; (void)isglobal; (void)fpath; (void)size;
    return SIEVE_FAIL;
}

/* redirect, discard, reject, fileinto, snooze, keep, notify, processcal: the action succeeds. */
static int action_ok(void *ac, void *ic, void *sc, void *mc, const char **errmsg)
{
    (void)ac; (void)ic; (void)sc; (void)mc; (void)errmsg;
    return SIEVE_OK;
}

/* vacation: never responded before, so a response is "sent" */
static int autorespond(void *ac, void *ic, void *sc, void *mc, const char **errmsg)
{
    (void)ac; (void)ic; (void)sc; (void)mc; (void)errmsg;
    return SIEVE_OK;
}

static sieve_vacation_t vacation = { 0, 0, &autorespond, &action_ok };

static void sieve_log_cb(void *sc, void *mc, const char *text)
{
    (void)sc; (void)mc; (void)text;
}

static int parse_error(int lineno, const char *msg, void *ic, void *sc)
{
    (void)lineno; (void)msg; (void)ic; (void)sc;
    return SIEVE_OK;
}

static int execute_error(const char *msg, void *ic, void *sc, void *mc)
{
    (void)msg; (void)ic; (void)sc; (void)mc;
    return SIEVE_OK;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    static int force_fail = 0;
    fuzz_config_init(NULL);

    interp = sieve_interp_alloc(&force_fail);
    if (!interp) abort();
    sieve_register_redirect(interp, action_ok);
    sieve_register_discard(interp, action_ok);
    sieve_register_reject(interp, action_ok);
    sieve_register_fileinto(interp, action_ok);
    sieve_register_snooze(interp, action_ok);
    sieve_register_keep(interp, action_ok);
    sieve_register_size(interp, getsize);
    sieve_register_header(interp, getheader);
    sieve_register_headersection(interp, getheadersection);
    sieve_register_addheader(interp, addheader);
    sieve_register_deleteheader(interp, deleteheader);
    sieve_register_envelope(interp, getenvelope);
    sieve_register_environment(interp, getenvironment);
    sieve_register_body(interp, getbody);
    sieve_register_include(interp, getinclude);
    sieve_register_logger(interp, sieve_log_cb);
    if (sieve_register_vacation(interp, &vacation) != SIEVE_OK) abort();
    sieve_register_notify(interp, action_ok, NULL);
    sieve_register_parse_error(interp, parse_error);
    sieve_register_execute_error(interp, execute_error);
    sieve_register_processcal(interp, action_ok);

    strarray_append(&e_from, "sender@example.net");
    strarray_append(&e_to, "user@example.org");
    snprintf(bc_path, sizeof(bc_path), "%s/exec.bc", fuzz_tmpdir());
    snprintf(msg_path, sizeof(msg_path), "%s/exec.eml", fuzz_tmpdir());
    return 0;
}

static int compile(const char *src)
{
    char *errors = NULL;
    sieve_script_t *script = NULL;
    bytecode_info_t *bc = NULL;
    int ok = 0;

    if (sieve_script_parse_string(interp, src, &errors, &script) == SIEVE_OK && script
        && sieve_generate_bytecode(&bc, script) != -1) {
        int fd = open(bc_path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (fd >= 0) {
            ok = sieve_emit_bytecode(fd, bc) != -1;
            close(fd);
        }
    }
    sieve_free_bytecode(&bc);
    sieve_script_free(&script);
    free(errors);
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *s = fuzz_cstr(data, size);
    size_t slen = strlen(s);
    const uint8_t *msg = slen < size ? data + slen + 1 : data + size;
    size_t msglen = (size_t)(data + size - msg);
    sieve_execute_t *exe = NULL;

    if (!compile(s) || sieve_script_load(bc_path, &exe) != SIEVE_OK) {
        free(s);
        return 0;
    }

    FILE *f = fopen(msg_path, "w+");
    if (!f) abort();
    if (msglen && fwrite(msg, 1, msglen, f) != msglen) abort();
    fflush(f);
    rewind(f);

    message_data_t m;
    memset(&m, 0, sizeof(m));
    m.data = f;
    m.size = (int)msglen;
    m.cache = spool_new_hdrcache();
    m.env_from = &e_from;
    m.env_to = &e_to;

    struct {
        const char *userid, *host, *remotehost, *remoteip;
        void *authstate, *ns;
        int edited_header;
    } sd = { "user", "mx.example.org", "client.example.net", "192.0.2.1", NULL, NULL, 0 };

    sieve_execute_bytecode(exe, interp, &sd, &m, NULL);

    sieve_script_unload(&exe);
    buf_free(&m.content.map);
    if (m.content.body) {
        message_free_body(m.content.body);
        free(m.content.body);
    }
    spool_free_hdrcache(m.cache);
    fclose(f);
    free(s);
    return 0;
}
