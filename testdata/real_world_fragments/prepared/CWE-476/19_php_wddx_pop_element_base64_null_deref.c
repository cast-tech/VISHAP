/*
 * Repo: php/php-src
 * Commit: 698a691724c0a949295991e5df091ce16f899e02
 * CVE: CVE-2016-7130
 * Original file: ext/wddx/wddx.c
 * Original function: php_wddx_pop_element()
 *
 * Bug: when closing a WDDX <binary> element, php_wddx_pop_element()
 * base64-decodes the element's text content with php_base64_decode().
 * That function returns NULL when given invalid/malformed base64 input.
 * The code unconditionally stored the (possibly NULL) result straight
 * into the zval's string value/length -- Z_STRVAL_P(ent1->data) =
 * new_str; Z_STRLEN_P(ent1->data) = new_len; -- without checking for
 * NULL first. The zval is then treated as an ordinary PHP string
 * elsewhere (e.g. when the deserialized array is used, copied, or
 * printed), dereferencing the NULL string pointer -- reachable from any
 * wddx_deserialize() call on attacker-supplied XML containing an
 * invalid base64 <binary> value.
 */
#include <stddef.h>
#include <string.h>

typedef struct { char *val; size_t len; } zval_string_t;

static char *php_base64_decode_stub(const char *in, size_t in_len, size_t *out_len)
{
    (void)in; (void)in_len;
    /* real php_base64_decode() returns NULL for invalid base64 input */
    *out_len = 0;
    return NULL;
}

static void str_free_stub(char *s) { (void)s; }

/* real code: ext/wddx/wddx.c, php_wddx_pop_element() (binary-element path) */
static void php_wddx_pop_element_binary(zval_string_t *ent1_data)
{
    char *new_str;
    size_t new_len;

    new_str = php_base64_decode_stub(ent1_data->val, ent1_data->len, &new_len);
    str_free_stub(ent1_data->val);

    /* --- BEFORE (vulnerable) snippet begins --- */
    ent1_data->val = new_str;
    ent1_data->len = new_len;
    /* BUG: new_str may be NULL (invalid base64 input); no check before
       storing it as the zval's string value */
    /* --- BEFORE (vulnerable) snippet ends --- */
}

/* later code treats ent1_data as an ordinary, non-NULL PHP string */
static size_t use_deserialized_binary_value(zval_string_t *v)
{
    /* NULL DEREF: v->val is NULL, but v->len may be non-zero (0 here
       since new_len was set to 0, but downstream code trusts val is a
       valid pointer whenever it proceeds to copy/format the string) */
    return strlen(v->val); /* crashes on NULL */
}

void simulate_wddx_invalid_base64_binary(void)
{
    zval_string_t ent1_data;
    char initial[] = "not-valid-base64!!";
    ent1_data.val = initial;
    ent1_data.len = sizeof(initial) - 1;

    php_wddx_pop_element_binary(&ent1_data);
    use_deserialized_binary_value(&ent1_data);
}
