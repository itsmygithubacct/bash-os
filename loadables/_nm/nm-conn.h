/* SPDX-License-Identifier: MIT */
/* A network connection: its sections and properties, read from and written to
   connection files in the keyfile format of NetworkManager. Written for bash-os
   from the behaviour of NetworkManager 1.52 and the published file format. */
#ifndef BOS_NM_CONN_H
#define BOS_NM_CONN_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* How the text of a property is read, checked and written. */
enum nm_kind {
    NM_STR, NM_TEXT,                    /* text with rules of its own; any text */
    NM_BOOL, NM_TERN, NM_ONOFF,         /* true/false; and unknown (-1); and not set */
    NM_INT, NM_ENUM, NM_FLAGS,          /* numbers; numbers with names; bits with names */
    NM_CHOICE, NM_CHOICES,              /* one word of a list; several */
    NM_LIST, NM_MAC, NM_SSID, NM_BYTES, NM_CERT,
    NM_DNS, NM_ADDR, NM_ROUTE, NM_RULE, NM_VLANS, NM_RANGES, NM_NUMS,
    NM_PAIRS,                           /* NAME=VALUE entries */
    NM_ALIAS,                           /* the old name of another property */
    NM_TINT, NM_TBOOL, NM_TSTR, NM_TLIST, NM_WATCH      /* parts of the JSON text of a team */
};
#define NM_SECRET 1
#define NM_HIDDEN 2      /* not among the properties nmcli lists */

struct nm_prop { const char *name; enum nm_kind kind; int64_t min; uint64_t max; const char *usual, *names; int flags; };
struct nm_section { const char *name, *file, *alias; const struct nm_prop *prop; int count; };

/* The items of a property that is set. For NM_PAIRS and routes `key` holds the
   names, or the options of the route. */
struct nm_value { const struct nm_prop *prop; char **item, **key; size_t n; };
struct nm_setting { const struct nm_section *section; struct nm_value *value; size_t n; };
struct nm_peer { char *key, *endpoint, *keepalive, *psk, *psk_flags, **allowed; size_t nallowed; };
/* CHECKED: it was read and looked at, and is being changed. HAD_IP: the file has
   the section ipv4, ipv6. */
struct nm_conn { struct nm_setting *setting; size_t n; struct nm_peer *peer; size_t npeers; int checked, had_ip[2]; };
struct nm_buf { char *s; size_t n, room; };


const struct nm_section *nm_section_named (const char *name);        /* by any of its names */
const struct nm_section *nm_section_at (size_t i);                   /* NULL after the last */
const struct nm_prop *nm_prop_named (const struct nm_section *s, const char *name);

struct nm_conn *nm_conn_new (void);
void nm_conn_free (struct nm_conn *c);
void nm_peers_free (struct nm_conn *c);
struct nm_setting *nm_setting_get (const struct nm_conn *c, const char *section);
struct nm_setting *nm_setting_add (struct nm_conn *c, const struct nm_section *section);
struct nm_setting *nm_setting_begin (struct nm_conn *c, const struct nm_section *section);    /* a new one with its usual contents */
void nm_setting_remove (struct nm_conn *c, const char *section);

struct nm_value *nm_value_get (const struct nm_conn *c, const char *section, const char *prop);
struct nm_value *nm_value_make (struct nm_setting *s, const struct nm_prop *p);    /* an empty one */
void nm_value_clear (struct nm_setting *s, const struct nm_prop *p);
void nm_value_push (struct nm_value *v, const char *item, const char *key);
void nm_value_drop (struct nm_value *v, size_t i);
void nm_value_set (struct nm_setting *s, const struct nm_prop *p, const char *text);
/* The only item, or the usual value, or NULL. */
const char *nm_text (const struct nm_conn *c, const char *section, const char *prop);
int64_t nm_number (const struct nm_conn *c, const char *section, const char *prop);
void nm_put (struct nm_conn *c, const char *section, const char *prop, const char *text);

/* Reads a file already in memory. DIR is put before relative names of
   certificates. NULL and a message in ERR when it is not a key file. */
struct nm_conn *nm_file_read (const char *data, size_t size, const char *dir, char *err, size_t errsize);
int nm_file_began (const char *data, size_t size);
/* The text of a file, to be freed. */
char *nm_file_write (const struct nm_conn *c, size_t *size);
/* Fills in what follows from the rest and refuses what cannot be used:
   0, or -1 and a message. */
int nm_conn_check (struct nm_conn *c, char *err, size_t errsize);
/* A change of one property as a command line has it: OP is '=' to replace the
   value, '+' to add to it or '-' to take from it. -1 and a message in ERR when
   the value cannot be right. What there is to tell goes to SAY. */
int nm_prop_change (struct nm_conn *c, const struct nm_section *section, const struct nm_prop *p, char op, const char *value, struct nm_buf *say, char *err, size_t errsize);
int nm_yes_no (const char *text, int *value);
/* The words after `connection modify` and `connection add`, up to a NULL. -1 and
   a message when they cannot be right. nm_line_add begins with an empty C.
   KNOWN is what there is to know from a service, or NULL. */
struct nm_known {
    /* The profile that NAME means, by its interface, id or uuid (HOW), or by any of them (NULL), among those of
       TYPE or of all (NULL): 1 when that is its interface, 2 when it is another name of it, 0 for none. */
    int (*controller) (void *data, const char *how, const char *name, const char *type, char uuid[37], char is[32]);
    int (*taken) (void *data, const char *name, int interface);      /* a profile has this id, or is for this interface */
    int (*vpn) (void *data, const char *name, char uuid[37]);         /* the profile with this id or uuid: 1 a VPN, 2 another one, 0 there is none */
    void *data;
    int save;                                                        /* what `save` says, or 1 */
    /* For an interactive add only. Return an owned answer, or NULL to cancel. */
    char *(*question) (void *data, const char *prompt, int visible);
};
int nm_line_modify (struct nm_conn *c, char **word, struct nm_known *known, struct nm_buf *say, char *err, size_t errsize);
int nm_line_add (struct nm_conn *c, char **word, struct nm_known *known, struct nm_buf *say, char *err, size_t errsize);

/* Fill OUT with public completions. The caller supplies device and profile names. */
enum nm_hint { NM_HINT_DONE, NM_HINT_CONTROLLER, NM_HINT_DEVICE, NM_HINT_VPN };
enum nm_hint nm_line_complete (const struct nm_conn *old, int adding, struct nm_known *known,
                                char **word, char **last, struct nm_buf *out);
const char *nm_bond_at (size_t i, const char **choices);
extern const char *const nm_s390_options;
const char *nm_complete_prop (const struct nm_prop *p);
void nm_new_uuid (char out[37]);

/* For people to read (NICE) or short, as `connection show` has it: the sections in
   that order, whether a property is left out, its value, an SSID from hex. */
const struct nm_section *nm_show_section (size_t i);
void nm_show_open (struct nm_conn *c);       /* before the others: takes the text of a team apart */
int nm_show_unset (const struct nm_conn *c, const struct nm_section *s, const struct nm_prop *p);
void nm_show (const struct nm_conn *c, const struct nm_section *s, const struct nm_prop *p, int nice, int secrets, struct nm_buf *o);
void nm_show_ssid (const char *hex, struct nm_buf *o);
size_t *nm_show_names (const struct nm_value *);        /* where its names are in the order of the alphabet; to be freed */

/* Text helpers. */
void nm_buf_add (struct nm_buf *b, const char *s, size_t n);
void nm_buf_puts (struct nm_buf *b, const char *s);
__attribute__ ((format (printf, 2, 3))) void nm_buf_printf (struct nm_buf *b, const char *format, ...);
int nm_word_in (const char *list, const char *word);                     /* in "a,b,c" */
int nm_is_uuid (const char *s);
int nm_is_ifname (const char *s);
int nm_is_ovsname (const char *s);
int nm_parse_mac (const char *s, unsigned char *out, size_t max);     /* number of bytes, or -1 */
int nm_parse_int (const char *s, int64_t min, uint64_t max, int64_t *out);
int nm_parse_dec (const char *s, uint64_t max, int64_t *out);         /* digits only, 010 is ten */
int nm_ip_text (int family, const char *s, char out[64]);             /* the usual spelling */
#endif
