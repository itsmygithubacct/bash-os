/* SPDX-License-Identifier: MIT */
/* dc: a calculator for numbers of any length that takes the operands before
   the operators.  Written for bash-os from the manual page and the observed
   behaviour of dc 1.4.1 of GNU bc 1.07.1; the arithmetic is that of bc. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "loadables.h"
#include "bc-number.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

/* A number, or with TEXT a string of LEN bytes. */
struct dc_value { char *text; size_t len; bc_num number; };

struct dc_element { int index; struct dc_value value; struct dc_element *next; };

/* One level of a register: S makes a new one, with an array of its own. */
struct dc_level { int set; struct dc_value value; struct dc_element *array; struct dc_level *below; };

/* A string that is being run.  LEVELS counts those that ended with it. */
struct dc_frame { char *text; size_t len, at; long levels; };

static struct {
    struct dc_value *stack;
    size_t depth, room;
    struct dc_level *reg[256];
    int scale, ibase, obase;
    struct dc_frame *frame;
    size_t frames, frame_room;
    FILE *file, *input;         /* the program, and standard input for ? */
    bc_out *out;
    int quit, status;
} dc;

enum { DC_END = -1 };

/* ---- Values ---- */

static void
dc_release (struct dc_value *v)
{
    free (v->text);
    bc_free (&v->number);
    memset (v, 0, sizeof *v);
}

static struct dc_value
dc_number (bc_num n)
{
    struct dc_value v = { 0 };
    v.number = n;
    return v;
}

static struct dc_value
dc_text (const char *s, size_t len)
{
    struct dc_value v = { 0 };
    v.text = xmalloc (len + 1);
    memcpy (v.text, s, len);
    v.text[len] = 0;
    v.len = len;
    return v;
}

static struct dc_value
dc_copy (const struct dc_value *v)
{
    return v->text ? dc_text (v->text, v->len) : dc_number (bc_dup (&v->number));
}

static void
dc_flush (void)
{
    bc_out_flush (dc.out);
    fflush (stdout);
}

static void
dc_say (const char *message)
{
    fprintf (stderr, "dc: %s\n", message);
}

/* How a character is named in messages. */
static const char *
dc_name (int c, char *to)
{
    if (c > 32 && c < 127) sprintf (to, "'%c' (%#o)", c, (unsigned) c);
    else sprintf (to, "%#o", (unsigned) c);
    return to;
}

static void
dc_push (struct dc_value v)
{
    if (dc.depth == dc.room) dc.stack = xrealloc (dc.stack, (dc.room = dc.room * 2 + 16) * sizeof *dc.stack);
    dc.stack[dc.depth++] = v;
}

/* Whether N values are there. */
static int
dc_has (size_t n)
{
    if (dc.depth >= n) return 1;
    dc_say ("stack empty");
    return 0;
}

static struct dc_value *
dc_top (size_t n)
{
    return &dc.stack[dc.depth - 1 - n];
}

static void
dc_drop (size_t n)
{
    while (n--) dc_release (&dc.stack[--dc.depth]);
}

/* A number as an int, as GNU's: one with too many digits, or only with some
   behind the point, gives -1 and a warning. */
static int
dc_int (const bc_num *n)
{
    long long v = 0;
    int i = 0, digits = n->len - n->scale;
    while (i < digits && v <= INT_MAX / 10) v = v * 10 + (n->digits[i++] - '0');
    if (i < digits || (!v && !bc_is_zero (n))) {
        dc_say ("value overflows simple integer; punting...");
        return -1;
    }
    return (int) (unsigned) (n->sign ? -v : v);
}

/* Take the top value as an int.  A string is ELSE. */
static int
dc_take_int (int otherwise)
{
    struct dc_value *v = dc_top (0);
    int n = v->text ? otherwise : dc_int (&v->number);
    dc_drop (1);
    return n;
}

/* ---- The program ---- */

static struct dc_frame *
dc_running (void)
{
    return dc.frames ? &dc.frame[dc.frames - 1] : NULL;
}

static void
dc_finish (void)
{
    free (dc.frame[--dc.frames].text);
}

static int
dc_get (void)
{
    struct dc_frame *f = dc_running ();
    if (f) return f->at < f->len ? (unsigned char) f->text[f->at++] : DC_END;
    int c = getc (dc.file);
    return c == EOF ? DC_END : c;
}

static void
dc_unget (int c)
{
    if (c == DC_END) return;
    if (dc.frames) dc_running ()->at--;
    else ungetc (c, dc.file);
}

/* Run TEXT, which is freed after it.  A string with only blanks left makes
   room for the new one, so that a loop needs no more memory each time. */
static void
dc_run (char *text, size_t len)
{
    struct dc_frame *f = dc_running ();
    long levels = 1;
    if (f) {
        while (f->at < f->len && strchr (" \t\n", f->text[f->at]) && f->text[f->at]) f->at++;
        if (f->at == f->len) {
            levels = f->levels < LONG_MAX ? f->levels + 1 : f->levels;
            dc_finish ();
        }
    }
    if (dc.frames == dc.frame_room) dc.frame = xrealloc (dc.frame, (dc.frame_room = dc.frame_room * 2 + 16) * sizeof *dc.frame);
    dc.frame[dc.frames++] = (struct dc_frame) { text, len, 0, levels };
}

/* Q and q: leave COUNT strings.  Those that made room for the one that runs
   count first, and when no more than one is left nothing ends, as there.
   Return whether there were too few. */
static int
dc_leave (long count)
{
    if (dc.frames) {
        count -= dc_running ()->levels - 1;
        if (count < 2) return 0;
        dc_finish ();
        for (count--; count && dc.frames; count--) dc_finish ();
        return count > 0;
    }
    return 1;
}

/* The name of a register, or -1 at the end of the program. */
static int
dc_register (void)
{
    int c = dc_get ();
    if (c != DC_END) return c;
    if (dc.frames) {
        dc_say ("unexpected EOS");
        return -1;
    }
    dc_say ("unexpected EOF");
    dc.quit = 1;
    dc.status = EXECUTION_FAILURE;
    return -1;
}

/* ---- Registers ---- */

static struct dc_level *
dc_level_new (int name)
{
    struct dc_level *l = xmalloc (sizeof *l);
    memset (l, 0, sizeof *l);
    l->below = dc.reg[name];
    return dc.reg[name] = l;
}

static void
dc_level_free (int name)
{
    struct dc_level *l = dc.reg[name];
    dc.reg[name] = l->below;
    for (struct dc_element *e = l->array, *next; e; e = next) {
        next = e->next;
        dc_release (&e->value);
        free (e);
    }
    dc_release (&l->value);
    free (l);
}

/* Push what is in the register NAME: 0 when it was never set. */
static void
dc_load (int name)
{
    struct dc_level *l = dc.reg[name];
    char c[24];
    if (!l) dc_push (dc_number (bc_from_int (0)));
    else if (l->set) dc_push (dc_copy (&l->value));
    else {
        fprintf (stderr, "dc: register %s has an array but no value\n", dc_name (name, c));
    }
}

/* The place of element INDEX, sorted; it is made when MAKE is set. */
static struct dc_element *
dc_element (int name, int index, int make)
{
    struct dc_level *l = dc.reg[name];
    if (!l) {
        if (!make) return NULL;
        l = dc_level_new (name);
    }
    struct dc_element **p = &l->array;
    while (*p && (*p)->index < index) p = &(*p)->next;
    if (*p && (*p)->index == index) return *p;
    if (!make) return NULL;
    struct dc_element *e = xmalloc (sizeof *e);
    memset (e, 0, sizeof *e);
    e->index = index;
    e->next = *p;
    return *p = e;
}

/* ---- Commands ---- */

static void
dc_print (const struct dc_value *v)
{
    if (v->text) {
        for (size_t i = 0; i < v->len; i++) bc_out_raw (dc.out, (unsigned char) v->text[i]);
        return;
    }
    dc.out->col = 0;
    bc_out_num (dc.out, &v->number, dc.obase);
}

/* The bytes of the integer part, the highest first. */
static void
dc_print_bytes (const bc_num *n)
{
    size_t digits = n->len > n->scale ? (size_t) (n->len - n->scale) : 0, from = 0, count = 0;
    unsigned char *d = xmalloc (digits + 1), *bytes = xmalloc (digits + 1);
    for (size_t i = 0; i < digits; i++) d[i] = (unsigned char) (n->digits[i] - '0');
    do {
        unsigned rest = 0;
        for (size_t i = from; i < digits; i++) {
            unsigned v = rest * 10 + d[i];
            d[i] = (unsigned char) (v / 256);
            rest = v % 256;
        }
        while (from < digits && !d[from]) from++;
        bytes[count++] = (unsigned char) rest;
    } while (from < digits);
    while (count) bc_out_raw (dc.out, bytes[--count]);
    free (d);
    free (bytes);
}

/* A number of the program; FIRST is its first character.  Digits count for
   what they are, also those that the input base does not have. */
static void
dc_read_number (int first)
{
    char *text = NULL;
    size_t len = 0, room = 0;
    int c = first, sign = 0, dot = 0, scale = 0;
    if (c == '_') {
        sign = 1;
        while ((c = dc_get ()) == ' ' || c == '\t' || c == '\n') ;
    }
    for (;; c = dc_get ()) {
        if (c == '.') {
            if (dot) break;
            dot = 1;
        } else if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) break;
        else scale += dot;
        if (len + 1 >= room) text = xrealloc (text, room = room * 2 + 64);
        text[len++] = (char) c;
    }
    dc_unget (c);

    bc_num value;
    int plain = dc.ibase == 10;
    for (size_t i = 0; i < len; i++) if (text[i] >= 'A') plain = 0;
    if (plain) {
        value = bc_alloc ((int) len + 2);
        int at = 0;
        value.digits[at++] = '0';
        for (size_t i = 0; i < len; i++) if (text[i] != '.') value.digits[at++] = text[i];
        value.digits[at] = 0;
        value.len = at;
        value.scale = scale;
        bc_normalize (&value);
        bc_pad_scale (&value, scale);
    } else {
        bc_num base = bc_from_int (dc.ibase), power = bc_from_int (1), sum = bc_from_int (0), next;
        for (size_t i = 0; i < len; i++) {
            if (text[i] == '.') continue;
            bc_num digit = bc_from_int (text[i] <= '9' ? text[i] - '0' : text[i] - 'A' + 10);
            next = bc_mul (&sum, &base, 0);
            bc_free (&sum);
            sum = bc_add (&next, &digit, 0);
            bc_free (&next);
            bc_free (&digit);
        }
        for (int i = 0; i < scale; i++) {
            next = bc_mul (&power, &base, 0);
            bc_free (&power);
            power = next;
        }
        value = scale ? bc_div (&sum, &power, scale) : bc_dup (&sum);
        bc_free (&base);
        bc_free (&power);
        bc_free (&sum);
    }
    value.sign = sign && !bc_is_zero (&value);
    free (text);
    dc_push (dc_number (value));
}

/* A string up to the ] that belongs to its [. */
static void
dc_read_string (void)
{
    char *text = NULL;
    size_t len = 0, room = 0;
    long open = 1;
    int c;
    while ((c = dc_get ()) != DC_END) {
        if (c == '[') open++;
        else if (c == ']' && !--open) break;
        if (len == room) text = xrealloc (text, room = room * 2 + 64);
        text[len++] = (char) c;
    }
    dc_push (dc_text (text ? text : "", len));
    free (text);
}

/* The rest of the line as a command of the shell. */
static void
dc_shell (void)
{
    char *line = NULL;
    size_t len = 0, room = 0;
    int c;
    while ((c = dc_get ()) != DC_END && c != '\n') {
        if (len + 1 >= room) line = xrealloc (line, room = room * 2 + 64);
        line[len++] = (char) c;
    }
    if (len) {
        line[len] = 0;
        dc_flush ();
        if (system (line) < 0) fprintf (stderr, "dc: cannot run a command: %s\n", strerror (errno));
    }
    free (line);
}

/* ?: a line of standard input is run. */
static void
dc_ask (void)
{
    char *line = NULL;
    size_t room = 0;
    dc_flush ();
    ssize_t n = getline (&line, &room, dc.input);
    if (n > 0) dc_run (line, (size_t) n);
    else free (line);
}

static bc_num
dc_reduce (const bc_num *n, const bc_num *modulus)
{
    return bc_is_zero (modulus) ? bc_from_int (0) : bc_mod (n, modulus, dc.scale);
}

/* BASE to EXPONENT, modulo MODULUS: 0 when the exponent is below 0. */
static int
dc_power_modulo (const bc_num *base, const bc_num *exponent, const bc_num *modulus, bc_num *result)
{
    bc_num left, power, next, two = bc_from_int (2);
    if (exponent->sign) { bc_free (&two); return 0; }
    left = bc_dup (exponent);
    if (base->scale) { fputs ("Runtime warning: non-zero scale in base\n", stderr); }
    if (exponent->scale) {
        fputs ("Runtime warning: non-zero scale in exponent\n", stderr);
        bc_truncate_to_scale (&left, 0);
        bc_normalize (&left);
    }
    if (modulus->scale) {
        fputs ("Runtime warning: non-zero scale in modulus\n", stderr);
    }
    power = bc_dup (base);
    *result = bc_from_int (1);
    while (!bc_is_zero (&left) && !bos_stopped ()) {
        bc_num half = bc_div (&left, &two, 0);
        if ((left.digits[left.len - left.scale - 1] - '0') & 1) {
            next = bc_mul (result, &power, dc.scale);
            bc_free (result);
            *result = dc_reduce (&next, modulus);
            bc_free (&next);
        }
        bc_free (&left);
        left = half;
        next = bc_mul (&power, &power, dc.scale);
        bc_free (&power);
        power = dc_reduce (&next, modulus);
        bc_free (&next);
    }
    bc_free (&left);
    bc_free (&power);
    bc_free (&two);
    return 1;
}

static bc_num
dc_power (const bc_num *base, const bc_num *exponent)
{
    bc_num whole = bc_dup (exponent), result;
    if (exponent->scale) {
        fputs ("Runtime warning: non-zero scale in exponent\n", stderr);
        bc_truncate_to_scale (&whole, 0);
        bc_normalize (&whole);
    }
    if (whole.len - whole.scale > 18 || bc_to_ll (&whole) > INT_MAX) {
        fputs ("Runtime error: exponent too large in raise\n", stderr);
        result = bc_from_int (1);
    } else result = bc_pow (base, &whole, dc.scale);
    bc_free (&whole);
    return result;
}

static void
dc_arithmetic (int op)
{
    if (!dc_has (2)) return;
    struct dc_value *a = dc_top (1), *b = dc_top (0);
    bc_num result, rest;
    if (a->text || b->text) { dc_say ("non-numeric value"); return; }
    if (strchr ("/%~", op) && bc_is_zero (&b->number)) {
        dc_say (op == '%' ? "remainder by zero" : "divide by zero");
        return;
    }
    switch (op) {
        case '+': result = bc_add (&a->number, &b->number, 0); break;
        case '-': result = bc_sub (&a->number, &b->number, 0); break;
        case '*': result = bc_mul (&a->number, &b->number, dc.scale); break;
        case '/': result = bc_div (&a->number, &b->number, dc.scale); break;
        case '%': result = bc_mod (&a->number, &b->number, dc.scale); break;
        case '^': result = dc_power (&a->number, &b->number); break;
        default:
            result = bc_div (&a->number, &b->number, dc.scale);
            rest = bc_mod (&a->number, &b->number, dc.scale);
            dc_drop (2);
            dc_push (dc_number (result));
            dc_push (dc_number (rest));
            return;
    }
    dc_drop (2);
    dc_push (dc_number (result));
}

/* =, <, > and with NOT the opposite: run a register when it is true for the
   top value and the one below.  Without two numbers they count as equal. */
static void
dc_compare (int op, int not)
{
    int order = 0, name = dc_register ();
    if (name < 0) return;
    if (dc_has (2)) {
        struct dc_value *a = dc_top (0), *b = dc_top (1);
        if (a->text || b->text) dc_say ("non-numeric value");
        else {
            order = bc_cmp (&a->number, &b->number);
            dc_drop (2);
        }
    }
    if ((op == '=' ? order == 0 : op == '<' ? order < 0 : order > 0) == not) return;
    size_t before = dc.depth;
    dc_load (name);
    if (dc.depth == before || !dc_top (0)->text) return;
    struct dc_value v = dc.stack[--dc.depth];
    dc_run (v.text, v.len);
}

/* R: turn the top N values, the other way round for a negative N. */
static void
dc_turn (int n)
{
    int back = n < 0;
    size_t count = back ? -(size_t) n : (size_t) n;
    if (count > dc.depth) count = dc.depth;
    if (count < 2) return;
    struct dc_value *low = dc_top (count - 1), v;
    if (back) {
        v = low[count - 1];
        memmove (low + 1, low, (count - 1) * sizeof v);
        low[0] = v;
    } else {
        v = low[0];
        memmove (low, low + 1, (count - 1) * sizeof v);
        low[count - 1] = v;
    }
}

/* Q, or q with TWO: leave strings. */
static void
dc_quit (int two)
{
    long levels = 2;
    if (!two) {
        if (!dc_has (1)) return;
        int n = dc_take_int (0);
        if (n < 1) { dc_say ("Q command requires a number >= 1"); return; }
        levels = n;
    }
    if (!dc_leave (levels)) return;
    if (two) dc.quit = 1;
    else if (dc.file) dc_say ("Q command argument exceeded string execution depth");
}

static void
dc_unknown (int c)
{
    char name[24];
    /* The first part goes to the errors, the rest to the output, as there. */
    fputs ("dc: ", stderr);
    fflush (stderr);
    dc_name (c, name);
    for (char *p = name; *p; p++) bc_out_raw (dc.out, *p);
    for (const char *p = " unimplemented\n"; *p; p++) bc_out_raw (dc.out, *p);
}

static void
dc_command (int c)
{
    struct dc_value v = { 0 };
    int n, name;
    char id[24], message[80];

    switch (c) {
        case ' ': case '\t': case '\n': return;
        case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
        case 'A': case 'B': case 'C': case 'D': case 'E': case 'F': case '.': case '_':
            dc_read_number (c);
            return;
        case '[': dc_read_string (); return;
        case '#':
            while ((c = dc_get ()) != DC_END && c != '\n') ;
            return;
        case '+': case '-': case '*': case '/': case '%': case '~': case '^': dc_arithmetic (c); return;
        case '=': case '<': case '>': dc_compare (c, 0); return;
        case '!':
            c = dc_get ();
            if (c == '=' || c == '<' || c == '>') { dc_compare (c, 1); return; }
            dc_unget (c);
            dc_shell ();
            return;
        case '?': dc_ask (); return;
        case '|':
            if (!dc_has (3)) return;
            if (dc_top (0)->text || dc_top (1)->text || dc_top (2)->text) { dc_say ("non-numeric value"); return; }
            if (bc_is_zero (&dc_top (0)->number)) { dc_say ("remainder by zero"); return; }
            {
                bc_num result;
                if (!dc_power_modulo (&dc_top (2)->number, &dc_top (1)->number, &dc_top (0)->number, &result)) return;
                dc_drop (3);
                dc_push (dc_number (result));
            }
            return;
        case 'v':
            if (!dc_has (1)) return;
            v = dc.stack[--dc.depth];
            if (v.text) dc_say ("square root of nonnumeric attempted");
            else if (v.number.sign && !bc_is_zero (&v.number)) dc_say ("square root of negative number");
            else dc_push (dc_number (bc_sqrt (&v.number, dc.scale)));
            dc_release (&v);
            return;
        case 'a':
            if (!dc_has (1)) return;
            {
                struct dc_value *t = dc_top (0);
                char byte = t->text ? t->len ? t->text[0] : 0 : (char) dc_int (&t->number);
                dc_drop (1);
                dc_push (dc_text (&byte, byte || !v.len));
            }
            return;
        case 'c': dc_drop (dc.depth); return;
        case 'd': if (dc_has (1)) dc_push (dc_copy (dc_top (0))); return;
        case 'f':
            for (size_t i = 0; i < dc.depth; i++) { dc_print (dc_top (i)); bc_out_raw (dc.out, '\n'); }
            dc_flush ();
            return;
        case 'p':
            if (!dc_has (1)) return;
            dc_print (dc_top (0));
            bc_out_raw (dc.out, '\n');
            dc_flush ();
            return;
        case 'n':
            if (!dc_has (1)) return;
            dc_print (dc_top (0));
            dc_drop (1);
            dc_flush ();
            return;
        case 'P':
            if (!dc_has (1)) return;
            if (dc_top (0)->text) dc_print (dc_top (0));
            else dc_print_bytes (&dc_top (0)->number);
            dc_drop (1);
            dc_flush ();
            return;
        case 'i': case 'o': case 'k':
            if (!dc_has (1)) return;
            n = dc_take_int (c == 'k' ? -1 : 0);
            if (c == 'i' && n >= 2 && n <= 16) dc.ibase = n;
            else if (c == 'o' && n > 1) dc.obase = n;
            else if (c == 'k' && n >= 0) dc.scale = n;
            else dc_say (c == 'i' ? "input base must be a number between 2 and 16 (inclusive)"
                         : c == 'o' ? "output base must be a number greater than 1" : "scale must be a nonnegative number");
            return;
        case 'I': dc_push (dc_number (bc_from_int (dc.ibase))); return;
        case 'O': dc_push (dc_number (bc_from_int (dc.obase))); return;
        case 'K': dc_push (dc_number (bc_from_int (dc.scale))); return;
        case 'r':
            if (dc.depth > 1) {
                v = *dc_top (0);
                *dc_top (0) = *dc_top (1);
                *dc_top (1) = v;
            }
            return;
        case 'R': if (dc_has (1)) dc_turn (dc_take_int (0)); return;
        case 'x':
            if (!dc_has (1) || !dc_top (0)->text) return;
            v = dc.stack[--dc.depth];
            dc_run (v.text, v.len);
            return;
        case 'z': dc_push (dc_number (bc_from_int ((long long) dc.depth))); return;
        case 'Z': case 'X':
            if (!dc_has (1)) return;
            {
                struct dc_value *t = dc_top (0);
                long long size = t->text ? (c == 'Z' ? (long long) t->len : 0) : t->number.scale;
                if (!t->text && c == 'Z') {
                    int from = 0;
                    while (from < t->number.len - 1 && t->number.digits[from] == '0') from++;
                    size = t->number.len - from;
                    if (bc_is_zero (&t->number)) size = 1;
                }
                dc_drop (1);
                dc_push (dc_number (bc_from_int (size)));
            }
            return;
        case 'q': case 'Q': dc_quit (c == 'q'); return;
        case 's': case 'S':
            if ((name = dc_register ()) < 0 || !dc_has (1)) return;
            if (c == 'S' || !dc.reg[name]) dc_level_new (name);
            dc_release (&dc.reg[name]->value);
            dc.reg[name]->value = dc.stack[--dc.depth];
            dc.reg[name]->set = 1;
            return;
        case 'l': if ((name = dc_register ()) >= 0) dc_load (name); return;
        case 'L':
            if ((name = dc_register ()) < 0) return;
            if (!dc.reg[name] || !dc.reg[name]->set) {
                sprintf (message, "stack register %s is empty", dc_name (name, id));
                dc_say (message);
                return;
            }
            dc_push (dc.reg[name]->value);
            memset (&dc.reg[name]->value, 0, sizeof dc.reg[name]->value);
            dc_level_free (name);
            return;
        case ':': case ';':
            if ((name = dc_register ()) < 0 || !dc_has (1)) return;
            n = dc_take_int (-1);
            if (c == ':') {
                if (!dc_has (1)) return;
                v = dc.stack[--dc.depth];
            }
            if (n < 0) { dc_say ("array index must be a nonnegative integer"); dc_release (&v); return; }
            struct dc_element *e = dc_element (name, n, c == ':');
            if (c == ':') { dc_release (&e->value); e->value = v; }
            else dc_push (e ? dc_copy (&e->value) : dc_number (bc_from_int (0)));
            return;
        default: dc_unknown (c); return;
    }
}

/* Run the program: the strings that are there, then the file. */
static void
dc_loop (void)
{
    while (!dc.quit && !bos_stopped () && !ferror (stdout)) {
        int c = dc_get ();
        if (c != DC_END) dc_command (c);
        else if (dc.frames) dc_finish ();
        else break;
    }
    dc_flush ();
}

static void
dc_expression (const char *text)
{
    dc.file = NULL;
    dc_run (savestring (text), strlen (text));
    while (dc.frames && !dc.quit && !bos_stopped () && !ferror (stdout)) {
        int c = dc_get ();
        if (c != DC_END) dc_command (c);
        else dc_finish ();
    }
    dc_flush ();
}

static void
dc_program (const char *name)
{
    struct stat st;
    if (!strcmp (name, "-")) dc.file = dc.input;
    else if (!(dc.file = fopen (name, "re"))) {
        fprintf (stderr, "dc: Could not open file %s\n", name);
        return;
    }
    if (fstat (fileno (dc.file), &st) == 0 && S_ISDIR (st.st_mode))
        fprintf (stderr, "dc: Will not attempt to process directory %s\n", name);
    else {
        dc_loop ();
        if (dc.quit) dc.status = EXECUTION_FAILURE;
    }
    if (dc.file != dc.input) fclose (dc.file);
    dc.file = NULL;
}

static void
dc_usage (FILE *to)
{
    fputs ("Usage: dc [OPTION] [file ...]\n"
           "  -e, --expression=EXPR    run EXPR as a program\n"
           "  -f, --file=FILE          run the program in FILE\n"
           "  -h, --help               print this help\n"
           "  -V, --version            print the version\n"
           "\nWithout -e, -f and files the program is read from standard input.\n", to);
}

int
dc_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "expression", BOS_REQ_ARG, 'e' }, { "file", BOS_REQ_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    bos_getopt g;
    bc_out *out = xmalloc (sizeof *out);
    const char *width = getenv ("DC_LINE_LENGTH");
    int c, some = 0, in = fcntl (0, F_DUPFD_CLOEXEC, 10);

    memset (&dc, 0, sizeof dc);
    memset (out, 0, sizeof *out);
    out->line_size = 71;        /* 70 characters and a backslash */
    if (width) {
        char *end;
        errno = 0;
        long n = strtol (width, &end, 0);
        while (isspace ((unsigned char) *end)) end++;
        if (!*end && !errno && (n == 0 || n > 1) && n < INT_MAX) out->line_size = n ? (int) n + 1 : 0;
    }
    dc.out = out;
    dc.ibase = dc.obase = 10;
    if (in >= 0) dc.input = fdopen (in, "r");
    if (!dc.input) dc.input = fopen ("/dev/null", "re");
    if (!_bc_zero.digits) _bc_zero = bc_from_int (0);
    if (!_bc_one.digits) _bc_one = bc_from_int (1);

    bos_getopt_init (&g, "dc", "hVe:f:", longs, list);
    g.no_hint = 1;
    while (!dc.quit && !bos_stopped () && (c = bos_getopt_next (&g)) != -1) {
        if (c == 'e') { dc_expression (g.optarg); some = 1; }
        else if (c == 'f') { dc_program (g.optarg); some = 1; }
        else if (c == 'h' || c == 'V') {
            if (c == 'h') dc_usage (stdout);
            else puts ("dc (GNU bc 1.07.1) 1.4.1 (bash-os)");
            dc.quit = 1;
        } else {
            dc_usage (stderr);
            dc.quit = 1;
            dc.status = EXECUTION_FAILURE;
        }
    }
    for (int i = 0; i < g.noperands && !dc.quit && !bos_stopped (); i++) dc_program (g.operands[i]);
    if (!some && !g.noperands && !dc.quit && !bos_stopped ()) dc_program ("-");

    while (dc.frames) dc_finish ();
    dc_drop (dc.depth);
    for (int i = 0; i < 256; i++) while (dc.reg[i]) dc_level_free (i);
    free (dc.stack);
    free (dc.frame);
    free (out);
    if (dc.input) fclose (dc.input);
    bos_getopt_free (&g);
    int status = dc.status;
    memset (&dc, 0, sizeof dc);
    if (ferror (stdout) || fflush (stdout)) {
        fprintf (stderr, "dc: error writing to stdout: %s\n", strerror (errno));
        clearerr (stdout);
        status = EXECUTION_FAILURE;
    }
    QUIT;
    return sh_chkwrite (status);
}

char *dc_doc[] = {
    "Calculate with numbers of any length, operands first.",
    "",
    "Run the program in each FILE, or on standard input. Numbers and [strings] go",
    "on a stack; commands take them from there: `echo \"2 3 + p\" | dc' prints 5.",
    "",
    "  -e, --expression=EXPR  run EXPR as a program",
    "  -f, --file=FILE        run the program in FILE",
    "  -h, --help             print the options",
    "  -V, --version          print the version",
    "",
    "Numbers: digits, A to F and a point; _ in front for negative ones.",
    "  + - * / % ^   calculate; ~ divides with the rest, | is a power modulo",
    "  v             square root",
    "  p n f P       print the top value, print it and take it away, print all,",
    "                write it as bytes",
    "  c d r R       clear, copy the top value, swap two, turn some",
    "  k i o         set the digits after the point and the bases; K I O get them",
    "  sR lR SR LR   put into register R, get from it; the same as a stack",
    "  :R ;R         the same with the array of R",
    "  x             run a string; >R <R =R !>R !<R !=R run R when it is true",
    "  q  Q          end two strings, or as many as the number says",
    "  Z X z a       digits, digits after the point, values on the stack, character",
    "  ?  !COMMAND   run a line of standard input, or a command of the shell",
    "",
    "DC_LINE_LENGTH is the longest line for a number, 0 for no limit.",
    "",
    "Exit status: 0, or 1 for a wrong option or a program in a file ended by q.",
    (char *) NULL
};

struct builtin dc_struct = {
    "dc", dc_builtin, BUILTIN_ENABLED, dc_doc,
    "dc [-hV] [-e EXPR] [-f FILE] [FILE]...", 0
};
