/* SPDX-License-Identifier: MIT */
/* Sort shell arrays without evaluating their values or subscripts. */
#include <config.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"
#include "arrayfunc.h"
#include "utility-signal.h"

struct asort_options {
    int numeric;
    int reverse;
    int indices;
};

enum asort_role { ASORT_IN_PLACE, ASORT_SOURCE, ASORT_DESTINATION };

/* The word list owns the strings to be inserted. In index mode the
   comparison strings are borrowed from the unchanged source instead. */
struct asort_item {
    char *output;
    union {
        const char *text;
        long double number;
    } value;
    size_t tie;
};

static int
asort_text_order (const void *left, const void *right)
{
    const struct asort_item *a = left, *b = right;
    int cmp = strcoll (a->value.text, b->value.text);
    return cmp ? cmp : (a->tie > b->tie) - (a->tie < b->tie);
}

static int
asort_number_order (const void *left, const void *right)
{
    const struct asort_item *a = left, *b = right;
    if (a->value.number < b->value.number) return -1;
    if (a->value.number > b->value.number) return 1;
    return (a->tie > b->tie) - (a->tie < b->tie);
}

/* Only a new -i destination may be absent. Check writability before
   calling any shell routine that could attempt an assignment. */
static int
asort_lookup (char *name, enum asort_role role, SHELL_VAR **result)
{
    if (!legal_identifier (name)) {
        builtin_error ("%s: invalid array name", name);
        return -1;
    }
    SHELL_VAR *binding = find_variable_noref (name);
    SHELL_VAR *v = binding && nameref_p (binding) ? find_variable (name) : binding;
    int writing = role != ASORT_SOURCE;
    if (writing && ((binding && (readonly_p (binding) || noassign_p (binding))) ||
                    (v && v != binding && (readonly_p (v) || noassign_p (v))))) {
        builtin_error ("%s: readonly variable", name);
        return -1;
    }
    if (!v) {
        if (role != ASORT_DESTINATION || binding) {
            builtin_error ("%s: no such array", name);
            return -1;
        }
    } else if (!array_p (v) && (writing || !assoc_p (v))) {
        builtin_error ("%s: %s", name, writing ? "expected an indexed array"
                                               : "expected an array");
        return -1;
    }
    *result = v;
    return 0;
}

static uintmax_t
asort_count (SHELL_VAR *source)
{
    if (!value_cell (source)) return 0;
    if (assoc_p (source))
        return (uintmax_t) assoc_num_elements (assoc_cell (source));
    return (uintmax_t) array_num_elements (array_cell (source));
}

/* Indexed keys here come from the array itself. Use their full width,
   including on targets where long is narrower than arrayind_t. */
static char *
asort_value_at (SHELL_VAR *source, char *key)
{
    if (assoc_p (source))
        return assoc_reference (assoc_cell (source), key);

    char *end;
    errno = 0;
    intmax_t index = strtoimax (key, &end, 10);
    if (errno == ERANGE || end == key || *end || index < 0 ||
        (intmax_t) (arrayind_t) index != index)
        return NULL;
    return array_reference (array_cell (source), (arrayind_t) index);
}

static int
asort_collect (SHELL_VAR *source, const struct asort_options *opt,
               WORD_LIST *words, struct asort_item *items, size_t count)
{
    WORD_LIST *p = words;
    for (size_t i = 0; i < count; i++, p = p->next) {
        if (bos_stopped () || !p || !p->word || !p->word->word) return -1;
        char *output = p->word->word;
        const char *value = opt->indices ? asort_value_at (source, output) : output;
        if (!value) return -1;
        items[i].output = output;
        /* The reverse pass reads from the end. Reverse the tie breaker
           too, so equal values retain their traversal order. */
        items[i].tie = opt->reverse ? count - 1 - i : i;
        if (opt->numeric) {
            long double n = strtold (value, NULL);
            items[i].value.number = isnan (n) ? 0 : n;
        } else
            items[i].value.text = value;
    }
    return p ? -1 : 0;
}

/* Enumerate occupied positions only. Neither the work space nor the
   number of lookups depends on the largest sparse subscript. */
static int
asort_fill (char *name, SHELL_VAR *source, const struct asort_options *opt,
            ARRAY *sorted, size_t count)
{
    struct asort_item *items = malloc (count * sizeof *items);
    if (!items) {
        builtin_error ("%s: insufficient memory for sorting", name);
        return -1;
    }
    WORD_LIST *words;
    if (assoc_p (source))
        words = assoc_keys_to_word_list (assoc_cell (source));
    else if (opt->indices)
        words = array_keys_to_word_list (array_cell (source));
    else
        words = array_to_word_list (array_cell (source));

    int rc = -1;
    if (asort_collect (source, opt, words, items, count) < 0) {
        if (!bos_stopped ()) builtin_error ("%s: cannot read array elements", name);
        goto done;
    }
    qsort (items, count, sizeof *items,
           opt->numeric ? asort_number_order : asort_text_order);
    for (size_t i = 0; i < count; i++) {
        size_t j = opt->reverse ? count - 1 - i : i;
        if (bos_stopped ()) goto done;
        if (array_insert (sorted, (arrayind_t) i, items[j].output) < 0) {
            builtin_error ("%s: cannot store result", name);
            goto done;
        }
    }
    rc = 0;
done:
    dispose_words (words);
    free (items);
    return rc;
}

static int
asort_one (char *name, char *destination, const struct asort_options *opt)
{
    SHELL_VAR *source, *target;
    enum asort_role role = opt->indices ? ASORT_SOURCE : ASORT_IN_PLACE;
    if (asort_lookup (name, role, &source) < 0)
        return EXECUTION_FAILURE;
    target = source;
    if (opt->indices) {
        if (asort_lookup (destination, ASORT_DESTINATION, &target) < 0)
            return EXECUTION_FAILURE;
        if (target == source) {
            builtin_error ("%s: destination refers to the source array", destination);
            return EXECUTION_FAILURE;
        }
    }

    uintmax_t count = asort_count (source);
    if (!count && !opt->indices) return EXECUTION_SUCCESS;
    if (count > SIZE_MAX / sizeof (struct asort_item)) {
        builtin_error ("%s: array too large to sort", name);
        return EXECUTION_FAILURE;
    }
    ARRAY *sorted = array_create ();
    if (!sorted) {
        builtin_error ("%s: cannot allocate result array", name);
        return EXECUTION_FAILURE;
    }
    if ((count && asort_fill (name, source, opt, sorted, (size_t) count) < 0) ||
        bos_stopped ()) {
        array_dispose (sorted);
        return EXECUTION_FAILURE;
    }
    if (!target) {
        target = find_or_make_array_variable (destination, 1);
        if (!target || !array_p (target)) {
            builtin_error ("%s: cannot create indexed array", destination);
            array_dispose (sorted);
            return EXECUTION_FAILURE;
        }
    }

    /* Keep the variable's scope and attributes. Publish only after the
       full dense result is ready, including when it replaces stale keys. */
    ARRAY *old = array_cell (target);
    var_setvalue (target, (char *) sorted);
    VUNSETATTR (target, att_invisible);
    INVALIDATE_EXPORTSTR (target);
    if (exported_p (target)) array_needs_making = 1;
    if (old) array_dispose (old);
    return EXECUTION_SUCCESS;
}

int
asort_builtin (WORD_LIST *list)
{
    struct asort_options opt = {0};
    for (; list; list = list->next) {
        const char *word = list->word->word;
        if (word[0] != '-' || !word[1]) break;
        if (strcmp (word, "--") == 0) {
            list = list->next;
            break;
        }
        if (strcmp (word, "--help") == 0) {
            builtin_help ();
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        for (const char *p = word + 1; *p; p++) {
            switch (*p) {
            case 'n': opt.numeric = 1; break;
            case 'r': opt.reverse = 1; break;
            case 'i': opt.indices = 1; break;
            default:
                builtin_error ("%s: invalid option", word);
                builtin_usage ();
                return EX_USAGE;
            }
        }
    }
    if (!list || (opt.indices && (!list->next || list->next->next))) {
        builtin_usage ();
        return EX_USAGE;
    }
    if (opt.indices)
        return asort_one (list->next->word->word, list->word->word, &opt);

    int status = EXECUTION_SUCCESS;
    for (; list; list = list->next) {
        if (bos_stopped ()) return EXECUTION_FAILURE;
        if (asort_one (list->word->word, NULL, &opt) != EXECUTION_SUCCESS)
            status = EXECUTION_FAILURE;
    }
    return status;
}

char *asort_doc[] = {
    "Sort arrays in-place.",
    "",
    "Order each indexed ARRAY by value and number its elements from zero.",
    "The default order uses the current locale's string comparison.",
    "",
    "  -n  compare according to string numerical value",
    "  -r  put larger values first",
    "  -i  store the keys of SOURCE in the indexed array DEST in value order",
    "",
    "With -i, SOURCE is not sorted in-place and may be indexed or associative.",
    "DEST must be a different array and is created if absent.",
    "Associative arrays may not be sorted in-place.",
    "",
    "Return 0 on success, 1 if an array operation failed, or 2 for bad usage.",
    "A rejected ARRAY does not prevent sorting later arrays.",
    (char *) NULL
};

struct builtin asort_struct = {
    "asort",
    asort_builtin,
    BUILTIN_ENABLED,
    asort_doc,
    "asort [-nr] ARRAY [ARRAY ...] | asort [-nr] -i DEST SOURCE",
    0
};
