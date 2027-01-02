/* SPDX-License-Identifier: MIT */
/* The one compiled copy of the shared code; see runtime.h. */
#define BASHOS_RUNTIME_HERE
#include <config.h>
#include <unistd.h>
#include "loadables.h"
#ifdef BASHOS_RUNTIME
#include "assoc-result.h"
#include "base64.h"
#include "crc32.h"
#include "free-list.h"
#include "gnu-quote.h"
#include "iconv-translit.h"
#include "json-text.h"
#include "grow-array.h"
#include "gnu-longopt.h"
#include "name-error.h"
#include "shim-prog-name.h"
#include "command-run.h"
#include "date-parse.h"
#include "dhcp.h"
#include "file-mode-string.h"
#include "child-wait.h"
#include "close-from.h"
#include "finish-output.h"
#include "own-stdin.h"
#include "run-apart.h"
#include "term-size.h"
#include "text-table.h"
#include "utility-signal.h"
#include "seek-input.h"
#include "uuid-text.h"
#include "hex.h"
#include "make-dirs.h"
#include "mount-table.h"
#include "order.h"
#include "read-all.h"
#include "say.h"
#include "sized-number.h"
#include "small-file.h"
#include "write-all.h"
/* Last: it gives regcomp and others new names. */
#include "sed-regex.h"
#endif
