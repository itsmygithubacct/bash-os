/* SPDX-License-Identifier: MIT */
/* The standalone sudo/doas fixtures have no interactive shell. Keep the
   real command fork, argument handling and wait. The process environment
   contains the fixture controls, and doas has its own export_env inputs. */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define BASHOS_COMMAND_RUN_H
#define bos_prepare_child() ((void)0)
#define bos_shim_standalone() 0
#define bos_owns_process() 0
#define xmalloc malloc
#define this_command_name "sudo"
#define export_env environ
#define maybe_make_export_env() ((void)0)

int signal_is_trapped (int sig) { (void)sig; return 0; }
int signal_is_ignored (int sig) { (void)sig; return 0; }
void trap_handler (int sig) { (void)sig; abort (); }

#include "../loadables/sudo.c"
