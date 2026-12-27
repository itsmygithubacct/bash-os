/* SPDX-License-Identifier: MIT */
#ifndef BOS_SUDO_SETTINGS_H
#define BOS_SUDO_SETTINGS_H
/* Presentation and execution defaults are independent of authorization. */
typedef struct {
    const char *path;
    const char *keep;
    int reset;
    int (*list_root)(int);
} bos_sudo_settings;

int bashdoas_dispatch(int,WORD_LIST *);
int bashdoas_with_settings(int,WORD_LIST *,const bos_sudo_settings *);
#endif
