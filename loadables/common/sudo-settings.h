/* SPDX-License-Identifier: MIT */
#ifndef BOS_SUDO_SETTINGS_H
#define BOS_SUDO_SETTINGS_H
/* Presentation and execution defaults are independent of authorization. */
typedef struct {
    const char *path;
    const char *keep,*remove;
    int reset;
    int (*list_root)(int);
} bos_sudo_settings;

int bos_doas_check(const char *,const char *,WORD_LIST *);
typedef struct {
    unsigned char seen[128];
    const char *value[128];
    int mode,cmdc,envc,authority,qualification,legacy;
    char **env;
} bos_sudo_cli;
int bashdoas_with_settings(const bos_sudo_cli *,WORD_LIST *,const bos_sudo_settings *);
#endif
