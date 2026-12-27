/* SPDX-License-Identifier: MIT */
#ifndef BOS_SUDOERS_LEX_H
#define BOS_SUDOERS_LEX_H
static int ba_policy_ascii_isspace (unsigned char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}
static int ba_policy_ascii_isdigit (unsigned char c) { return c >= '0' && c <= '9'; }
static char *
ba_policy_trim (char *s)
{
	while (*s && ba_policy_ascii_isspace ((unsigned char) *s)) s++;
	char *e = s + strlen (s);
	while (e > s && ba_policy_ascii_isspace ((unsigned char) e[-1])) *--e = '\0';
	return s;
}

static int
ba_policy_include_directive (const char *line)
{
	static const char *const words[] = {
		"@includedir", "@include", "#includedir", "#include", NULL
	};

	for (int i = 0; words[i]; i++) {
		size_t n = strlen (words[i]);
		if (strncmp (line, words[i], n) == 0 &&
		    (line[n] == '\0' || ba_policy_ascii_isspace ((unsigned char) line[n])))
			return 1;
	}
	return 0;
}

#endif
