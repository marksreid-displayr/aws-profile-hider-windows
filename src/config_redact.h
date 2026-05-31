#ifndef APH_CONFIG_REDACT_H
#define APH_CONFIG_REDACT_H

#include <stdio.h>
#include <stddef.h>

#define APH_MAX_SECTIONS 256
#define APH_MAX_DEPS 16

/* One [section] of an AWS ini file plus its verbatim text and dependencies. */
typedef struct {
    char *name;                  /* normalized name, e.g. "default", "profile dev" */
    char *raw_content;           /* verbatim lines of this section */
    size_t raw_len;
    size_t raw_cap;
    char *deps[APH_MAX_DEPS];    /* resolved dependency section names */
    int dep_count;
    int keep;
} AphSection;

typedef struct {
    AphSection sections[APH_MAX_SECTIONS];
    int section_count;
} AphConfig;

/*
 * Parse an AWS-style ini file into cfg.
 *   is_credentials != 0  -> sections are bare profile names ("[dev]"), as in
 *                           ~/.aws/credentials, rather than "[profile dev]".
 * Returns  0 on success,
 *         -1 if the file does not exist,
 *         -2 on any other read error.
 */
int aph_parse_file(AphConfig *cfg, const char *path, int is_credentials);

/*
 * Mark the section for `profile` and its dependency closure
 * (source_profile / sso_session / services) as kept. A NULL or empty profile
 * marks nothing, producing empty redacted output.
 */
void aph_mark_profile(AphConfig *cfg, const char *profile, int is_credentials);

/* Write every kept section, in original order, to `out`. */
void aph_write(const AphConfig *cfg, FILE *out);

/* Release all heap owned by cfg. */
void aph_free(AphConfig *cfg);

#endif /* APH_CONFIG_REDACT_H */
