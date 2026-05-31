/*
 * AWS config parser + dependency resolver + redactor.
 *
 * Logic is a faithful port of the Linux aws-profile-hider.c parser. File I/O is
 * adapted to read the whole file up front (MSVC has no getline) and to support
 * the credentials file's bare-profile section naming.
 */
#include "config_redact.h"

#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

static char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (!p) { perror("malloc"); exit(1); }
    memcpy(p, s, n);
    return p;
}

/* Trim leading/trailing whitespace in place. */
static char *trim(char *str) {
    size_t len = strlen(str);
    while (len > 0 && isspace((unsigned char)str[len - 1])) {
        str[len - 1] = '\0';
        len--;
    }
    size_t start = 0;
    while (str[start] != '\0' && isspace((unsigned char)str[start])) start++;
    if (start > 0) memmove(str, str + start, len - start + 1);
    return str;
}

static char *profile_section_name(const char *profile, int is_credentials) {
    if (strcmp(profile, "default") == 0) return xstrdup("default");
    if (is_credentials) return xstrdup(profile);
    size_t len = strlen("profile ") + strlen(profile) + 1;
    char *s = (char *)malloc(len);
    if (!s) { perror("malloc"); exit(1); }
    snprintf(s, len, "profile %s", profile);
    return s;
}

static char *prefixed_name(const char *prefix, const char *value) {
    size_t len = strlen(prefix) + strlen(value) + 1;
    char *s = (char *)malloc(len);
    if (!s) { perror("malloc"); exit(1); }
    snprintf(s, len, "%s%s", prefix, value);
    return s;
}

static void append_raw(AphSection *sec, const char *line) {
    size_t line_len = strlen(line);
    if (sec->raw_len + line_len + 1 > sec->raw_cap) {
        size_t cap = sec->raw_cap == 0 ? 512 : sec->raw_cap * 2;
        if (cap < sec->raw_len + line_len + 1) cap = sec->raw_len + line_len + 1;
        char *nc = (char *)realloc(sec->raw_content, cap);
        if (!nc) { perror("realloc"); exit(1); }
        sec->raw_content = nc;
        sec->raw_cap = cap;
    }
    if (sec->raw_len == 0) sec->raw_content[0] = '\0';
    memcpy(sec->raw_content + sec->raw_len, line, line_len + 1);
    sec->raw_len += line_len;
}

static void parse_dependencies(AphSection *sec, const char *line, int is_credentials) {
    const char *p = line;
    while (isspace((unsigned char)*p)) p++;
    if (*p == '#' || *p == ';' || *p == '\0' || *p == '[') return;

    const char *eq = strchr(line, '=');
    if (!eq) return;

    size_t key_len = (size_t)(eq - line);
    char *key = (char *)malloc(key_len + 1);
    if (!key) { perror("malloc"); exit(1); }
    memcpy(key, line, key_len);
    key[key_len] = '\0';
    trim(key);

    char *val = xstrdup(eq + 1);
    char *cmt = strchr(val, '#'); if (cmt) *cmt = '\0';
    cmt = strchr(val, ';');       if (cmt) *cmt = '\0';
    trim(val);

    char *dep = NULL;
    if (strcmp(key, "source_profile") == 0)   dep = profile_section_name(val, is_credentials);
    else if (strcmp(key, "sso_session") == 0) dep = prefixed_name("sso-session ", val);
    else if (strcmp(key, "services") == 0)    dep = prefixed_name("services ", val);

    if (dep) {
        if (sec->dep_count < APH_MAX_DEPS) sec->deps[sec->dep_count++] = dep;
        else free(dep);
    }
    free(key);
    free(val);
}

static void mark_dependencies(AphConfig *cfg, const char *target) {
    int idx = -1;
    for (int i = 0; i < cfg->section_count; i++) {
        if (strcmp(cfg->sections[i].name, target) == 0) { idx = i; break; }
    }
    if (idx == -1 || cfg->sections[idx].keep) return;
    cfg->sections[idx].keep = 1;
    for (int d = 0; d < cfg->sections[idx].dep_count; d++)
        mark_dependencies(cfg, cfg->sections[idx].deps[d]);
}

static char *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); perror("malloc"); exit(1); }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    *out_len = n;
    return buf;
}

int aph_parse_file(AphConfig *cfg, const char *path, int is_credentials) {
    cfg->section_count = 0;

    errno = 0;
    size_t len = 0;
    char *data = read_all(path, &len);
    if (!data) return (errno == ENOENT) ? -1 : -2;

    /* Global section 0 holds any top-of-file comments/blank lines. */
    AphSection *g = &cfg->sections[cfg->section_count++];
    memset(g, 0, sizeof(*g));
    g->name = xstrdup("__global__");
    g->keep = 1;

    AphSection *curr = g;

    size_t i = 0;
    while (i < len) {
        size_t j = i;
        while (j < len && data[j] != '\n') j++;
        size_t linelen = (j < len) ? (j - i + 1) : (j - i); /* keep trailing \n */
        char *line = (char *)malloc(linelen + 1);
        if (!line) { perror("malloc"); exit(1); }
        memcpy(line, data + i, linelen);
        line[linelen] = '\0';
        i = (j < len) ? j + 1 : j;

        char *p = line;
        while (isspace((unsigned char)*p)) p++;
        if (*p == '[') {
            char *end = strchr(p, ']');
            if (end) {
                size_t name_len = (size_t)(end - (p + 1));
                char *sec_name = (char *)malloc(name_len + 1);
                if (!sec_name) { perror("malloc"); exit(1); }
                memcpy(sec_name, p + 1, name_len);
                sec_name[name_len] = '\0';
                trim(sec_name);

                char *norm;
                if (is_credentials) {
                    norm = xstrdup(sec_name); /* bare profile name, or "default" */
                } else if (strcmp(sec_name, "default") == 0 ||
                           strcmp(sec_name, "profile default") == 0) {
                    norm = xstrdup("default");
                } else {
                    norm = xstrdup(sec_name);
                }
                free(sec_name);

                if (cfg->section_count >= APH_MAX_SECTIONS) {
                    fprintf(stderr, "Error: too many sections in %s\n", path);
                    exit(1);
                }
                curr = &cfg->sections[cfg->section_count++];
                memset(curr, 0, sizeof(*curr));
                curr->name = norm;
            }
        }

        append_raw(curr, line);
        if (curr != g) parse_dependencies(curr, line, is_credentials);
        free(line);
    }

    free(data);
    return 0;
}

void aph_mark_profile(AphConfig *cfg, const char *profile, int is_credentials) {
    if (!profile || !*profile) {
        for (int i = 0; i < cfg->section_count; i++) cfg->sections[i].keep = 0;
        return;
    }
    char *target = profile_section_name(profile, is_credentials);
    mark_dependencies(cfg, target);
    free(target);
}

void aph_write(const AphConfig *cfg, FILE *out) {
    for (int i = 0; i < cfg->section_count; i++) {
        if (cfg->sections[i].keep && cfg->sections[i].raw_content)
            fputs(cfg->sections[i].raw_content, out);
    }
}

void aph_free(AphConfig *cfg) {
    for (int i = 0; i < cfg->section_count; i++) {
        AphSection *s = &cfg->sections[i];
        free(s->name);
        free(s->raw_content);
        for (int d = 0; d < s->dep_count; d++) free(s->deps[d]);
    }
    cfg->section_count = 0;
}
