/*
 * This file is part of the ftwrunner distribution (https://github.com/digitalwave/ftwrunner).
 * Copyright (c) 2022 digitalwave and Ervin Hegedüs.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

//
// engines.c
// structures and functions for the wrapper for WAF engines

#include "engines.h"
#include <string.h>
#include <pthread.h>
#include <ctype.h>
#include <stdlib.h>
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

#ifdef HAVE_MODSECURITY
#include <modsecurity/modsecurity.h>
#ifdef MSC_USE_RULES_SET
#include <modsecurity/rules_set.h>
#else
#include <modsecurity/rules.h>
#endif
#endif

#include "ftwcoraza/ftwcoraza.h"
#include "ftwmodsecurity/ftwmodsecurity.h"
#include "ftwdummy/ftwdummy.h"


char **loglines = NULL;
static int loglines_count = 0;
static int loglines_count_allocated = 0;
static pthread_mutex_t lock;

/*
 * Logger
 */

// init the log structure
void logCbInit() {
    loglines_count = 0;
}

// clear the logs
void logCbClearLog() {
    for (int i = 0; i < loglines_count; i++) {
        free(loglines[i]);
        loglines[i] = NULL;
    }
    loglines_count = 0;
}

// cleanup the whole log structure
void logCbCleanup() {
    if (loglines != NULL) {
        for (int i = 0; i < loglines_count; i++) {
            free(loglines[i]);
        }
        free(loglines);
    }
}

// add a line to the log
// this can be added to the engine as callback
void logCbText(void *data, const void *msgorig) {
    if (msgorig == NULL) {
        return;
    }
    char * msg = strdup(msgorig);
    if (msg == NULL) {
        perror("Failed to allocate memory");
        exit(EXIT_FAILURE);
    }
    pthread_mutex_lock(&lock);
    if (loglines_count == loglines_count_allocated) {
        loglines_count_allocated++;

        char ** loglines_tmp = realloc(loglines, sizeof(char*) * (loglines_count_allocated));
        if (loglines_tmp == NULL) {
            perror("Failed to allocate memory");
            for (size_t j = 0; j < loglines_count_allocated; j++) free(loglines[j]);
            free(loglines);
            exit(EXIT_FAILURE);
        }
        loglines = loglines_tmp;
        for(size_t j = loglines_count; j < loglines_count_allocated; j++) {

            loglines[j] = NULL;
        }
    }

    size_t msglen = strlen(msg);
    loglines[loglines_count] = calloc(1, msglen+1);
    strncpy(loglines[loglines_count], msg, msglen);
    free(msg);
    loglines_count++;
    pthread_mutex_unlock(&lock);

    return;
}

// copy 'len' bytes of 'src' to 'dst', the control characters (eg. ESC)
// are replaced with \xHH: the log lines and the patterns come from the
// tests, and they must not be able to send escape sequences to the terminal
// 'dst' needs len * 4 bytes in the worst case
// returns the number of written bytes
static size_t escape_copy(char * dst, const char * src, size_t len) {
    static const char hex[] = "0123456789abcdef";
    size_t j = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            dst[j++] = '\\';
            dst[j++] = 'x';
            dst[j++] = hex[c >> 4];
            dst[j++] = hex[c & 0x0f];
        }
        else {
            dst[j++] = (char)c;
        }
    }
    return j;
}

// returns a printable copy of 'str', see escape_copy()
// the caller must free it
char * logEscape(const char * str) {
    size_t len = strlen(str);
    char * escaped = calloc(len * 4 + 1, sizeof(char));
    if (escaped == NULL) {
        perror("Failed to allocate memory");
        exit(EXIT_FAILURE);
    }
    escape_copy(escaped, str, len);
    return escaped;
}

// dump the log to stdout
void logCbDump() {
    for (int i = 0; i < loglines_count; i++) {
        char * line = logEscape(loglines[i]);
        printf("LOG: %s\n", line);
        free(line);
    }
}

// search a patternin a log line
// negate reverse the result and colorize with red the result
// elsewhise colorize with green
// returns:
//    1: found; *result is the colorized log line, the caller must free it
//    0: not found
//   -1: the pattern could not be compiled or the matching failed;
//       this is not a "not found" result
int logContains(char * pattern, int negate, char ** result) {

    pcre2_code          * re           = NULL;
    pcre2_match_data    * match_data;
    // stays NULL if JIT is not available, pcre2_match() accepts that
    pcre2_match_context * mcontext     = NULL;
    pcre2_jit_stack     * jit_stack    = NULL;
    int                   errornumber;
    PCRE2_SIZE            erroroffset;
    char                * tstr         = NULL;
    const PCRE2_SIZE    * ovector;
    int                   rc;

    const char  * format_reset  = "\033[0m";
    const char  * format_bgreen = "\033[1m\033[32m";
    const char  * format_bred   = "\033[1m\033[31m";

    const char  * format = (negate) ? format_bred : format_bgreen;

    re = pcre2_compile(
        (unsigned char*)pattern,
        PCRE2_ZERO_TERMINATED, //PCRE2_DOTALL | PCRE2_DOLLAR_ENDONLY,
        0,
        &errornumber,
        &erroroffset,
        NULL
    );
    *result = NULL;
    if (re == NULL) {
        PCRE2_UCHAR errbuf[256];
        pcre2_get_error_message(errornumber, errbuf, sizeof(errbuf));
        char * epattern = logEscape(pattern);
        printf("Invalid regular expression '%s' at offset %zu: %s\n", epattern, (size_t)erroroffset, (char *)errbuf);
        free(epattern);
        return -1;
    }

    rc = pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
    if (rc != 0) {
        puts("JIT compilation failed");
    }
    int jit_enabled;
    pcre2_config(PCRE2_CONFIG_JIT, &jit_enabled);
    if (jit_enabled == 1) {
        int rcj = pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);

        if (rcj == 0) {
            jit_stack = pcre2_jit_stack_create(1, 1024 * 1024, NULL);
            if (jit_stack != NULL) {
                mcontext = pcre2_match_context_create(NULL);
                if (mcontext != NULL) {
                    pcre2_jit_stack_assign(mcontext, NULL, jit_stack);
                }
                else {
                    puts("Couldn't allocate PCRE2 match context");
                }
            }
            else {
                puts("Couldn't allocate PCRE2 JIT stack");
            }
        }
        else {
            if (rcj == PCRE2_ERROR_JIT_BADOPTION) {
                puts("Regex does not support JIT");
            }
            else if (rcj == PCRE2_ERROR_NOMEMORY) {
                puts("Not enough memory to create JIT stack");
            }
            else {
                puts("An error occurred while JIT stack created");
            }
        }
    }

    int match_failed = 0;

    match_data = pcre2_match_data_create_from_pattern(re, NULL);
    if (match_data == NULL) {
        puts("Couldn't allocate PCRE2 match data");
        match_failed = 1;
    }

    for (int i = 0; match_failed == 0 && i < loglines_count; i++) {
        size_t subject_len  = strlen(loglines[i]);
        // this hack needs because of the pcre2_match()
        // contains an "invalid read of size 16" Valgrind error
        char * subject = calloc(sizeof(char *), subject_len + 16);
        if (subject == NULL) {
            perror("Failed to allocate memory");
            exit(EXIT_FAILURE);
        }
        strncpy(subject, loglines[i], subject_len);
        rc = pcre2_match(
            re,
            (unsigned char *)subject,
            subject_len,
            0,
            0,
            match_data,
            mcontext
        );

        if (rc > 0) {
            ovector = pcre2_get_ovector_pointer(match_data);
            // offsets of the matched part of the subject;
            // with \K the start can be behind the end
            size_t mend   = (ovector[1] <= subject_len) ? ovector[1] : subject_len;
            size_t mstart = (ovector[0] <= mend) ? ovector[0] : mend;
            size_t flen   = strlen(format);
            size_t rlen   = strlen(format_reset);
            // the result is the subject itself with the two format strings;
            // an escaped character of the subject needs 4 bytes
            tstr = calloc(subject_len * 4 + flen + rlen + 1, sizeof(char));
            if (tstr == NULL) {
                perror("Failed to allocate memory");
                exit(EXIT_FAILURE);
            }
            char * p = tstr;
            p += escape_copy(p, subject, mstart);
            memcpy(p, format, flen);
            p += flen;
            // colorized substring: the matched part, not the pattern
            p += escape_copy(p, subject + mstart, mend - mstart);
            memcpy(p, format_reset, rlen);
            p += rlen;
            escape_copy(p, subject + mend, subject_len - mend);
            i = loglines_count;
        }
        else if (rc != PCRE2_ERROR_NOMATCH) {
            // eg. match limit exceeded: we don't know if the line matches
            PCRE2_UCHAR errbuf[256];
            pcre2_get_error_message(rc, errbuf, sizeof(errbuf));
            char * epattern = logEscape(pattern);
            printf("Matching of regular expression '%s' failed: %s\n", epattern, (char *)errbuf);
            free(epattern);
            match_failed = 1;
        }
        free(subject);
    }

    if (re != NULL) {
        pcre2_code_free(re);
    }
    if (match_data != NULL) {
        pcre2_match_data_free(match_data);
    }
    if (mcontext != NULL) {
        pcre2_match_context_free(mcontext);
    }
    if (jit_stack != NULL) {
        pcre2_jit_stack_free(jit_stack);
    }

    if (match_failed != 0) {
        free(tstr);
        return -1;
    }
    *result = tstr;
    return (tstr != NULL) ? 1 : 0;
}

/*
 * End Logger
 */

// init the engine
// this is a wrapper for the engine init function
ftw_engine * ftw_engine_init(int enginetype, char * main_rule_uri, const char ** error) {
    ftw_engine * engine = malloc(sizeof(ftw_engine));

    if (engine == NULL) {
        perror("Failed to allocate memory");
        exit(EXIT_FAILURE);
    }

    engine->engine_type  = enginetype;
    engine->cnt_passed   = 0;
    engine->cnt_passedwl = 0;
    engine->cnt_failed   = 0;
    engine->cnt_failedwl = 0;
    engine->cnt_skipped  = 0;
    engine->cnt_total    = 0;
    engine->cnt_disabled = 0;

    logCbInit();

    engine->failed_test_list = malloc(sizeof(char*));
    engine->failed_wl_test_list = malloc(sizeof(char*));
    engine->passed_wl_test_list = malloc(sizeof(char*));

    switch(enginetype) {
        case FTW_ENGINE_TYPE_DUMMY:
            engine->engine_instance = (void*)1;
            engine->rules           = (void*)1;
            engine->runtest         = ftw_engine_runtest_dummy;
            break;

#ifdef HAVE_MODSECURITY
        case FTW_ENGINE_TYPE_MODSECURITY:
            engine->engine_instance = (void*)ftw_engine_init_msc();
            engine->rules           = (void*)ftw_engine_create_rules_set_msc(engine->engine_instance, main_rule_uri, error);
            engine->runtest         = ftw_engine_runtest_msc;
            break;
#endif

#ifdef HAVE_LIBCORAZA
        case FTW_ENGINE_TYPE_CORAZA:
            engine->engine_instance = (void*)ftw_engine_init_coraza();
            engine->rules           = (void*)ftw_engine_create_rules_set_coraza(engine->engine_instance, main_rule_uri, error);
            engine->runtest         = ftw_engine_runtest_coraza;
            break;
#endif

    }
    return engine;
}

// cleanup the engine
void ftw_engine_free(ftw_engine * engine) {
    if (engine != NULL) {

        if (engine->failed_test_list != NULL) {
            for (int i = 0; i < engine->cnt_failed; i++) {
                free(engine->failed_test_list[i]);
            }
            free(engine->failed_test_list);
        }
        if (engine->failed_wl_test_list != NULL) {
            for (int i = 0; i < engine->cnt_failedwl; i++) {
                free(engine->failed_wl_test_list[i]);
            }
            free(engine->failed_wl_test_list);
        }
        if (engine->passed_wl_test_list != NULL) {
            for (int i = 0; i < engine->cnt_passedwl; i++) {
                free(engine->passed_wl_test_list[i]);
            }
            free(engine->passed_wl_test_list);
        }

        switch(engine->engine_type) {
            case FTW_ENGINE_TYPE_DUMMY:
                free(engine);
                break;
#ifdef HAVE_MODSECURITY
            case FTW_ENGINE_TYPE_MODSECURITY:
                if (engine->rules != NULL) {
#ifdef MSC_USE_RULES_SET
                    msc_rules_cleanup((RulesSet *)engine->rules);
#else
                    msc_rules_cleanup((Rules *)engine->rules);
#endif
                }
                if (engine->engine_instance != NULL) {
                    msc_cleanup((ModSecurity *)engine->engine_instance);
                }
                free(engine);
                break;
#endif
#ifdef HAVE_LIBCORAZA
            case FTW_ENGINE_TYPE_CORAZA:
                if (engine->rules != NULL) {
                    coraza_free_waf((coraza_waf_t)engine->rules);
                }
                free(engine);
                break;
#endif
            default:
                free(engine);
                break;
        }
    }
    logCbCleanup();
}

// show the cummulated test results
void ftw_engine_show_result(const ftw_engine * engine) {
    printf("\n");
    printf("SUMMARY\n");
    printf("===============================\n");
    const char *engine_name = "Unknown";
    switch(engine->engine_type) {
        case FTW_ENGINE_TYPE_DUMMY:        engine_name = "Dummy"; break;
        case FTW_ENGINE_TYPE_MODSECURITY:  engine_name = "ModSecurity"; break;
        case FTW_ENGINE_TYPE_CORAZA:       engine_name = "Coraza"; break;
    }
    printf("ENGINE:                 %s\n", engine_name);
    printf("PASSED:                 %d\n", engine->cnt_passed);
    printf("FAILED:                 %d\n", engine->cnt_failed);
    printf("FAILED (whitelisted):   %d\n", engine->cnt_failedwl);
    printf("SKIPPED:                %d\n", engine->cnt_skipped);
    printf("DISABLED:               %d\n", engine->cnt_disabled);
    printf("===============================\n");
    printf("TOTAL:                  %d\n", engine->cnt_total);
    printf("===============================\n");
    if (engine->cnt_failed > 0) {
        printf("FAILED TESTS:\n");
        for (int i = 0; i < engine->cnt_failed; i++) {
            printf("%s", engine->failed_test_list[i]);
            if (i < engine->cnt_failed - 1) {
                printf(", ");
            }
        }
        printf("\n===============================\n");
    }
    if (engine->cnt_failedwl > 0) {
        printf("FAILED WHITELISTED TESTS:\n");
        for (int i = 0; i < engine->cnt_failedwl; i++) {
            printf("%s", engine->failed_wl_test_list[i]);
            if (i < engine->cnt_failedwl - 1) {
                printf(", ");
            }
        }
        printf("\n===============================\n");
    }
    if (engine->cnt_passedwl > 0) {
        printf("PASSED WHITELISTED TESTS:\n");
        for (int i = 0; i < engine->cnt_passedwl; i++) {
            printf("%s", engine->passed_wl_test_list[i]);
            if (i < engine->cnt_passedwl - 1) {
                printf(", ");
            }
        }
        printf("\n===============================\n");
    }
}

// make a fancy output for any tests
static void fancy_print(const char * test_title, int code, const char * msg, int modifier) {
    printf("%s: ", test_title);
    switch(code) {
        case FTW_TEST_PASS:
            if (modifier == 0) {
                printf("\033[92mPASSED\033[0m");
            }
            else {
                printf("\033[92mPASSED\033[32m - WHITELISTED\033[0m");
            }
            break;
        case FTW_TEST_FAIL:
            if (modifier == 0) {
                printf("\033[91mFAILED\033[0m");
            }
            else {
                printf("\033[31mFAILED - WHITELISTED\033[0m");
            }
            break;
        case FTW_TEST_DISA:
            printf("\033[90mDISABLED\033[0m");
            break;
        case FTW_TEST_SKIP:
            printf("\033[94mSKIPPED\033[0m");
            break;
    }
    if (strlen(msg) > 0) {
        printf(" %s", msg);
    }
    printf("\n");
}

// a quick search function
// returns the index of the first occurence of needle in haystack
int qsearch(char **array, int size, const char *key) {
    int first = 0;
    int last = size - 1;

    while (first <= last) {
        int middle = (first + last) / 2;
        int cmp = strcmp(array[middle], key);
        if (cmp < 0) {
            first = middle + 1;
        } else if (cmp > 0) {
            last = middle - 1;
        } else {
            return middle;
        }
    }
    return -1;
}

// run a test with an engine
int engine_runtest(ftw_engine * engine, int enabled, int listed, char * title, ftw_stage *stage, int debug, int verbose) {

    const ftw_input  * input  = stage->input;
    const ftw_output * output = stage->output;

    if (enabled == 0) {
        fancy_print(title, FTW_TEST_DISA, "", 0);
        engine->cnt_disabled++;
    }
    else {
        if (input->encoded_request != NULL && strlen(input->encoded_request) > 0) {
            fancy_print(title, FTW_TEST_SKIP, "'encoded_request' not implemented yet", listed);
            engine->cnt_skipped++;
        }
        else if (input->raw_request != NULL && (input->raw_request) > 0) {
            fancy_print(title, FTW_TEST_SKIP, "'raw_request' not implemented yet", listed);
            engine->cnt_skipped++;
        }
        else if (output->expect_error != 0) {
            fancy_print(title, FTW_TEST_SKIP, "'expect_error' is HTTP server specific - test skipped", listed);
            engine->cnt_skipped++;
        }
        else if (output->status != 0) {
            fancy_print(title, FTW_TEST_SKIP, "'status' is HTTP server specific - test skipped", listed);
            engine->cnt_skipped++;
        }
        else if (input->version != NULL &&
                (strlen(input->version) == 0 ||
                strncmp(input->version, "HTTP", 4) != 0)) {
            fancy_print(title, FTW_TEST_SKIP, "Only HTTP protocol allowed", listed);
            engine->cnt_skipped++;
        }
        else if (
                    (output->log_contains == NULL          || strlen(output->log_contains) == 0) &&
                    (output->no_log_contains == NULL       || strlen(output->no_log_contains) == 0) &&
                    ((output->log->expect_ids_len == 0)    && (output->log->no_expect_ids_len == 0)) &&
                    ((output->log->match_regex == NULL)    || (strlen(output->log->match_regex) == 0)) &&
                    ((output->log->no_match_regex == NULL) || (strlen(output->log->no_match_regex) == 0))
                ) {
            fancy_print(title, FTW_TEST_SKIP, "No valid test output", listed);
            engine->cnt_skipped++;
        }
        else {
            // if test (collection) is not disabled and shouldn't be skipped
            int res = engine->runtest(engine, title, stage, debug, verbose);
            fancy_print(title, res, "", listed);
            if (res == FTW_TEST_PASS) {
                engine->cnt_passed++;
                if (listed == 1) {
                    engine->cnt_passedwl++;
                    engine->passed_wl_test_list = realloc(engine->passed_wl_test_list, sizeof(char *) * engine->cnt_passedwl);
                    engine->passed_wl_test_list[engine->cnt_passedwl - 1] = strdup(title);
                }
            }
            else if (res == FTW_TEST_FAIL && listed == 0) {
                engine->failed_test_list = realloc(engine->failed_test_list, sizeof(char *) * (engine->cnt_failed + 1));
                engine->failed_test_list[engine->cnt_failed] = strdup(title);
                engine->cnt_failed++;
            }
            else if (res == FTW_TEST_FAIL && listed == 1) {
                engine->failed_wl_test_list = realloc(engine->failed_wl_test_list, sizeof(char *) * (engine->cnt_failedwl + 1));
                engine->failed_wl_test_list[engine->cnt_failedwl] = strdup(title);
                engine->cnt_failedwl++;
            }
        }
    }
    engine->cnt_total++;
    return 0;
}
