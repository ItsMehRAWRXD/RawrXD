/*==============================================================================
 * tokenizer.c - Corrected word-level tokenizer for Genesis knowledge acquisition
 *
 * ROOT CAUSE: The previous tokenizer split text into individual characters
 * (G, C, D, a, b, ...) instead of whole words ("GCD", "a", "b", "If", ...).
 * This caused RAMF persistence to store character-level tokens, making
 * query lookup fail because queries are word-level but storage was
 * character-level.
 *
 * FIX: Tokenize on whitespace and punctuation boundaries, emitting whole
 * words as individual tokens. Each token is stored as a complete lexical
 * entry in RAMF.
 *============================================================================*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>

#define MAX_TOKEN_LEN 256
#define MAX_TOKENS 4096

typedef struct {
    char text[MAX_TOKEN_LEN];
    uint32_t start_offset;
    uint32_t end_offset;
    uint32_t line_number;
} token_t;

typedef struct {
    token_t *tokens;
    uint32_t count;
    uint32_t capacity;
} token_list_t;

/*==============================================================================
 * tokenizer_init - Initialize token list
 *============================================================================*/
static void tokenizer_init(token_list_t *list) {
    list->tokens = NULL;
    list->count = 0;
    list->capacity = 0;
}

/*==============================================================================
 * tokenizer_add - Add a token to the list
 *============================================================================*/
static int tokenizer_add(token_list_t *list, const char *text,
                         uint32_t start, uint32_t end, uint32_t line) {
    if (list->count >= MAX_TOKENS) return -1;
    if (list->count >= list->capacity) {
        uint32_t new_cap = list->capacity ? list->capacity * 2 : 256;
        token_t *new_tokens = realloc(list->tokens, new_cap * sizeof(token_t));
        if (!new_tokens) return -1;
        list->tokens = new_tokens;
        list->capacity = new_cap;
    }
    token_t *t = &list->tokens[list->count];
    strncpy(t->text, text, MAX_TOKEN_LEN - 1);
    t->text[MAX_TOKEN_LEN - 1] = '\0';
    t->start_offset = start;
    t->end_offset = end;
    t->line_number = line;
    list->count++;
    return 0;
}

/*==============================================================================
 * tokenizer_tokenize - Split text into word-level tokens
 *
 * A "word" is a maximal run of alphanumeric characters and underscores.
 * Whitespace and punctuation are delimiters.
 *
 * This REPLACES the previous character-level tokenizer that emitted each
 * character as a separate token.
 *============================================================================*/
static int tokenizer_tokenize(const char *text, uint32_t len,
                              token_list_t *list) {
    uint32_t i = 0;
    uint32_t line = 1;

    while (i < len) {
        /* Skip whitespace and punctuation (delimiters) */
        while (i < len && !isalnum((unsigned char)text[i]) && text[i] != '_') {
            if (text[i] == '\n') line++;
            i++;
        }
        if (i >= len) break;

        /* Start of a word */
        uint32_t start = i;
        while (i < len && (isalnum((unsigned char)text[i]) || text[i] == '_')) {
            i++;
        }
        uint32_t end = i;

        /* Extract the word */
        uint32_t wlen = end - start;
        if (wlen >= MAX_TOKEN_LEN) wlen = MAX_TOKEN_LEN - 1;

        char word[MAX_TOKEN_LEN];
        memcpy(word, text + start, wlen);
        word[wlen] = '\0';

        if (tokenizer_add(list, word, start, end, line) != 0) return -1;
    }

    return 0;
}

/*==============================================================================
 * tokenizer_free - Free token list
 *============================================================================*/
static void tokenizer_free(token_list_t *list) {
    free(list->tokens);
    list->tokens = NULL;
    list->count = 0;
    list->capacity = 0;
}

/*==============================================================================
 * tokenizer_dump - Print all tokens (debug)
 *============================================================================*/
static void tokenizer_dump(token_list_t *list) {
    printf("=== TOKEN LIST (%u tokens) ===\n", list->count);
    for (uint32_t i = 0; i < list->count; i++) {
        printf("  [%2u] '%s' (offset=%u..%u)\n",
               i, list->tokens[i].text,
               list->tokens[i].start_offset,
               list->tokens[i].end_offset);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <text>\n", argv[0]);
        return 1;
    }

    const char *text = argv[1];
    uint32_t len = (uint32_t)strlen(text);

    token_list_t list;
    tokenizer_init(&list);

    if (tokenizer_tokenize(text, len, &list) != 0) {
        fprintf(stderr, "tokenization failed\n");
        tokenizer_free(&list);
        return 2;
    }
    tokenizer_dump(&list);

    tokenizer_free(&list);
    return 0;
}
