/* Bounded native document extractor for BigDaddyG2 BD03.
   Kernel32 only. Text, Markdown, native PDF (uncompressed or FlateDecode),
   CSV/TSV, JSON/JSONL, and XML/HTML. Fail closed on unsupported formats;
   never calls external converters. Repository ingest (gv3_ingest.c) and GGUF
   digest (gv3_digest.c) remain the owners of those domains. Isolated PASS is
   not Mind completion. */
#ifndef GV3_BD_DOCS_H
#define GV3_BD_DOCS_H
#include "gv3.h"

enum {
    BD_DOC_OK = 1,
    BD_DOC_EMPTY = 0,
    BD_DOC_INVALID = -1,
    BD_DOC_CAPACITY = -2,
    BD_DOC_UNSUPPORTED = -4,
    BD_DOC_DENIED = -5,
    BD_DOC_CORRUPT = -8,
    BD_DOC_IO = -12
};

enum {
    BD_DOC_FMT_NONE = 0,
    BD_DOC_FMT_TEXT = 1,
    BD_DOC_FMT_MARKDOWN = 2,
    BD_DOC_FMT_PDF = 3,
    BD_DOC_FMT_CSV = 4,
    BD_DOC_FMT_TSV = 5,
    BD_DOC_FMT_JSON = 6,
    BD_DOC_FMT_JSONL = 7,
    BD_DOC_FMT_XML = 8,
    BD_DOC_FMT_HTML = 9
};

#define BD_DOC_PATH 260
#define BD_DOC_TEXT 65536
#define BD_DOC_TITLE 128
#define BD_DOC_ERR 96
#define BD_DOC_FILE_MAX (1u << 20)
#define BD_DOC_REC_MAX 2048
#define BD_DOC_FIELD_MAX 64
#define BD_DOC_JSON_DEPTH 24
#define BD_DOC_LINE_MAX 2048
#define BD_DOC_PDF_STREAM (256u * 1024u)

typedef struct {
    char path[BD_DOC_PATH];
    char format[16];
    char source_digest[65];
    char text_digest[65];
    char title[BD_DOC_TITLE];
    char err[BD_DOC_ERR];
    u32 fmt;
    u32 bytes_in;
    u32 bytes_out;
    u32 lines;
    u32 records;
    u32 fields;
    u32 truncated;
    u32 pdf_streams;
    u32 pdf_flate;
    char text[BD_DOC_TEXT];
} Gv3BdDoc;

int gv3_bd_docs_classify(const wchar_t *path, u32 *fmt);
int gv3_bd_docs_ingest(const wchar_t *path, Gv3BdDoc *out);
int gv3_bd_docs_hash_file(const wchar_t *path, char hex[65]);
const char *gv3_bd_docs_fmt_name(u32 fmt);
#endif
