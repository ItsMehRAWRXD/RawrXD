/* Exact lexical token accounting for the existing native context format.
   This is Genesis's ASCII word/identifier lexer, not a neural BPE tokenizer.
   All functions are allocation-free and use explicit byte lengths. */
#ifndef GV3_CONTEXT_TOKENS_H
#define GV3_CONTEXT_TOKENS_H
typedef unsigned long long GvCxSize;
static int cx_lex_alnum(char c) {
    return (c>='a'&&c<='z') || (c>='A'&&c<='Z') || (c>='0'&&c<='9');
}
static int cx_lex_decimal(const char *s,GvCxSize n,GvCxSize i) {
    return s && i<n && s[i]=='.' && i && i+1<n &&
           s[i-1]>='0' && s[i-1]<='9' && s[i+1]>='0' && s[i+1]<='9';
}
static int cx_lex_boundary(const char *s,GvCxSize n,GvCxSize i) {
    return s && i<n && (cx_lex_alnum(s[i]) || s[i]=='-' || s[i]=='_' || cx_lex_decimal(s,n,i));
}
static int cx_lex_next(const char *s,GvCxSize n,GvCxSize *cursor,GvCxSize *start,GvCxSize *end) {
    GvCxSize p;
    if (!s || !cursor || !start || !end || *cursor>n) return 0;
    p=*cursor;
    while (p<n && !cx_lex_boundary(s,n,p)) ++p;
    if (p==n) { *cursor=n; return 0; }
    *start=p;
    while (p<n && cx_lex_boundary(s,n,p)) ++p;
    *end=p; *cursor=p; return 1;
}
/* Count up to the exact configured capacity without overflowing previous+new. */
static int cx_lex_admit(const char *s,GvCxSize n,GvCxSize previous,int reset,
                        GvCxSize capacity,GvCxSize *added) {
    GvCxSize p=0,a,b,total=0,room;
    if (!added || (!s&&n)) return 0;
    *added=0;
    if (reset) previous=0;
    if (previous>capacity) return 0;
    room=capacity-previous;
    while (cx_lex_next(s,n,&p,&a,&b)) {
        if (total==room) return 0;
        ++total;
    }
    *added=total;
    return 1;
}
/* Return a monotonic byte boundary for the next token-limited page.
   Never split a lexical token, including decimal points between digits. */
static int cx_lex_page(const char *s,GvCxSize n,GvCxSize from,GvCxSize room,
                       GvCxSize *end,GvCxSize *count) {
    GvCxSize p=from,a,b,total=0;
    if (!s || from>n || !room || !end || !count) return 0;
    while (total<room && cx_lex_next(s,n,&p,&a,&b)) ++total;
    *end=p; *count=total;
    return 1;
}
#endif
