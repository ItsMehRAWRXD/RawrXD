#pragma once
// syntax_engine.h - Pluggable syntax lexer with C++ and PowerShell support.
//
// Lexes text into SyntaxToken ranges with type ids. The SyntaxEngine
// dispatches to a LanguagePluginBase based on language id.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

struct SyntaxToken {
    size_t start = 0;   // byte offset into source
    size_t length = 0;  // byte length
    int type = 0;       // 0=plain, 1=number, 2=identifier, 3=keyword, 4=string, 5=comment, 6=preprocessor, 7=punctuation
};

class LanguagePluginBase {
public:
    virtual ~LanguagePluginBase() = default;
    virtual void lex(std::string_view text, std::vector<SyntaxToken>& out) = 0;
};

class GenericLanguagePlugin : public LanguagePluginBase {
public:
    void lex(std::string_view text, std::vector<SyntaxToken>& out) override;
};

class CppLanguagePlugin : public LanguagePluginBase {
public:
    CppLanguagePlugin();
    void lex(std::string_view text, std::vector<SyntaxToken>& out) override;

private:
    std::unordered_set<std::string> m_keywords;
};

class PowerShellLanguagePlugin : public LanguagePluginBase {
public:
    PowerShellLanguagePlugin();
    void lex(std::string_view text, std::vector<SyntaxToken>& out) override;

private:
    std::unordered_set<std::string> m_keywords;
};

class SyntaxEngine {
public:
    SyntaxEngine();
    void setLanguage(LanguagePluginBase* lang);
    void tokenize(std::string_view text, std::vector<SyntaxToken>& outTokens);

private:
    LanguagePluginBase* m_lang;
    GenericLanguagePlugin m_fallback;
};
