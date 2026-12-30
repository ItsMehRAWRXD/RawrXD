#pragma once
// Formats IDE chat turns in the conversation layout a GGUF model was trained on.
#include <algorithm>
#include <cctype>
#include <string>
#include <utility>
#include <vector>

namespace rawrxd::chat {

using Turn = std::pair<std::string, std::string>;  // role, content

enum class Layout { Raw, ChatML, Llama3, Zephyr, Phi3, Gemma, Llama2, Mistral, DeepSeek, DeepSeekCoder, Harmony };

struct ModelChatInfo {
    std::string architecture;
    std::string name;      // general.name, general.finetune and file name
    std::string tmpl;      // tokenizer.chat_template
    std::string bos;
    std::string eos;
    bool addBos = false;
};

struct Format {
    Layout layout = Layout::Raw;
    std::string name = "raw";
    std::string bos;
    std::string eos;
    std::string opener;               // control token the tokenizer must keep whole
    std::string defaultSystem;
    std::string generationSuffix;
    std::vector<std::string> stops;   // end-of-turn markers
};

inline std::string ctl(const char* n) { return std::string("<") + "|" + n + "|" + ">"; }
inline std::string dsCtl(const char* n) { return std::string("<\xEF\xBD\x9C") + n + "\xEF\xBD\x9C>"; }

inline std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

inline bool hasWord(const std::string& text, const std::string& word) {
    for (size_t at = text.find(word); at != std::string::npos; at = text.find(word, at + 1)) {
        const size_t end = at + word.size();
        if ((at == 0 || !std::isalpha(static_cast<unsigned char>(text[at - 1]))) &&
            (end == text.size() || !std::isalpha(static_cast<unsigned char>(text[end])))) return true;
    }
    return false;
}

inline std::string trim(const std::string& text) {
    const size_t first = text.find_first_not_of(" \t\r\n");
    return first == std::string::npos ? std::string() : text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

// Reads the literal default system prompt that follows "system\n" in a ChatML template.
inline std::string chatmlDefaultSystem(const std::string& tmpl) {
    const std::string key = ctl("im_start") + "system\\n";
    for (size_t at = tmpl.find(key); at != std::string::npos; at = tmpl.find(key, at + 1)) {
        const size_t start = at + key.size();
        const size_t end = tmpl.find(ctl("im_end"), start);
        if (end == std::string::npos || end == start || end - start > 400) continue;
        const std::string body = tmpl.substr(start, end - start);
        if (body.find_first_of("'\"{}\\") == std::string::npos) return body;
    }
    return {};
}

inline Format detect(const ModelChatInfo& info) {
    Format f;
    const std::string name = lower(info.name);
    const std::string arch = lower(info.architecture);
    const std::string& t = info.tmpl;
    auto has = [&](const std::string& s) { return t.find(s) != std::string::npos; };
    auto named = [&](const char* s) { return name.find(s) != std::string::npos; };
    if (hasWord(name, "base") || hasWord(name, "pt") || named("pretrained")) return f;
    const bool tuned = named("instruct") || named("chat") || hasWord(name, "it") || named("thinking");
    f.bos = info.addBos ? info.bos : std::string();
    f.eos = info.eos;

    auto use = [&](Layout l, const char* n, std::string opener, std::vector<std::string> stops) {
        f.layout = l; f.name = n; f.opener = std::move(opener); f.stops = std::move(stops);
        if (!f.eos.empty() && f.eos.front() == '<') f.stops.push_back(f.eos);
    };

    if (has(ctl("start_header_id"))) {
        if (info.eos == ctl("end_of_text") && !tuned) return Format{};
        use(Layout::Llama3, "llama3", ctl("start_header_id"), {ctl("eot_id"), ctl("eom_id"), ctl("start_header_id")});
    } else if (has(ctl("channel")) || (t.empty() && (arch == "gptoss" || arch == "gpt-oss"))) {
        use(Layout::Harmony, "harmony", ctl("start"), {ctl("return"), ctl("call")});
        f.bos.clear();
        f.defaultSystem = "You are ChatGPT, a large language model trained by OpenAI.\nReasoning: low\n\n"
                          "# Valid channels: analysis, commentary, final. Channel must be included for every message.";
    } else if (has(dsCtl("User")) && has(dsCtl("Assistant"))) {
        use(Layout::DeepSeek, "deepseek", dsCtl("User"), {dsCtl("User"), dsCtl("Assistant")});
        if (has(dsCtl("Assistant") + "<think>")) f.generationSuffix = "<think>\n";
    } else if (has(ctl("im_start")) || (t.empty() && info.eos == ctl("im_end"))) {
        if (info.eos == ctl("endoftext") && !tuned) return Format{};
        use(Layout::ChatML, "chatml", ctl("im_start"), {ctl("im_end"), ctl("im_start"), ctl("endoftext")});
        f.defaultSystem = chatmlDefaultSystem(t);
        const size_t tail = t.rfind("add_generation_prompt");
        if (tail != std::string::npos) {
            const std::string gen = t.substr(tail);
            // Thinking is the default unless the template enables it only on request.
            const bool optIn = gen.find("enable_thinking is true") != std::string::npos ||
                               gen.find("enable_thinking is defined and enable_thinking }}") != std::string::npos;
            if (gen.find("<think>") != std::string::npos && !optIn) f.generationSuffix = "<think>\n";
        }
    } else if (has(ctl("user")) && has(ctl("assistant"))) {
        if (has(ctl("end"))) use(Layout::Phi3, "phi3", ctl("user"), {ctl("end"), ctl("user"), ctl("assistant")});
        // Zephyr role markers are ordinary text in most vocabularies.
        else use(Layout::Zephyr, "zephyr", "", {ctl("user"), ctl("assistant"), "</s>"});
    } else if (has("<start_of_turn>") || (t.empty() && arch == "gemma3")) {
        use(Layout::Gemma, "gemma", "<start_of_turn>", {"<end_of_turn>", "<start_of_turn>"});
        f.bos = info.bos;
    } else if (has("[INST]")) {
        if (has("<<SYS>>")) use(Layout::Llama2, "llama2", "", {"[INST]", "</s>"});
        else use(Layout::Mistral, "mistral", "", {"[INST]", "</s>"});
        f.bos = info.bos;
    } else if (has("'User: '") && has("'Assistant:'")) {
        use(Layout::DeepSeekCoder, "deepseek-coder", "", {"\nUser:"});
    }
    return f;
}

// Drops replies to nothing and merges consecutive turns of one role, which
// happens when a request was cancelled before it answered.
inline std::vector<Turn> normalize(const std::vector<Turn>& turns) {
    std::vector<Turn> out;
    for (const auto& turn : turns) {
        const std::string content = trim(turn.second);
        if (content.empty()) continue;
        if (out.empty() && turn.first != "user") continue;
        if (!out.empty() && out.back().first == turn.first) out.back().second += "\n\n" + content;
        else out.emplace_back(turn.first, content);
    }
    return out;
}

inline std::string render(const Format& f, const std::string& systemOverride, const std::vector<Turn>& turns) {
    std::string sys = systemOverride.empty() ? f.defaultSystem : systemOverride;
    std::string out = f.bos;
    const std::string eos = f.eos.empty() ? std::string("</s>") : f.eos;
    auto folded = [&](size_t i) { return i == 0 && !sys.empty() ? sys + "\n\n" + turns[i].second : turns[i].second; };
    switch (f.layout) {
    case Layout::ChatML: {
        auto turn = [&](const std::string& r, const std::string& c) { out += ctl("im_start") + r + "\n" + c + ctl("im_end") + "\n"; };
        if (!sys.empty()) turn("system", sys);
        for (const auto& t : turns) turn(t.first, t.second);
        out += ctl("im_start") + "assistant\n";
        break;
    }
    case Layout::Llama3: {
        auto head = [](const std::string& r) { return ctl("start_header_id") + r + ctl("end_header_id") + "\n\n"; };
        if (!sys.empty()) out += head("system") + sys + ctl("eot_id");
        for (const auto& t : turns) out += head(t.first) + t.second + ctl("eot_id");
        out += head("assistant");
        break;
    }
    case Layout::Zephyr:
    case Layout::Phi3: {
        const std::string end = (f.layout == Layout::Phi3 ? ctl("end") : eos) + "\n";
        auto turn = [&](const std::string& r, const std::string& c) { out += ctl(r.c_str()) + "\n" + c + end; };
        if (!sys.empty()) turn("system", sys);
        for (const auto& t : turns) turn(t.first, t.second);
        out += ctl("assistant") + "\n";
        break;
    }
    case Layout::Gemma:
        for (size_t i = 0; i < turns.size(); ++i)
            out += std::string("<start_of_turn>") + (turns[i].first == "user" ? "user" : "model") + "\n" + folded(i) + "<end_of_turn>\n";
        out += "<start_of_turn>model\n";
        break;
    case Layout::Llama2:
        out.clear();
        for (size_t i = 0; i < turns.size(); ++i) {
            if (turns[i].first == "user") {
                out += f.bos + "[INST] ";
                if (i == 0 && !sys.empty()) out += "<<SYS>>\n" + sys + "\n<</SYS>>\n\n";
                out += turns[i].second + " [/INST]";
            } else out += " " + turns[i].second + " " + eos;
        }
        break;
    case Layout::Mistral:
        for (size_t i = 0; i < turns.size(); ++i)
            out += turns[i].first == "user" ? "[INST] " + folded(i) + " [/INST]" : " " + turns[i].second + eos;
        break;
    case Layout::DeepSeek:
        out += sys;
        for (const auto& t : turns)
            out += t.first == "user" ? dsCtl("User") + t.second : dsCtl("Assistant") + t.second + eos;
        out += dsCtl("Assistant");
        break;
    case Layout::DeepSeekCoder:
        if (!sys.empty()) out += sys + "\n\n";
        for (const auto& t : turns)
            out += t.first == "user" ? "User: " + t.second + "\n\n" : "Assistant: " + t.second + eos;
        out += "Assistant:";
        break;
    case Layout::Harmony: {
        auto turn = [&](const std::string& r, const std::string& c) { out += ctl("start") + r + ctl("message") + c + ctl("end"); };
        turn("system", f.defaultSystem);
        if (!systemOverride.empty()) turn("developer", "# Instructions\n\n" + systemOverride);
        for (const auto& t : turns) turn(t.first == "user" ? "user" : "assistant" + ctl("channel") + "final", t.second);
        out += ctl("start") + "assistant" + ctl("channel") + "final" + ctl("message");
        break;
    }
    case Layout::Raw:
        return {};
    }
    return out + f.generationSuffix;
}

// Streams reply text while holding back anything that may begin a stop marker.
class ReplyFilter {
public:
    explicit ReplyFilter(std::vector<std::string> stops = {}) : m_stops(std::move(stops)) {}
    bool active() const { return !m_stops.empty(); }
    bool ended() const { return m_ended; }

    std::string push(const std::string& piece) {
        if (m_stops.empty()) return piece;
        if (m_ended) return {};
        m_held += piece;
        if (!m_started) {
            const size_t first = m_held.find_first_not_of(" \t\r\n");
            if (first == std::string::npos) { m_held.clear(); return {}; }
            m_held.erase(0, first);
            m_started = true;
        }
        size_t cut = std::string::npos;
        for (const auto& s : m_stops) cut = (std::min)(cut, m_held.find(s));
        if (cut != std::string::npos) {
            m_ended = true;
            std::string out = m_held.substr(0, cut);
            m_held.clear();
            return out;
        }
        size_t keep = 0;
        for (const auto& s : m_stops)
            for (size_t n = (std::min)(s.size() - 1, m_held.size()); n > keep; --n)
                if (m_held.compare(m_held.size() - n, n, s, 0, n) == 0) { keep = n; break; }
        std::string out = m_held.substr(0, m_held.size() - keep);
        m_held.erase(0, out.size());
        return out;
    }
    std::string flush() {
        std::string out;
        if (!m_ended) out.swap(m_held);
        m_held.clear();
        return out;
    }

private:
    std::vector<std::string> m_stops;
    std::string m_held;
    bool m_started = false;
    bool m_ended = false;
};

}  // namespace rawrxd::chat
