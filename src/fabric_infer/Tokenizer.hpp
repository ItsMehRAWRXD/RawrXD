#pragma once
// Byte-level BPE tokenizer for the deepseek-v3 and kimi-k2 pre-tokenizers.
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace fabric_infer {

class GgufModel;

class Tokenizer {
public:
    Tokenizer() = default;
    ~Tokenizer();
    Tokenizer(const Tokenizer&) = delete;
    Tokenizer& operator=(const Tokenizer&) = delete;
    // Uses the MASM tokenizer when the model was loaded natively.
    bool load(const GgufModel& model, std::string& error);
    std::vector<int32_t> encode(const std::string& text) const;
    std::string decode(int32_t id) const;
    bool isStop(int32_t id) const;
    int32_t bos() const { return bos_; }
    int32_t eos() const { return eos_; }
    size_t vocabSize() const { return native_ ? nativeVocab_ : tokens_.size(); }
    const std::string& pre() const { return pre_; }

private:
    void encodePlain(const std::string& text, std::vector<int32_t>& out) const;
    void bpe(const std::string& word, std::vector<int32_t>& out) const;

    std::vector<std::string> tokens_;
    std::vector<int32_t> types_;
    std::unordered_map<std::string, int32_t> ids_;
    std::unordered_map<std::string, int32_t> ranks_;
    std::vector<int32_t> special_;
    std::vector<int32_t> stops_;
    std::string byteToStr_[256];
    std::unordered_map<uint32_t, uint8_t> cpToByte_;
    std::string pre_;
    bool kimi_ = false;
    bool addBos_ = false;
    int32_t bos_ = -1, eos_ = -1;
    void* native_ = nullptr;
    size_t nativeVocab_ = 0;
};

}  // namespace fabric_infer
