#include "ModelShow.hpp"
#include "TensorROM.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace fs = std::filesystem;

namespace deep2 {

namespace {

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

std::string Lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string Trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

bool ReadWholeFile(const std::string& path, std::string& out, size_t maxBytes = 64u * 1024u * 1024u) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return false;
    f.seekg(0, std::ios::end);
    const std::streamoff size = f.tellg();
    if (size < 0 || static_cast<size_t>(size) > maxBytes) return false;
    f.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(size));
    if (size == 0) return true;
    return static_cast<bool>(f.read(out.data(), size));
}

uint64_t FileSizeOf(const std::string& path) {
    std::error_code ec;
    const auto n = fs::file_size(path, ec);
    return ec ? 0 : static_cast<uint64_t>(n);
}

// The Ollama blob store holds every blob under a name that begins with the
// digest, so a digest from a manifest is turned into a path here.
std::string BlobPathForDigest(const std::string& ollamaHome, const std::string& digest) {
    std::string hex = digest;
    const size_t colon = hex.find(':');
    if (colon != std::string::npos) hex = hex.substr(colon + 1);
    if (hex.empty()) return "";
    return (fs::path(ollamaHome) / "models" / "blobs" / ("sha256-" + hex)).string();
}

// The name of a model as Ollama writes it, split into a name and a tag.
void SplitNameAndTag(const std::string& full, std::string& name, std::string& tag) {
    const size_t colon = full.find(':');
    if (colon == std::string::npos) {
        name = full;
        tag = "latest";
    } else {
        name = full.substr(0, colon);
        tag = full.substr(colon + 1);
    }
}

// ---------------------------------------------------------------------------
// The ggml file type names.
//
// The file type is the whole model's quantization in one number, and it is
// what Ollama reports as the quantization level.
// ---------------------------------------------------------------------------

const char* FileTypeName(uint32_t t) {
    switch (t) {
        case 0:  return "F32";
        case 1:  return "F16";
        case 2:  return "Q4_0";
        case 3:  return "Q4_1";
        case 4:  return "Q4_1, some F16";
        case 7:  return "Q8_0";
        case 8:  return "Q5_0";
        case 9:  return "Q5_1";
        case 10: return "Q2_K";
        case 11: return "Q3_K_S";
        case 12: return "Q3_K_M";
        case 13: return "Q3_K_L";
        case 14: return "Q4_K_S";
        case 15: return "Q4_K_M";
        case 16: return "Q5_K_S";
        case 17: return "Q5_K_M";
        case 18: return "Q6_K";
        case 32: return "BF16";
        default: return "";
    }
}

const char* TensorTypeName(uint32_t t) {
    switch (t) {
        case 0:  return "F32";
        case 1:  return "F16";
        case 2:  return "Q4_0";
        case 3:  return "Q4_1";
        case 6:  return "Q5_0";
        case 7:  return "Q5_1";
        case 8:  return "Q8_0";
        case 9:  return "Q8_1";
        case 10: return "Q2_K";
        case 11: return "Q3_K";
        case 12: return "Q4_K";
        case 13: return "Q5_K";
        case 14: return "Q6_K";
        case 15: return "Q8_K";
        case 16: return "IQ2_XXS";
        case 17: return "IQ2_XS";
        case 18: return "Q2_K_S";
        case 19: return "IQ3_XS";
        case 20: return "IQ3_XXS";
        case 21: return "IQ1_S";
        case 22: return "IQ4_NL";
        case 23: return "IQ3_S";
        case 24: return "IQ2_S";
        case 25: return "IQ2_M";
        case 26: return "BF16";
        case 29: return "MXFP4";
        default: return "";
    }
}

// The block length of a quantized type, and its size in bytes. The value
// is the number of elements one block holds.
struct TypeLayout { uint32_t elements; uint32_t bytes; };
TypeLayout LayoutOfType(uint32_t t) {
    switch (t) {
        case 0:  return { 1, 4 };
        case 1:  return { 1, 2 };
        case 2:  return { 32, 18 };
        case 3:  return { 32, 20 };
        case 6:  return { 32, 22 };
        case 7:  return { 32, 24 };
        case 8:  return { 32, 34 };
        case 9:  return { 32, 36 };
        case 10: return { 256, 84 };
        case 11: return { 256, 110 };
        case 12: return { 256, 144 };
        case 13: return { 256, 176 };
        case 14: return { 256, 210 };
        case 15: return { 256, 292 };
        case 16: return { 256, 66 };
        case 17: return { 256, 74 };
        case 18: return { 256, 82 };
        case 19: return { 256, 98 };
        case 20: return { 256, 110 };
        case 21: return { 256, 50 };
        case 22: return { 32, 18 };
        case 23: return { 256, 110 };
        case 24: return { 256, 82 };
        case 25: return { 256, 56 };
        case 26: return { 1, 2 };
        case 29: return { 32, 17 };
        default: return { 0, 0 };
    }
}

uint64_t StorageBytesOf(uint64_t elements, uint32_t type) {
    const TypeLayout L = LayoutOfType(type);
    if (L.elements == 0) return 0;
    const uint64_t blocks = (elements + L.elements - 1) / L.elements;
    return blocks * L.bytes;
}

// ---------------------------------------------------------------------------
// The search paths
// ---------------------------------------------------------------------------

// The paths the resolver uses. They are set once and read from everywhere.
ModelShow::SearchPaths g_searchPaths;
bool g_searchPathsSet = false;

} // namespace

ModelShow::SearchPaths ModelShow::DefaultSearchPaths() {
    ModelShow::SearchPaths paths;
    if (const char* env = std::getenv("RAWRXD_MODELS_DIR")) {
        if (*env) paths.modelDirs.emplace_back(env);
    }
    paths.modelDirs.emplace_back("G:\\~dev\\rawrxd\\models");
    if (const char* env = std::getenv("OLLAMA_HOME")) {
        if (*env) paths.ollamaHome = env;
    } else {
        const char* user = std::getenv("USERPROFILE");
        if (user && *user) paths.ollamaHome = (fs::path(user) / ".ollama").string();
    }
    return paths;
}

void ModelShow::SetSearchPaths(const SearchPaths& paths) {
    g_searchPaths = paths;
    g_searchPathsSet = true;
}

const ModelShow::SearchPaths& ModelShow::GetSearchPaths() {
    if (!g_searchPathsSet) g_searchPaths = DefaultSearchPaths();
    return g_searchPaths;
}

namespace {

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

// The Ollama manifest for a name and tag, when there is one.
bool FindOllamaManifest(const std::string& name, const std::string& tag,
                        std::string& manifestPath, std::string& modelBlob,
                        std::string& paramsBlob, std::string& templateBlob,
                        std::string& configBlob, std::string& licenseBlob) {
    const ModelShow::SearchPaths& paths = ModelShow::GetSearchPaths();
    if (paths.ollamaHome.empty()) return false;

    const fs::path base = fs::path(paths.ollamaHome) / "models" / "manifests" /
                          "registry.ollama.ai" / "library" / name;
    std::error_code ec;
    if (!fs::is_directory(base, ec)) return false;

    // The tag as given, and "latest", are the two that mean anything.
    std::vector<std::string> tags{ tag };
    if (tag != "latest") tags.push_back("latest");

    for (const std::string& t : tags) {
        const fs::path candidate = base / t;
        if (!fs::is_regular_file(candidate, ec)) continue;

        std::string text;
        if (!ReadWholeFile(candidate.string(), text)) continue;
        tinyjson::Value manifest;
        std::string error;
        if (!tinyjson::parse(text, manifest, error) || !manifest.isObject()) continue;

        manifestPath = candidate.string();

        // The config blob carries the family's details.
        if (const tinyjson::Value* cfg = manifest.find("config")) {
            if (const tinyjson::Value* d = cfg->find("digest")) {
                configBlob = BlobPathForDigest(paths.ollamaHome, d->asString());
            }
        }
        // The layers carry the weights, the template, the parameters and the
        // licences.
        const tinyjson::Value* layers = manifest.find("layers");
        if (layers && layers->isArray()) {
            for (const auto& layer : layers->elements()) {
                if (!layer.isObject()) continue;
                const std::string media = layer.findString("mediaType");
                const tinyjson::Value* digest = layer.find("digest");
                const std::string blob =
                    digest ? BlobPathForDigest(paths.ollamaHome, digest->asString()) : "";
                if (media == "application/vnd.ollama.image.model") {
                    modelBlob = blob;
                } else if (media == "application/vnd.ollama.image.params") {
                    paramsBlob = blob;
                } else if (media == "application/vnd.ollama.image.template") {
                    templateBlob = blob;
                } else if (media == "application/vnd.ollama.image.license" && licenseBlob.empty()) {
                    licenseBlob = blob;
                }
            }
        }
        return !modelBlob.empty();
    }
    return false;
}

// The registry the IDE keeps, which maps a name to a path.
bool FindInRegistry(const std::string& name, std::string& modelPath,
                    std::string& displayName, std::string& quantization,
                    uint64_t parameterCount, uint64_t contextWindow) {
    const ModelShow::SearchPaths& paths = ModelShow::GetSearchPaths();
    const std::string wanted = Lower(name);
    for (const std::string& dir : paths.modelDirs) {
        const fs::path registry = fs::path(dir) / "registry.json";
        std::error_code ec;
        if (!fs::is_regular_file(registry, ec)) continue;
        std::string text;
        if (!ReadWholeFile(registry.string(), text, 16u * 1024u * 1024u)) continue;
        tinyjson::Value doc;
        std::string error;
        if (!tinyjson::parse(text, doc, error) || !doc.isObject()) continue;
        const tinyjson::Value* models = doc.find("models");
        if (!models || !models->isArray()) continue;
        for (const auto& m : models->elements()) {
            if (!m.isObject()) continue;
            const std::string id = Lower(m.findString("id"));
            const std::string title = Lower(m.findString("name"));
            if (id != wanted && title != wanted) continue;
            std::string path = m.findString("path");
            if (path.empty()) continue;
            const fs::path full = fs::path(dir) / path;
            if (!fs::is_regular_file(full, ec)) {
                const fs::path direct(path);
                if (!fs::is_regular_file(direct, ec)) continue;
                modelPath = direct.string();
            } else {
                modelPath = full.string();
            }
            displayName = m.findString("name");
            quantization = m.findString("quantization");
            if (const tinyjson::Value* pc = m.find("parameter_count")) parameterCount = pc->asUInt();
            if (const tinyjson::Value* cw = m.find("context_window")) contextWindow = cw->asUInt();
            return true;
        }
    }
    return false;
}

// A file in one of the model directories whose name matches.
bool FindByFileName(const std::string& name, std::string& modelPath, std::string& displayName) {
    const ModelShow::SearchPaths& paths = ModelShow::GetSearchPaths();
    const std::string wanted = Lower(name);
    std::error_code ec;
    for (const std::string& dir : paths.modelDirs) {
        if (!fs::is_directory(dir, ec)) continue;
        for (const auto& entry : fs::directory_iterator(dir, ec)) {
            if (ec) break;
            if (!entry.is_regular_file()) continue;
            const std::string ext = Lower(entry.path().extension().string());
            if (ext != ".gguf" && ext != ".rom") continue;
            const std::string stem = Lower(entry.path().stem().string());
            if (stem == wanted) {
                modelPath = entry.path().string();
                displayName = entry.path().stem().string();
                return true;
            }
        }
    }
    // A prefix match, for a name that carries a tag the file does not.
    for (const std::string& dir : paths.modelDirs) {
        if (!fs::is_directory(dir, ec)) continue;
        for (const auto& entry : fs::directory_iterator(dir, ec)) {
            if (ec) break;
            if (!entry.is_regular_file()) continue;
            const std::string ext = Lower(entry.path().extension().string());
            if (ext != ".gguf" && ext != ".rom") continue;
            const std::string stem = Lower(entry.path().stem().string());
            if (stem.rfind(wanted, 0) == 0) {
                modelPath = entry.path().string();
                displayName = entry.path().stem().string();
                return true;
            }
        }
    }
    return false;
}

} // namespace

// ---------------------------------------------------------------------------
// Resolve
// ---------------------------------------------------------------------------

ModelShow::Resolved ModelShow::Resolve(const std::string& nameOrPath) {
    Resolved out;
    out.requested = nameOrPath;
    const std::string requested = Trim(nameOrPath);
    if (requested.empty()) {
        out.reason = "no model was named";
        return out;
    }

    std::error_code ec;

    // A path that names a file is taken at its word.
    if (fs::is_regular_file(requested, ec)) {
        out.found = true;
        out.name = fs::path(requested).stem().string();
        out.path = requested;
        out.source = "file";
        return out;
    }

    // A directory that holds a manifest is not a model.
    if (fs::is_directory(requested, ec)) {
        out.reason = "that is a directory, not a model";
        return out;
    }

    // The Ollama manifest store.
    std::string name, tag;
    SplitNameAndTag(requested, name, tag);
    {
        std::string manifestPath, modelBlob, paramsBlob, templateBlob, configBlob, licenseBlob;
        if (FindOllamaManifest(name, tag, manifestPath, modelBlob, paramsBlob, templateBlob,
                               configBlob, licenseBlob)) {
            out.found = true;
            out.name = requested;
            out.path = modelBlob;
            out.manifestPath = manifestPath;
            out.source = "ollama-manifest";
            return out;
        }
    }

    // The registry the IDE keeps.
    {
        std::string path, display, quantization;
        uint64_t parameterCount = 0, contextWindow = 0;
        if (FindInRegistry(requested, path, display, quantization, parameterCount, contextWindow)) {
            out.found = true;
            out.name = display.empty() ? requested : display;
            out.path = path;
            out.source = "registry";
            return out;
        }
    }

    // A file whose name matches.
    {
        std::string path, display;
        if (FindByFileName(requested, path, display)) {
            out.found = true;
            out.name = display.empty() ? requested : display;
            out.path = path;
            out.source = "file";
            return out;
        }
    }

    out.reason = "no model named '" + requested + "' was found";
    return out;
}

// ---------------------------------------------------------------------------
// Describe
// ---------------------------------------------------------------------------

std::string ModelShow::FormatParameterSize(uint64_t parameters) {
    // Ollama writes the count with one decimal below ten billion and no
    // decimal above it.
    char buf[32];
    if (parameters >= 1000000000ull) {
        const double billions = static_cast<double>(parameters) / 1e9;
        if (billions >= 100.0) {
            std::snprintf(buf, sizeof(buf), "%.0fB", billions);
        } else {
            std::snprintf(buf, sizeof(buf), "%.1fB", billions);
        }
    } else if (parameters >= 1000000ull) {
        std::snprintf(buf, sizeof(buf), "%.0fM", static_cast<double>(parameters) / 1e6);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu",
                      static_cast<unsigned long long>(parameters));
    }
    return buf;
}

std::string ModelShow::QuantizationName(uint32_t ggmlFileType) {
    const char* name = FileTypeName(ggmlFileType);
    return name ? name : "";
}

std::string ModelShow::QuantizationNameForType(uint32_t ggmlType) {
    const char* name = TensorTypeName(ggmlType);
    return name ? name : "";
}

ModelShowResult ModelShow::Describe(const Resolved& resolved) {
    ModelShowResult r;
    r.name = resolved.name.empty() ? resolved.requested : resolved.name;
    r.modelPath = resolved.path;
    r.source = resolved.source;

    if (!resolved.found) {
        r.metadataValid = false;
        return r;
    }

    // The metadata comes from the file's own header. The weight payload is
    // not read: the index is the header, the key-value directory and the
    // tensor directory, and that is everything the description needs.
    //
    // The index announces itself while it reads, which is what a person
    // watching a load wants. Here the answer is the document, so the
    // announcement is turned off and the output is only the answer.
    TensorROM::setAnnouncements(false);
    TensorROM rom;
    if (!rom.addShard(resolved.path)) {
        TensorROM::setAnnouncements(true);
        r.metadataValid = false;
        return r;
    }
    rom.finalizeIndex();
    TensorROM::setAnnouncements(true);

    const ModelGeometry& g = rom.geometry();
    r.architecture = g.arch == ModelArch::Unknown ? "" : "unknown";
    if (const std::string* arch = rom.findKv("general.architecture")) {
        r.architecture = *arch;
    }
    r.family = r.architecture;
    r.families.push_back(r.architecture);
    r.format = "gguf";

    r.embeddingLength = g.hiddenDim;
    r.layerCount = g.numLayers;
    r.attentionHeads = g.numHeads;
    r.kvHeads = g.numKVHeads ? g.numKVHeads : g.numHeads;
    r.contextLength = g.maxSeqLen;

    // How many query heads share one key/value head.
    if (r.attentionHeads && r.kvHeads && r.attentionHeads >= r.kvHeads &&
        (r.attentionHeads % r.kvHeads) == 0) {
        r.gqaRatio = static_cast<uint32_t>(r.attentionHeads / r.kvHeads);
    }

    // The tensor inventory: the count, the parameters they hold, and the
    // bytes they occupy.
    uint64_t parameters = 0;
    uint64_t storageBytes = 0;
    uint64_t tensorCount = 0;
    std::map<uint32_t, uint64_t> typeHistogram;
    for (const auto& shard : rom.shards()) {
        for (const auto& t : shard.tensors) {
            ++tensorCount;
            uint64_t values = 1;
            for (uint64_t d : t.dims) values *= d;
            parameters += values;
            storageBytes += StorageBytesOf(values, static_cast<uint32_t>(t.type));
            ++typeHistogram[static_cast<uint32_t>(t.type)];
        }
    }
    r.tensorCount = tensorCount;
    r.parameterCount = parameters;
    r.quantizedBytes = storageBytes;
    r.modelBytes = storageBytes;
    r.shardCount = rom.shardCount();
    r.fileBytes = FileSizeOf(resolved.path);

    // The quantization: the file states it as a single number, and that is
    // what Ollama reports. A file that does not state one is described by
    // the type most of its tensors have.
    if (const std::string* fileType = rom.findKv("general.file_type")) {
        r.quantization = QuantizationName(static_cast<uint32_t>(std::strtoul(fileType->c_str(), nullptr, 10)));
    }
    if (r.quantization.empty() && !typeHistogram.empty()) {
        uint32_t bestType = 0;
        uint64_t bestCount = 0;
        for (const auto& [type, count] : typeHistogram) {
            if (count > bestCount) { bestCount = count; bestType = type; }
        }
        r.quantization = QuantizationNameForType(bestType);
    }
    r.parameterSize = FormatParameterSize(parameters);

    // The chat template, when the file carries one.
    if (const std::string* tpl = rom.findKv("tokenizer.chat_template")) {
        r.chatTemplate = *tpl;
    }

    // The manifest parts, when the model came from one.
    if (!resolved.manifestPath.empty()) {
        std::string manifestText;
        tinyjson::Value manifest;
        std::string error;
        if (ReadWholeFile(resolved.manifestPath, manifestText) &&
            tinyjson::parse(manifestText, manifest, error) && manifest.isObject()) {
            const ModelShow::SearchPaths& paths = GetSearchPaths();

            auto blobFor = [&](const char* mediaType) -> std::string {
                const tinyjson::Value* layers = manifest.find("layers");
                if (!layers || !layers->isArray()) return "";
                for (const auto& layer : layers->elements()) {
                    if (!layer.isObject()) continue;
                    if (layer.findString("mediaType") != mediaType) continue;
                    const tinyjson::Value* digest = layer.find("digest");
                    if (!digest) return "";
                    return BlobPathForDigest(paths.ollamaHome, digest->asString());
                }
                return "";
            };

            // The parameters block, and the stop sequences in it.
            const std::string paramsPath = blobFor("application/vnd.ollama.image.params");
            if (!paramsPath.empty()) {
                std::string paramsText;
                if (ReadWholeFile(paramsPath, paramsText, 4u * 1024u * 1024u)) {
                    tinyjson::Value params;
                    if (tinyjson::parse(paramsText, params, error) && params.isObject()) {
                        const tinyjson::Value* stop = params.find("stop");
                        if (stop && stop->isArray()) {
                            for (const auto& s : stop->elements()) {
                                if (s.isString()) r.stopSequences.push_back(s.asString());
                            }
                        }
                        // The whole block, as text, for the parameters view.
                        r.parameters = paramsText;
                    }
                }
            }

            // The template from the manifest, when the file has none.
            const std::string templatePath = blobFor("application/vnd.ollama.image.template");
            if (r.chatTemplate.empty() && !templatePath.empty()) {
                std::string templateText;
                if (ReadWholeFile(templatePath, templateText, 8u * 1024u * 1024u)) {
                    r.chatTemplate = templateText;
                }
            }

            // The licence.
            const std::string licensePath = blobFor("application/vnd.ollama.image.license");
            if (!licensePath.empty()) {
                std::string licenseText;
                if (ReadWholeFile(licensePath, licenseText, 8u * 1024u * 1024u)) {
                    r.license = Trim(licenseText);
                }
            }

            // The config blob: the family, the model type and the system
            // prompt, when the manifest states one.
            const std::string configPath = blobFor("application/vnd.docker.container.image.v1+json");
            if (!configPath.empty()) {
                std::string configText;
                if (ReadWholeFile(configPath, configText, 4u * 1024u * 1024u)) {
                    tinyjson::Value config;
                    if (tinyjson::parse(configText, config, error) && config.isObject()) {
                        const std::string family = config.findString("model_family");
                        if (!family.empty()) {
                            r.family = family;
                            r.families.clear();
                            const tinyjson::Value* families = config.find("model_families");
                            if (families && families->isArray()) {
                                for (const auto& f : families->elements()) {
                                    if (f.isString()) r.families.push_back(f.asString());
                                }
                            }
                            if (r.families.empty()) r.families.push_back(family);
                        }
                        const std::string system = config.findString("system");
                        if (!system.empty()) r.systemPrompt = system;
                        const std::string fileType = config.findString("file_type");
                        if (r.quantization.empty() && !fileType.empty()) {
                            r.quantization = fileType;
                        }
                    }
                }
            }

            // The Modelfile, assembled from the parts. Ollama writes a
            // Modelfile that can be fed back to it, and the parts are the
            // ones the manifest already holds.
            std::string modelfile;
            modelfile += "# Modelfile generated by \"rawr show\"\n";
            modelfile += "# To build a new Modelfile based on this, replace FROM with:\n";
            modelfile += "# ";
            modelfile += r.architecture;
            modelfile += "\n\nFROM ";
            modelfile += resolved.path;
            modelfile += "\n";
            for (const std::string& stop : r.stopSequences) {
                modelfile += "\nPARAMETER stop ";
                modelfile += tinyjson::escapeString(stop);
            }
            if (!r.systemPrompt.empty()) {
                modelfile += "\n\nSYSTEM \"\"\"";
                modelfile += r.systemPrompt;
                modelfile += "\"\"\"";
            }
            if (!r.chatTemplate.empty()) {
                modelfile += "\n\nTEMPLATE \"\"\"";
                modelfile += r.chatTemplate;
                modelfile += "\"\"\"";
            }
            modelfile += "\n";
            r.modelfile = modelfile;
        }
    }

    // The admission estimate.
    //
    // The weights are the bytes they occupy, and the key/value cache is
    // what the stated context costs at the model's own head geometry.
    // Both are exact.
    //
    // The working memory is an estimate, and it is broken into the parts it
    // is made of, because the parts are what decide whether a model fits
    // and a single number cannot say that.
    //
    //  - the persistent state is what lives for the whole pass rather than
    //    for one layer. A dense transformer keeps none of it, and a model
    //    with a state keeps it per layer.
    //
    //  - the activations are the largest live set of a single layer: the
    //    feed-forward intermediate, which is the widest tensor the layer
    //    produces, together with the residual stream and the projections
    //    that are live alongside it.
    //
    //  - the staging buffers are the resident scratch the engine keeps
    //    next to the weights: the input vector and the output vector of a
    //    device part.
    //
    //  - the allocation overhead is what a device allocator adds on top of
    //    the bytes it is asked for, because every allocation is rounded up
    //    to a granularity and the buffers are not all the same size.
    r.weightVramBytes = r.quantizedBytes;
    if (r.embeddingLength && r.layerCount && r.kvHeads && r.attentionHeads) {
        const uint64_t headDim = r.embeddingLength / r.attentionHeads;
        const uint64_t bytesPerToken =
            2ull * r.layerCount * r.kvHeads * headDim * 2ull;  // K and V, f16
        r.kvCacheBytes = bytesPerToken * (r.contextLength ? r.contextLength : 0);
    }
    {
        const uint64_t hidden = r.embeddingLength;
        const uint64_t intermediate = g.intermediateDim;
        // The feed-forward intermediate is the widest thing a layer makes.
        uint64_t activations = intermediate;
        // The residual stream, the normalised input, and the three
        // projections that are live at the same time.
        activations += hidden * 5ull;
        r.activationBytes = activations * sizeof(float);
        // The input and output vectors of a device part.
        r.stagingBytes = (hidden + (r.layerCount ? hidden : hidden)) * sizeof(float) * 2ull;
        // A state that lives for the whole pass is charged per layer.
        r.persistentScratchBytes = 0;
    }
    {
        // The allocator rounds every allocation up, and the buffers are
        // not all the same size, so a fraction of the whole is added. The
        // fraction is an allowance and not a measurement.
        const uint64_t before = r.weightVramBytes + r.kvCacheBytes +
                                r.activationBytes + r.stagingBytes +
                                r.persistentScratchBytes;
        r.allocationOverheadBytes = before / 32ull;  // about three percent
    }
    r.estimatedVramBytes = r.weightVramBytes + r.kvCacheBytes +
                           r.persistentScratchBytes + r.activationBytes +
                           r.stagingBytes + r.allocationOverheadBytes;

    r.metadataValid = true;
    return r;
}

ModelShowResult ModelShow::DescribeByName(const std::string& nameOrPath) {
    const Resolved resolved = Resolve(nameOrPath);
    ModelShowResult r = Describe(resolved);
    if (!resolved.found) {
        r.metadataValid = false;
    }
    return r;
}

// ---------------------------------------------------------------------------
// The Ollama-compatible body
// ---------------------------------------------------------------------------

tinyjson::Value ModelShow::ToOllamaJson(const ModelShowResult& r) {
    tinyjson::Value root = tinyjson::Value::makeObject();

    // A field the files do not carry is an empty string, which is what
    // Ollama sends for a field it has no value for. It is not filled in.
    root.set("license", tinyjson::Value::makeString(r.license));
    root.set("modelfile", tinyjson::Value::makeString(r.modelfile));
    root.set("parameters", tinyjson::Value::makeString(r.parameters));
    root.set("template", tinyjson::Value::makeString(r.chatTemplate));

    tinyjson::Value details = tinyjson::Value::makeObject();
    details.set("parent_model", tinyjson::Value::makeString(""));
    details.set("format", tinyjson::Value::makeString(r.format.empty() ? "gguf" : r.format));
    details.set("family", tinyjson::Value::makeString(r.family));
    tinyjson::Value families = tinyjson::Value::makeArray();
    for (const std::string& f : r.families) families.push(tinyjson::Value::makeString(f));
    details.set("families", std::move(families));
    details.set("parameter_size", tinyjson::Value::makeString(r.parameterSize));
    details.set("quantization_level", tinyjson::Value::makeString(r.quantization));
    root.set("details", std::move(details));

    // The model's own metadata, as the file states it.
    tinyjson::Value info = tinyjson::Value::makeObject();
    info.set("general.architecture", tinyjson::Value::makeString(r.architecture));
    info.set("general.parameter_count", tinyjson::Value::makeUInt(r.parameterCount));
    info.set("general.file_type", tinyjson::Value::makeString(r.quantization));
    if (r.embeddingLength) {
        info.set("general.embedding_length", tinyjson::Value::makeUInt(r.embeddingLength));
    }
    if (r.layerCount) {
        info.set("general.block_count", tinyjson::Value::makeUInt(r.layerCount));
    }
    if (r.attentionHeads) {
        info.set("general.attention.head_count", tinyjson::Value::makeUInt(r.attentionHeads));
    }
    if (r.kvHeads) {
        info.set("general.attention.head_count_kv", tinyjson::Value::makeUInt(r.kvHeads));
    }
    if (r.gqaRatio > 1) {
        // The shape of the attention, which the two head counts do not
        // state on their own.
        info.set("general.attention.head_count_ratio", tinyjson::Value::makeUInt(r.gqaRatio));
    }
    if (r.contextLength) {
        info.set("general.context_length", tinyjson::Value::makeUInt(r.contextLength));
    }
    root.set("model_info", std::move(info));

    root.set("tensor_count", tinyjson::Value::makeUInt(r.tensorCount));
    root.set("model_bytes", tinyjson::Value::makeUInt(r.modelBytes));
    root.set("file_bytes", tinyjson::Value::makeUInt(r.fileBytes));
    root.set("shard_count", tinyjson::Value::makeUInt(r.shardCount));
    root.set("model_path", tinyjson::Value::makeString(r.modelPath));
    root.set("source", tinyjson::Value::makeString(r.source));
    root.set("gpu_admitted", tinyjson::Value::makeBool(r.gpuAdmitted));

    return root;
}

std::string ModelShow::ToOllamaJsonText(const ModelShowResult& r) {
    return ToOllamaJson(r).dump();
}

// ---------------------------------------------------------------------------
// The command line layout
// ---------------------------------------------------------------------------

namespace {

std::string HumanBytes(uint64_t bytes) {
    char buf[64];
    if (bytes >= 1024ull * 1024ull * 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.2f GiB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    } else if (bytes >= 1024ull * 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.2f MiB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else if (bytes >= 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.2f KiB", static_cast<double>(bytes) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu bytes", static_cast<unsigned long long>(bytes));
    }
    return buf;
}

// A field that is not there is reported as not there.
std::string OrUnavailable(const std::string& value) {
    return value.empty() ? std::string("(not available)") : value;
}

} // namespace

std::string ModelShow::ToCliText(const ModelShowResult& r, const CliOptions& options) {
    std::ostringstream out;

    // The budget the fit is judged against, if one was given.
    uint64_t budget = r.vramBudgetBytes;
    if (options.vramBudgetBytes) budget = options.vramBudgetBytes;
    const bool fit = budget ? (r.estimatedVramBytes <= budget) : r.fitInVram;

    if (options.json) {
        out << ToOllamaJsonText(r) << "\n";
        return out.str();
    }

    // The single-view flags print one thing and nothing else, which is what
    // Ollama does: the flag replaces the whole layout.
    if (options.modelfile) {
        out << (r.modelfile.empty() ? std::string("(no modelfile is available for this model)\n")
                                     : r.modelfile);
        return out.str();
    }
    if (options.templateOnly) {
        out << (r.chatTemplate.empty() ? std::string("(no chat template is available for this model)\n")
                                       : r.chatTemplate);
        return out.str();
    }
    if (options.system) {
        out << (r.systemPrompt.empty() ? std::string("(no system prompt is available for this model)\n")
                                       : r.systemPrompt);
        return out.str();
    }
    if (options.parameters) {
        if (r.parameters.empty()) {
            out << "(no runtime parameters are available for this model)\n";
        } else {
            out << r.parameters << "\n";
        }
        if (!r.stopSequences.empty()) {
            out << "\n  Parameters\n";
            for (const std::string& stop : r.stopSequences) {
                out << "   \tstop    \"" << stop << "\"\n";
            }
        }
        return out.str();
    }

    // The structural block.
    out << "  Model\n";
    out << "  \tarchitecture      " << OrUnavailable(r.architecture) << "\n";
    out << "  \tparameters        " << OrUnavailable(r.parameterSize) << "\n";
    out << "  \tcontext length    " << (r.contextLength ? std::to_string(r.contextLength)
                                                        : std::string("(not available)")) << "\n";
    out << "  \tembedding length  " << (r.embeddingLength ? std::to_string(r.embeddingLength)
                                                            : std::string("(not available)")) << "\n";
    out << "  \theads             " << (r.attentionHeads ? std::to_string(r.attentionHeads)
                                                         : std::string("(not available)"))
        << (r.kvHeads && r.kvHeads != r.attentionHeads
                ? " (kv " + std::to_string(r.kvHeads) + ")" : "") << "\n";
    if (r.gqaRatio > 1) {
        out << "  \tgqa ratio         " << r.gqaRatio << " query heads per key/value head\n";
    }
    out << "  \tlayers            " << (r.layerCount ? std::to_string(r.layerCount)
                                                     : std::string("(not available)")) << "\n";
    out << "  \tquantization      " << OrUnavailable(r.quantization) << "\n";
    out << "  \ttensors           " << r.tensorCount << "\n";
    out << "  \tsize              " << HumanBytes(r.fileBytes) << "\n";

    if (!r.stopSequences.empty()) {
        out << "\n  Parameters\n";
        for (const std::string& stop : r.stopSequences) {
            out << "   \tstop    \"" << stop << "\"\n";
        }
    }
    if (!r.systemPrompt.empty()) {
        out << "\n  System\n";
        out << "  \t" << r.systemPrompt << "\n";
    }

    // The Deep2 extras.
    if (options.maxContext) {
        out << "\n  Context\n";
        out << "  \tmaximum           " << (r.contextLength ? std::to_string(r.contextLength)
                                                              : std::string("(not available)")) << "\n";
    }
    if (options.fit || options.gpuResidency) {
        out << "\n  Admission estimate\n";
        out << "  \tweights             " << HumanBytes(r.weightVramBytes) << "\n";
        out << "  \tkey/value cache     " << HumanBytes(r.kvCacheBytes) << "\n";
        out << "  \tpersistent state    " << HumanBytes(r.persistentScratchBytes) << "\n";
        out << "  \tactivations         " << HumanBytes(r.activationBytes) << "\n";
        out << "  \tstaging             " << HumanBytes(r.stagingBytes) << "\n";
        out << "  \tallocator overhead  " << HumanBytes(r.allocationOverheadBytes) << "\n";
        out << "  \ttotal needed        " << HumanBytes(r.estimatedVramBytes) << "\n";
        if (budget) {
            out << "  \tbudget              " << HumanBytes(budget) << "\n";
            out << "  \tfits                " << (fit ? "YES" : "NO") << "\n";
        }
        out << "\n  The weights and the cache are the model's own sizes. The\n";
        out << "  working memory is an estimate of one layer's live set and of\n";
        out << "  what the device allocator adds on top of it.\n";
    }
    if (options.shards) {
        out << "\n  Shards\n";
        out << "  \tcount              " << r.shardCount << "\n";
    }
    if (!r.modelPath.empty()) {
        out << "\n  File\n";
        out << "  \t" << r.modelPath << "\n";
        if (!r.source.empty()) {
            out << "  \tresolved from      " << r.source << "\n";
        }
    }
    return out.str();
}

} // namespace deep2
