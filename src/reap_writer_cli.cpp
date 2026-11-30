#include "deep2/GGUFLoader.hpp"
#include "deep2/ReapWriter.hpp"
#include "deep2/ReapMoETransformer.hpp"
#include "reap_gguf_independent_reader.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#if defined(_WIN32)
#include <windows.h>
#endif
namespace fs=std::filesystem;
static std::string readAll(const fs::path& p){std::ifstream f(p,std::ios::binary);return std::string((std::istreambuf_iterator<char>(f)),{});}
static bool writeAtomicText(const fs::path& path, const std::string& text) {
  std::error_code ec;
  fs::create_directories(path.parent_path(), ec);
  if (ec) return false;
  const fs::path tmp = path.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.flush();
    if (!out) return false;
  }
#if defined(_WIN32)
  return MoveFileExW(tmp.wstring().c_str(), path.wstring().c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
  fs::rename(tmp, path, ec);
  return !ec;
#endif
}
static bool independentHeaderCheck(const fs::path& path, std::string& error) {
  std::ifstream in(path, std::ios::binary);
  if (!in) { error = "independent reader open failed"; return false; }
  std::vector<uint8_t> bytes(64u << 20);
  in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  const size_t count = static_cast<size_t>(in.gcount());
  const auto parsed = reap_gguf::parse(bytes.data(), count);
  if (!parsed.ok) { error = parsed.error; return false; }
  if (!parsed.tensor_count || parsed.tensors.size() != parsed.tensor_count) {
    error = "independent reader tensor inventory mismatch"; return false;
  }
  return true;
}
int main(int argc,char**argv){
  if(argc < 4){std::cerr<<"usage: rawr-reap-writer <first-shard.gguf> <selection.json> <output-dir> [--physical-reap --retained-experts N --target-bytes N] [--modelfile <path>]\n";return 2;}
  const fs::path src=fs::absolute(argv[1]), mask=fs::absolute(argv[2]), out=fs::absolute(argv[3]);
  fs::path modelfile;
  bool physicalReap = false;
  uint32_t retainedExperts = 0;
  uint64_t targetBytes = 0;
  bool requantizeQ4KToQ2K = false;
  double maxQuantRelativeRmse = -1.0;
  for (int i = 4; i < argc; ++i) {
    if (std::string(argv[i]) == "--modelfile" && i + 1 < argc) modelfile = fs::absolute(argv[++i]);
    else if (std::string(argv[i]) == "--physical-reap") physicalReap = true;
    else if (std::string(argv[i]) == "--retained-experts" && i + 1 < argc) retainedExperts = static_cast<uint32_t>(std::stoul(argv[++i]));
    else if (std::string(argv[i]) == "--target-bytes" && i + 1 < argc) targetBytes = std::stoull(argv[++i]);
    else if (std::string(argv[i]) == "--q4k-to-q2k") requantizeQ4KToQ2K = true;
    else if (std::string(argv[i]) == "--max-quant-rmse" && i + 1 < argc) maxQuantRelativeRmse = std::stod(argv[++i]);
    else { std::cerr << "unknown argument: " << argv[i] << "\n"; return 2; }
  }
  if(!fs::exists(src)||!fs::exists(mask)){std::cerr<<"REAP_WRITER_INPUT_MISSING\n";return 4;}
  Deep2::GGUFLoader l; if(!l.load(src.string())){std::cerr<<"REAP_WRITER_SOURCE_INVALID: "<<l.error()<<"\n";return 4;}
  const std::string m=readAll(mask);
  if (physicalReap) {
    if (!retainedExperts) {
      std::cout<<"{\"status\":\"BLOCKED\",\"reason\":\"RETAINED_EXPERTS_REQUIRED\",\"output_written\":false}\n";
      return 4;
    }
    Deep2::ReapMoETransformRequest request;
    request.sourceFirstShard = src.string();
    request.outputDirectory = out.string();
    request.selectionManifest = mask.string();
    request.activeExperts = retainedExperts;
    request.targetSizeBytes = targetBytes;
    request.requantizeQ4KToQ2K = requantizeQ4KToQ2K;
    request.maxQuantRelativeRmse = maxQuantRelativeRmse;
    const auto transformed = Deep2::transformMoEGGUF(request);
    if (!transformed.success) {
      std::cout<<"{\"status\":\"FAIL\",\"mode\":\"PHYSICAL_REAP\",\"reason\":\""
               <<transformed.error<<"\",\"output_written\":false}\n";
      return 5;
    }
    std::string independentError;
    if (!independentHeaderCheck(transformed.outputFirstShard, independentError)) {
      std::cout<<"{\"status\":\"FAIL\",\"mode\":\"PHYSICAL_REAP\",\"reason\":\"INDEPENDENT_GGUF_READER_FAILED:\""
               <<independentError<<"\",\"output_written\":true}\n";
      return 8;
    }
    bool modelfileWritten = false;
    if (!modelfile.empty()) {
      const std::string body = "# Generated after verified physical REAP publication.\n"
        "# The GGUF was transformed by the native expert-selection writer.\n"
        "FROM ./" + fs::path(transformed.outputFirstShard).filename().string() + "\n";
      modelfileWritten = writeAtomicText(modelfile, body);
      if (!modelfileWritten) {
        std::cout<<"{\"status\":\"FAIL\",\"mode\":\"PHYSICAL_REAP\",\"reason\":\"MODELFILE_PUBLICATION_FAILED\",\"output_written\":true}\n";
        return 7;
      }
    }
    std::cout<<"{\"status\":\"PASS\",\"mode\":\"PHYSICAL_REAP\",\"output_written\":true,\"verified\":true,\"modelfile_written\":"
             <<(modelfileWritten?"true":"false")<<",\"source_bytes\":"<<transformed.sourceBytes
             <<",\"output_bytes\":"<<transformed.outputBytes<<",\"transformed_tensors\":"
             <<transformed.transformedTensors<<",\"output_shards\":"<<transformed.outputShardCount
             <<",\"output\":\""<<transformed.outputFirstShard<<"\"}\n";
    return 0;
  }
  // A writer must never infer a mask. Accept either a completed selection
  // manifest or a real replay calibration receipt with generated windows.
  const bool maskReady = m.find("\"complete\":true")!=std::string::npos &&
      m.find("mask_sha256") != std::string::npos && m.find("\"selected_bytes\"")!=std::string::npos;
  const bool calibrationReady = m.find("RAWRXD_REAP_CALIBRATION_001")!=std::string::npos &&
      m.find("\"generated\":1")!=std::string::npos;
  if(!maskReady && !calibrationReady){
    std::cout<<"{\"status\":\"BLOCKED\",\"reason\":\"INCOMPLETE_SELECTION_MANIFEST\",\"output_written\":false}\n";return 4;
  }
  // Lossless mode is deliberately separate from physical REAP mode above.
  // It never prunes or rewrites tensor payloads.
  // Calibration masks are accepted only as a completed, hashed manifest; the
  // mask cannot alter bytes until a separate parity-certified transformer exists.
  std::error_code ec;
  fs::create_directories(out, ec);
  if(ec){ std::cout<<"{\"status\":\"BLOCKED\",\"reason\":\"OUTPUT_DIRECTORY_FAILED\",\"output_written\":false}\n"; return 4; }
  const fs::path dst = out / (src.stem().string() + ".reap.gguf");
  Deep2::ReapWriter writer;
  const auto written = writer.writeRoundTrip(src.string(), dst.string(), true);
  if(!written.success){ std::cout<<"{\"status\":\"FAIL\",\"reason\":\""<<written.error<<"\",\"output_written\":false}\n"; return 5; }
  const auto verified = Deep2::ReapWriter::verifyRoundTrip(src.string(), dst.string());
  if(!verified.success){ std::cout<<"{\"status\":\"FAIL\",\"reason\":\"ROUND_TRIP_VERIFY_FAILED\",\"detail\":\""<<verified.error<<"\",\"output_written\":true}\n"; return 6; }
  bool modelfileWritten = false;
  if (!modelfile.empty()) {
    const std::string body = "# Generated after verified GGUF publication.\n"
      "# Lossless export; no compression or expert pruning is implied.\n"
      "FROM ./" + dst.filename().string() + "\n";
    modelfileWritten = writeAtomicText(modelfile, body);
    if (!modelfileWritten) {
      std::error_code cleanup; fs::remove(dst, cleanup);
      std::cout<<"{\"status\":\"FAIL\",\"reason\":\"MODELFILE_PUBLICATION_FAILED\",\"output_written\":false}\n";
      return 7;
    }
  }
  std::cout<<"{\"status\":\"PASS\",\"mode\":\"LOSSLESS_ROUND_TRIP\",\"source_shards_valid\":true,\"output_written\":true,\"verified\":true,\"modelfile_written\":"<<(modelfileWritten?"true":"false")<<",\"tensors\":"<<l.tensorCount()<<",\"bytes\":"<<written.bytesWritten<<",\"output\":\""<<dst.string()<<"\"}\n";
  return 0;
}
