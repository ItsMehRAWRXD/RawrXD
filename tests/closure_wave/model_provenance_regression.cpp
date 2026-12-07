// Metadata-only directory provenance determinism; not a content SHA seal.
#include "deep2/ModelProvenanceSeal.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <cstdio>
#include <string>
int main() {
    namespace fs = std::filesystem;
    using namespace rawr::model_provenance;
    int failures=0;
    auto check=[&](bool ok,const char* label) {
        if(!ok){std::fprintf(stderr,"FAIL %s\n",label);++failures;}
    };
    const auto root=fs::temp_directory_path() /
        ("rawrxd-provenance-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(root,ec);
    if (ec) return 2;
    auto a=root/"shardA.gguf";
    auto b=root/"shardB.gguf";
    auto write=[&](const fs::path& p,const std::string& s) {
        std::ofstream o(p,std::ios::binary); o.write(s.data(),static_cast<std::streamsize>(s.size()));
        return static_cast<bool>(o);
    };
    check(write(b,"12345")&&write(a,"67890"),"create shards");
    const auto baseline=identify_file_locator(root.string());
    const auto repeated=identify_file_locator(root.string());
    check(baseline.exists&&baseline.isDirectory&&baseline.fileBytes==10,
          "directory identified and aggregate byte count");
    check(baseline.locatorHash==repeated.locatorHash,
          "repeat discovery stable independent of filesystem enumeration");
    const auto oldStamp=fs::last_write_time(a,ec);
    check(!ec,"original shard timestamp");
    auto renamed=root/"shardC.gguf";
    fs::rename(a,renamed,ec);
    check(!ec,"rename shard without changing bytes");
    if (!ec) fs::last_write_time(renamed,oldStamp,ec);
    check(!ec,"restore identical shard timestamp");
    const auto changed=identify_file_locator(root.string());
    check(changed.exists&&changed.fileBytes==baseline.fileBytes &&
          changed.locatorHash!=baseline.locatorHash,
          "same aggregate sizes and timestamps cannot hide shard rename");
    check(!validate(begin((root/"absent.gguf").string())),
          "missing model source fails closed");
    const auto empty=root/"empty";
    fs::create_directory(empty,ec);
    auto emptyModel=begin(empty.string());
    check(!validate(emptyModel)&&emptyModel.why=="EMPTY_MODEL_SOURCE",
          "empty directory cannot certify model source");
    fs::remove_all(root,ec);
    check(!ec,"fixture cleanup");
    std::printf("MODEL_PROVENANCE_REGRESSION_FAIL=%d\n",failures);
    return failures?1:0;
}
