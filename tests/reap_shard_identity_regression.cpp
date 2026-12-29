#include "deep2/ReapShardIdentity.hpp"
#include <cstdio>
#include <filesystem>
#include <vector>
#include <string>
int main() {
    namespace fs=std::filesystem;
    using Deep2::ReapState::ShardPaths;
    int bad=0;
    auto check=[&](bool v,const char* label){
        if(!v){std::fprintf(stderr,"FAIL %s\n",label);++bad;}
    };
    std::vector<fs::path> shards;
    check(ShardPaths("model.gguf",shards) && shards.size()==1 &&
          shards[0].filename()=="model.gguf","single shard unaffected");
    check(ShardPaths("pack-00001-of-00003.gguf",shards) && shards.size()==3,
          "three part archive expanded");
    check(shards.size()==3 && shards[1].filename()=="pack-00002-of-00003.gguf",
          "second shard index reconstructed");
    check(shards.size()==3 && shards[2].filename()=="pack-00003-of-00003.gguf",
          "final shard index reconstructed");
    check(ShardPaths(fs::path("d")/"pack-00001-of-00002.GGUF",shards) &&
          shards.size()==2 && shards[1].filename()=="pack-00002-of-00002.GGUF",
          "uppercase extension preserved on case sensitive filesystems");
    check(!ShardPaths("pack-00002-of-00003.gguf",shards),
          "nonfirst archive anchor rejected");
    check(shards.empty(),"failed archive discovery clears output");
    check(!ShardPaths("pack-00001-of-00000.gguf",shards),
          "zero shard count rejected");
    check(!ShardPaths("pack-00001-of-04097.gguf",shards),
          "oversized shard count rejected");
    check(!ShardPaths("pack-00001-of-0x003.gguf",shards),
          "nonnumeric shard count rejected");
    check(!ShardPaths("pack-00001-of-00003.ggml",shards),
          "unexpected extension rejected");
    std::printf("REAP_SHARD_IDENTITY_FAIL=%d\n",bad);
    return bad?1:0;
}
