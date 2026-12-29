// reap_moe_fixture_gen.cpp — REAP P0-01B step 1: deterministic 8-expert
// DeepSeek-style stacked-MoE GGUF fixture + selection.json (retain 4: 0,2,5,7).
// F32 data (lossless physical path; no quantization needed). Expert axis = last
// GGUF dim (ne[n_dims-1]) per DeepSeek stacked layout. CPU-only, no deps.
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>

static void u32(std::vector<uint8_t>& b, uint32_t v){ auto* q=(uint8_t*)&v; b.insert(b.end(),q,q+4); }
static void u64(std::vector<uint8_t>& b, uint64_t v){ auto* q=(uint8_t*)&v; b.insert(b.end(),q,q+8); }
static void str(std::vector<uint8_t>& b, const std::string& s){ u64(b,s.size()); b.insert(b.end(),s.begin(),s.end()); }
static void f32(std::vector<uint8_t>& b, float f){ auto* q=(uint8_t*)&f; b.insert(b.end(),q,q+4); }

struct TInfo { std::string name; std::vector<uint64_t> dims; uint32_t type; std::vector<uint8_t> data; };

int main(int argc, char** argv){
  const std::string outDir = argc>1 ? argv[1] : "E:\\RawrXD-Evidence\\reap_fixture";
  std::filesystem::create_directories(outDir);
  const uint32_t E=8, R=4, C=4, VOCAB=16, H=4;
  std::vector<TInfo> tensors;
  auto addF32=[&](const std::string& n, std::vector<uint64_t> dims, uint32_t seed){
    TInfo t; t.name=n; t.dims=dims; t.type=0; // F32
    uint64_t cnt=1; for(auto d:dims) cnt*=d;
    for(uint64_t i=0;i<cnt;++i){ float v=(float)((int32_t)(seed*131+i*17)%97 - 48)/8.0f; f32(t.data,v); }
    tensors.push_back(std::move(t));
  };
  // One routed layer (layer 0): stacked expert tensors [C,R,E] (expert axis last).
  addF32("blk.0.ffn_gate_exps.weight",{C,R,E},1);
  addF32("blk.0.ffn_up_exps.weight",{C,R,E},2);
  addF32("blk.0.ffn_down_exps.weight",{C,R,E},3);
  // Shared + attention + norms.
  addF32("blk.0.ffn_gate.weight",{C,R},4);
  addF32("blk.0.ffn_up.weight",{C,R},5);
  addF32("blk.0.ffn_down.weight",{C,R},6);
  addF32("blk.0.attn_q.weight",{C,H},7);
  addF32("blk.0.attn_k.weight",{C,H},8);
  addF32("blk.0.attn_v.weight",{C,H},9);
  addF32("blk.0.attn_output.weight",{H,C},10);
  addF32("blk.0.attn_norm.weight",{H},11);
  addF32("blk.0.ffn_norm.weight",{H},12);
  addF32("token_embd.weight",{H,VOCAB},13);
  addF32("output.weight",{H,VOCAB},14);
  addF32("norm.weight",{H},15);

  // Serialize GGUF.
  std::vector<uint8_t> b;
  b.insert(b.end(),{'G','G','U','F'}); u32(b,3);
  u64(b,tensors.size()); u64(b,3); // 3 metadata pairs
  // metadata: general.architecture = "deepseek2"
  str(b,"general.architecture"); u32(b,8); str(b,"deepseek2");
  // deepseek2.expert_count = 8 (u32)
  str(b,"deepseek2.expert_count"); u32(b,4); u32(b,E);
  // deepseek2.expert_used_count = 2 (u32)
  str(b,"deepseek2.expert_used_count"); u32(b,4); u32(b,2);
  // tensor directory
  uint64_t offset=0; const uint32_t ALIGN=32;
  for(auto& t:tensors){
    str(b,t.name); u32(b,(uint32_t)t.dims.size());
    for(auto d:t.dims) u64(b,d);
    u32(b,t.type); u64(b,offset);
    uint64_t bytes=0; { uint64_t cnt=1; for(auto d:t.dims) cnt*=d; bytes=cnt*4; }
    offset += bytes; offset = (offset + (ALIGN-1)) & ~(uint64_t)(ALIGN-1);
  }
  // pad to alignment
  while(b.size() % ALIGN) b.push_back(0);
  for(auto& t:tensors){
    b.insert(b.end(),t.data.begin(),t.data.end());
    while(b.size() % ALIGN) b.push_back(0);  // honor per-tensor alignment (matches offsets)
  }

  const std::string gguf = outDir + "\\fixture.gguf";
  { std::ofstream o(gguf,std::ios::binary|std::ios::trunc); o.write((const char*)b.data(),(std::streamsize)b.size()); }
  // selection.json
  const std::string sel = outDir + "\\selection.json";
  { std::ofstream o(sel,std::ios::binary|std::ios::trunc);
    o << "{\n  \"schema\": \"RAWRXD_REAP_EXPERT_SELECTION_001\",\n"
         "  \"rewrite_authorized\": true,\n  \"reference_parity_pass\": true,\n"
         "  \"layers\": [ { \"layer\": 0, \"selected\": [ "
         "{\"expert\":0},{\"expert\":2},{\"expert\":5},{\"expert\":7} ] } ]\n}\n"; }
  std::printf("FIXTURE gguf=%s bytes=%zu tensors=%zu\n", gguf.c_str(), b.size(), tensors.size());
  std::printf("SELECTION %s\n", sel.c_str());
  return 0;
}