#pragma once
#include "genesis_composition.h"
#include <map>
#include <optional>
#include <vector>
#include <utility>
namespace genesis::factor {
using B=std::vector<uint8_t>;
// Supervised factorization baseline, not natural-language understanding.
// Data requires uniform background and explicit color/motion labels.
struct Factor {
 std::map<int,uint32_t> colors; std::map<int,B> masks;
 uint32_t bg=0; size_t n=0;
 static uint32_t pixel(const B& b,size_t p){return uint32_t(b[p*3])|(uint32_t(b[p*3+1])<<8)|(uint32_t(b[p*3+2])<<16);}
 bool learn(int c,int s,const B& b){
  if(b.empty()||b.size()%3||b.size()>3*65536)return false;
  size_t count=b.size()/3; auto background=pixel(b,0); if(n&&(count!=n||background!=bg))return false;
  B mask(count); std::optional<uint32_t> color;
  for(size_t i=0;i<count;i++){auto p=pixel(b,i);if(p!=background){mask[i]=1;if(color&&*color!=p)return false;color=p;}}
  if(!color||(colors.contains(c)&&colors.at(c)!=*color)||(masks.contains(s)&&masks.at(s)!=mask))return false;
  n=count;bg=background;colors[c]=*color;masks[s]=std::move(mask);return true;
 }
 std::optional<B> generate(int c,int s)const{if(!colors.contains(c)||!masks.contains(s))return {};B out(n*3);Genesis_ComposeRgb(masks.at(s).data(),out.data(),n,colors.at(c),bg);return out;}
 std::optional<std::pair<int,int>> describe(const B& b)const{if(b.size()!=n*3||!n||pixel(b,0)!=bg)return {}; B mask(n);std::optional<uint32_t> color;for(size_t i=0;i<n;i++){auto p=pixel(b,i);if(p!=bg){mask[i]=1;if(color&&*color!=p)return {};color=p;}}if(!color)return {};std::optional<std::pair<int,int>> result;for(auto [c,v]:colors)if(v==*color)for(const auto& [s,m]:masks)if(m==mask){if(result)return {};result={{c,s}};}return result;}
};
}
