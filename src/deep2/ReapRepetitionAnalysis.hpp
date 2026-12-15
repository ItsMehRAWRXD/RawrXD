#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
namespace RawrXD::Reap {
struct RepetitionReport { std::size_t period{}, matches{}; double ratio{}; bool degenerate{}; };
inline RepetitionReport analyzeRepetition(std::span<const std::uint32_t> tokens, std::size_t maxPeriod=32, double threshold=.90) {
    RepetitionReport r{};
    if(tokens.size()<8 || !(threshold>0 && threshold<=1)) return r;
    for(std::size_t p=1;p<=std::min(maxPeriod,tokens.size()/4);++p){
        std::size_t n=0;
        for(std::size_t i=p;i<tokens.size();++i) n+=tokens[i]==tokens[i-p];
        double ratio=double(n)/double(tokens.size()-p);
        if(ratio>r.ratio) r={p,n,ratio,ratio>=threshold};
    }
    return r;
}
}
