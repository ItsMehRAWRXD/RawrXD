#pragma once
#include "ReapTransformedWriter.hpp"
#include <memory>
#include <mutex>

namespace Deep2::ReapTransform {
struct ProviderReadReceipt {
    uint64_t calls=0, bytes=0, failures=0;
};
class ProviderBinding {
public:
    using Reader=decltype(TransformOptions::tensorReader);
    static bool Bind(TransformOptions& opts, const std::string& source,
                     std::vector<SrcTensor> catalog, Reader reader,
                     std::shared_ptr<const void> owner,
                     std::shared_ptr<ProviderBinding>& receipt) {
        if(!reader||!owner||catalog.empty())return false;
        auto p=std::shared_ptr<ProviderBinding>(new ProviderBinding);
        std::error_code ec;
        p->source_=std::filesystem::canonical(source,ec);
        if(ec)return false;
        p->size_=std::filesystem::file_size(p->source_,ec);
        if(ec)return false;
        p->time_=std::filesystem::last_write_time(p->source_,ec);
        if(ec)return false;
        for(auto& t:catalog){
            if(t.name.empty()||!t.sizeBytes||t.shape.empty())return false;
            auto name=t.name;
            if(!p->catalog_.emplace(std::move(name),std::move(t)).second)return false;
        }
        p->reader_=std::move(reader);p->owner_=std::move(owner);
        auto next=opts;
        next.validateProviderCatalog=[p](const std::string& path,const std::vector<SrcTensor>& actual){
            return p->Validate(path,actual);
        };
        next.tensorReader=[p](const std::string& name,uint64_t off,uint8_t* dst,size_t n){
            return p->Read(name,off,dst,n);
        };
        opts=std::move(next);receipt=std::move(p);return true;
    }
    ProviderReadReceipt Receipt() const {
        std::lock_guard<std::mutex> lock(mu_);return stats_;
    }
private:
    bool Validate(const std::string& path,const std::vector<SrcTensor>& actual){
        std::lock_guard<std::mutex> lock(mu_);
        validated_=false;
        std::error_code ec;
        if(!std::filesystem::equivalent(path,source_,ec)||ec)return false;
        if(std::filesystem::file_size(source_,ec)!=size_||ec)return false;
        if(std::filesystem::last_write_time(source_,ec)!=time_||ec)return false;
        if(actual.size()!=catalog_.size())return false;
        std::unordered_set<std::string> seen;
        for(const auto& t:actual){
            auto i=catalog_.find(t.name);
            if(i==catalog_.end()||!seen.insert(t.name).second)return false;
            const auto& e=i->second;
            if(t.type!=e.type||t.shape!=e.shape||t.sizeBytes!=e.sizeBytes||
               t.relOffset!=e.relOffset)return false;
        }
        stats_={};validated_=true;return true;
    }
    bool Read(const std::string& name,uint64_t off,uint8_t* dst,size_t n){
        std::lock_guard<std::mutex> lock(mu_);
        auto fail=[&](){if(stats_.failures!=UINT64_MAX)++stats_.failures;return false;};
        auto i=catalog_.find(name);
        if(!validated_||i==catalog_.end()||!dst||!n||off>i->second.sizeBytes||
           n>i->second.sizeBytes-off||stats_.calls==UINT64_MAX||
           n>UINT64_MAX-stats_.bytes)return fail();
        try{if(!reader_(name,off,dst,n))return fail();}catch(...){return fail();}
        ++stats_.calls;stats_.bytes+=n;return true;
    }
    std::filesystem::path source_;
    uint64_t size_=0;
    std::filesystem::file_time_type time_;
    std::unordered_map<std::string,SrcTensor> catalog_;
    std::shared_ptr<const void> owner_;
    Reader reader_;
    mutable std::mutex mu_;
    ProviderReadReceipt stats_;
    bool validated_=false;
};
}
