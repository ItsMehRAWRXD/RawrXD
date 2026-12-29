// Strict metadata scalar parsing shared by the reference and its fixtures (batch 074).
// Accepts JSON integer/unsigned/float (integral for int fields) or a fully-consumed
// numeric string. Rejects trailing chars, fractional-for-int, overflow, NaN/inf and
// incompatible types (bool/array/object/null). Missing required fields and any parse
// failure produce a field-specific diagnostic and a controlled nonzero exit.
#pragma once
#include <nlohmann/json.hpp>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <cmath>
#include <string>
#include <cstdint>
using json=nlohmann::json;

[[noreturn]] inline void refMetaFail(const char* field,const char* ctx,const char* why){
    std::printf("REF_META_FAIL field=%s ctx=%s reason=%s\n",field,ctx?ctx:"-",why);
    std::fflush(stdout);
    std::exit(7);
}
inline bool refStrictIntStr(const std::string& s,int64_t& out){
    if(s.empty()) return false;
    if(std::isspace((unsigned char)s[0])) return false;
    int64_t v=0;
    auto res=std::from_chars(s.data(),s.data()+s.size(),v);
    if(res.ec!=std::errc() || res.ptr!=s.data()+s.size()) return false;
    out=v; return true;
}
inline bool refStrictDblStr(const std::string& s,double& out){
    if(s.empty()) return false;
    if(std::isspace((unsigned char)s[0])) return false;
    errno=0; char* end=nullptr; double v=std::strtod(s.c_str(),&end);
    if(end==s.c_str() || *end!='\0') return false;
    if(!std::isfinite(v)) return false;
    out=v; return true;
}
// required=true -> missing field is fatal; required=false -> returns def.
inline int64_t refJint(const json& j,const char* k,const char* ctx,bool required,int64_t def=0){
    if(!j.contains(k)){ if(required) refMetaFail(k,ctx,"missing_required"); return def; }
    const json& v=j[k];
    if(v.is_boolean()||v.is_array()||v.is_object()||v.is_null()) refMetaFail(k,ctx,"incompatible_type");
    if(v.is_number_unsigned()){
        uint64_t u=v.get<uint64_t>();
        if(u>(uint64_t)INT64_MAX) refMetaFail(k,ctx,"overflow");
        return (int64_t)u;
    }
    if(v.is_number_integer()) return v.get<int64_t>();
    if(v.is_number_float()){
        double d=v.get<double>();
        if(!std::isfinite(d)) refMetaFail(k,ctx,"nonfinite");
        if(d!=std::floor(d)) refMetaFail(k,ctx,"fractional_for_int");
        if(d<(double)INT64_MIN || d>(double)INT64_MAX) refMetaFail(k,ctx,"overflow");
        return (int64_t)d;
    }
    if(v.is_string()){
        int64_t out=0; if(!refStrictIntStr(v.get<std::string>(),out)) refMetaFail(k,ctx,"bad_integer_string");
        return out;
    }
    refMetaFail(k,ctx,"incompatible_type");
}
inline double refJdbl(const json& j,const char* k,const char* ctx,bool required,double def=0.0){
    if(!j.contains(k)){ if(required) refMetaFail(k,ctx,"missing_required"); return def; }
    const json& v=j[k];
    if(v.is_boolean()||v.is_array()||v.is_object()||v.is_null()) refMetaFail(k,ctx,"incompatible_type");
    if(v.is_number()){
        double d=v.get<double>();
        if(!std::isfinite(d)) refMetaFail(k,ctx,"nonfinite");
        return d;
    }
    if(v.is_string()){
        double out=0; if(!refStrictDblStr(v.get<std::string>(),out)) refMetaFail(k,ctx,"bad_numeric_string");
        return out;
    }
    refMetaFail(k,ctx,"incompatible_type");
}