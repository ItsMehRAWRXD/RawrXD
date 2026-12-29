#include "deep2/ReapSelfContainedCodec.hpp"
#include <cstdio>
namespace Deep2::ReapSelf {
struct PackageReaderSha256Fixture {
 static bool match(const uint8_t* d,const char* expected) {
  const char* hex="0123456789abcdef";
  for(size_t i=0;i<32;++i) if(hex[d[i]>>4]!=expected[2*i]||hex[d[i]&15]!=expected[2*i+1]) return false;
  return true;
 }
 static bool kat(const std::string& s,const char* expected) {
  uint8_t d[32]={};
  return PackageReader::sha256(reinterpret_cast<const uint8_t*>(s.data()),s.size(),d)&&match(d,expected);
 }
 static int run() {
  if(!kat("","e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) return 1;
  if(!kat("abc","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) return 2;
  if(!kat("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq","248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) return 3;
  if(!kat(std::string(1000000,'a'),"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")) return 4;
  {uint8_t d[32];std::memset(d,0xa5,32);unsigned calls=0;bool ok=PackageReader::sha256Source([&](uint8_t* p,size_t n){++calls;std::memset(p,0,n);return calls==1;},65537,d);if(ok||calls!=2)return 5;for(auto v:d)if(v!=0xa5)return 6;}
  {uint8_t d[32]={};unsigned calls=0;auto read=[&](uint8_t*,size_t){++calls;return false;};if(PackageReader::sha256(nullptr,1,d)||PackageReader::sha256(nullptr,0,nullptr)||PackageReader::sha256Source(read,UINT64_MAX/8+1,d)||calls)return 7;}
  {uint8_t d[32]={};if(!PackageReader::sha256(nullptr,0,d)||!match(d,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))return 8;}
  {uint8_t d[32]={};unsigned calls=0;if(!PackageReader::sha256Source([&](uint8_t*,size_t){++calls;return false;},0,d)||calls||!match(d,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))return 9;}
  {uint8_t d[32];std::memset(d,0x5a,32);if(PackageReader::sha256Source([](uint8_t*,size_t){return false;},64,d))return 10;for(auto v:d)if(v!=0x5a)return 11;}
  return 0;
 }
};
}
int main(){const int rc=Deep2::ReapSelf::PackageReaderSha256Fixture::run();std::printf("REAP_SHA256_KAT exit=%d\n",rc);return rc;}
