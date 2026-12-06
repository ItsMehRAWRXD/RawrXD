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
  return 0;
 }
};
}
int main(){return Deep2::ReapSelf::PackageReaderSha256Fixture::run();}
