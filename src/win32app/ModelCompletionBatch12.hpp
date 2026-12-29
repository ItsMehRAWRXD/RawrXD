#pragma once
#include <filesystem>
#include <functional>
#include <future>
#include <mutex>
#include <stop_token>
#include <string>
#include <cstdint>
#include <utility>
namespace RawrXD::IDE::ModelCompletion {
namespace fs=std::filesystem;
// N111: recognize supported import candidates; actual format validation is backend-owned.
enum class Format {Unknown,GGUF,ReapSelf};
inline Format format(const fs::path& p){
 auto e=p.extension().wstring();
 for(auto& c:e)if(c>=L'A'&&c<=L'Z')c+=L'a'-L'A';
 if(e==L".gguf")return Format::GGUF;
 if(e==L".reapsc")return Format::ReapSelf;
 return Format::Unknown;
}
// N112: explicit transformation request.
struct Request {fs::path source,destination;uint64_t budget=0;bool allowLoss=false;};
enum class Stage {Validate,Transform,Package,Verify,Publish,Register,Activate,Generate,Done};
struct Result {Stage stage=Stage::Validate;bool ok=false,published=false,registered=false;std::string error;};
using Progress=std::function<void(Stage,uint64_t,uint64_t)>;
using TokenSink=std::function<bool(std::string_view)>;
// N113-N119: adapters bind existing production owners; no duplicate writer.
struct Backend {
 std::function<bool(const Request&)> validate;
 std::function<bool(const Request&,std::stop_token,const Progress&)> transform;
 std::function<bool(const Request&,std::stop_token)> package;
 std::function<bool(const Request&,std::stop_token)> verify;
 // Publish must be atomic and refuse overwriting an existing artifact.
 std::function<bool(const Request&)> publish;
 // Register must durably persist identity and be idempotent.
 std::function<bool(const Request&)> registerModel;
 std::function<bool(const fs::path&,std::stop_token)> activate;
 std::function<bool(std::stop_token,const TokenSink&)> generate;
 // Cleanup removes only request-owned staging artifacts, never published files.
 std::function<void(const Request&)> cleanup;
};
inline Result run(const Request& r,const Backend& b,std::stop_token stop,
 const Progress& progress,const TokenSink& sink){
 Result out;
 auto fail=[&](const char* message){out.error=message;return out;};
 struct Cleanup {
 const Request& r;const Backend& b;
 ~Cleanup(){try{if(b.cleanup)b.cleanup(r);}catch(...){}}
 } cleanup{r,b};
 try{
 if(!b.validate||!b.transform||!b.package||!b.verify||!b.publish||
 !b.registerModel||!b.activate||!b.generate||!b.cleanup||!sink)
 return fail("missing production adapter");
 if(format(r.source)!=Format::GGUF||format(r.destination)!=Format::ReapSelf||
 !r.budget||r.source==r.destination)return fail("invalid request");
 auto step=[&](Stage s){out.stage=s;if(progress)progress(s,0,0);return !stop.stop_requested();};
 if(!step(Stage::Validate)||!b.validate(r))return fail("validation failed or cancelled");
 if(!step(Stage::Transform)||!b.transform(r,stop,progress))return fail("transform failed or cancelled");
 if(!step(Stage::Package)||!b.package(r,stop))return fail("package failed or cancelled");
 if(!step(Stage::Verify)||!b.verify(r,stop))return fail("verification failed or cancelled");
 if(!step(Stage::Publish)||!b.publish(r))return fail("publication failed or cancelled");
 out.published=true;
 if(!step(Stage::Register)||!b.registerModel(r))return fail("published; registration pending");
 out.registered=true;
 if(!step(Stage::Activate)||!b.activate(r.destination,stop))return fail("activation failed or cancelled");
 uint64_t chunks=0;
 TokenSink guarded=[&](std::string_view bytes){
 if(stop.stop_requested()||bytes.empty()||chunks==UINT64_MAX)return false;
 if(!sink(bytes))return false;++chunks;return true;};
 if(!step(Stage::Generate)||!b.generate(stop,guarded)||!chunks||stop.stop_requested())
 return fail("generation failed or cancelled");
 out.stage=Stage::Done;out.ok=true;return out;
 }catch(const std::exception& e){out.error=e.what();return out;}
 catch(...){return fail("unknown pipeline exception");}
}
// Asynchronous worker: callbacks must marshal UI updates to the UI thread.
// Caller owns future and stop source; future destruction may block.
inline std::future<Result> start(Request r,Backend b,std::stop_token stop,
 Progress progress,TokenSink sink){
 return std::async(std::launch::async,[r=std::move(r),b=std::move(b),stop,
 progress=std::move(progress),sink=std::move(sink)]{
 return run(r,b,stop,progress,sink);});
}
// N120: independently observed end-to-end evidence.
struct Evidence {Result result;uint64_t originalReads=0,externalInference=0,streamChunks=0;
 bool artifactVerified=false,registrationReloaded=false,nativeActivation=false,streamVerified=false;};
inline bool accepted(const Evidence& e){
 return e.result.ok&&e.result.stage==Stage::Done&&e.result.published&&e.result.registered&&
 e.artifactVerified&&e.registrationReloaded&&e.nativeActivation&&e.streamVerified&&
 e.streamChunks&&!e.originalReads&&!e.externalInference;
}
}
