#include "ChatTemplate.hpp"
#include <cstdio>
#include <string>
#include <vector>
int main() {
    using namespace Deep2;
    int failures=0;
    auto check=[&](bool ok,const char* name){ if(!ok){std::fprintf(stderr,"FAIL %s\n",name);++failures;} };
    ChatTemplateConfig config{};
    config.type=ChatTemplateType::CHATML;
    ChatTemplate formatter(config);
    std::vector<ChatMessage> messages{{"system","Original system rules",""},{"user","User question",""}};
    const auto original=formatter.format(messages);
    const auto retained=formatter.formatWithSystem(messages,"");
    check(retained==original,"empty override preserves exact original prompt");
    check(retained.find("Original system rules")!=std::string::npos,"original system survives");
    const auto replaced=formatter.formatWithSystem(messages,"Override rules");
    check(replaced.find("Override rules")!=std::string::npos,"new system included");
    check(replaced.find("Original system rules")==std::string::npos,"old system replaced once");
    check(replaced.find("User question")!=std::string::npos,"original user turn preserved");
    check(!formatter.isEndOfTurn("ordinary im_end reference"),"ordinary prose cannot terminate output");
    check(!formatter.isEndOfTurn("im_end"),"bare im_end is not a marker");
    check(!formatter.isEndOfTurn("<|im_end"),"truncated marker not accepted");
    check(formatter.isEndOfTurn("<|im_end|>"),"complete marker accepted");
    check(formatter.isEndOfTurn("chunk<|im_end|>tail"),"complete marker inside chunk accepted");
    check(!formatter.isEndOfTurn(""),"empty output not a marker");
    ChatTemplateConfig yi{}; yi.type=ChatTemplateType::YI;
    ChatTemplate yiFormatter(yi);
    check(!yiFormatter.isEndOfTurn("the im_end label")&&yiFormatter.isEndOfTurn("<|im_end|>"),"Yi shares exact marker logic");
    ChatTemplate reused;
    const std::string qwenTemplate = std::string("<") + "|im_start|>";
    check(reused.initFromMetadata("qwen", "", qwenTemplate, "", "") &&
          reused.getConfig().templateStr == qwenTemplate, "explicit model template recorded");
    check(reused.initFromMetadata("llama-3", "", "", "", "") &&
          reused.getType() == ChatTemplateType::LLAMA3 &&
          reused.getConfig().templateStr.empty(), "architecture fallback clears prior model template");
    check(reused.initFromMetadata("qwen", "", qwenTemplate, "", ""), "explicit template reload");
    check(!reused.initFromMetadata("", "", "", "", "") &&
          reused.getType() == ChatTemplateType::UNKNOWN &&
          reused.getConfig().templateStr.empty(), "unknown metadata clears prior model template");
    std::printf("DEEP2_CHAT_TEMPLATE_POLICY_FAILURES=%d\n",failures);
    return failures?1:0;
}
