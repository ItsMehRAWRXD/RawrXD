#include "agentic_memory_system.h"
#include <iostream>
int main(){
    AgenticMemorySystem m;
    const auto id=m.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"Vulkan header blocker",{{"project","RawrXD"}});
    const auto strategy=m.storeMemory(AgenticMemorySystem::MemoryType::Procedural,"two workers wins",{{"project","RawrXD"}});
    if(id.empty()||strategy.empty()||m.getTotalMemories()!=2)return 1;
    if(m.searchMemories("Vulkan").size()!=1)return 2;
    m.recordSuccess("IR benchmark","two workers",1.0f);
    if(m.getStrategyEffectiveness("two workers")<=0.0f)return 3;
    const auto exported=m.exportMemories();
    AgenticMemorySystem restored;
    if(!restored.importMemories(exported)||restored.getTotalMemories()!=2)return 4;
    m.deleteMemory(id);
    if(m.getMemory(id)!=nullptr)return 5;
    m.consolidateMemories();
    std::cout<<"MEMORY_SMOKE=PASS\nMEMORIES="<<restored.getTotalMemories()<<"\n";
    return 0;
}
