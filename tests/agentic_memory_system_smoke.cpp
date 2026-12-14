#include "agentic_memory_system.h"
#include <filesystem>
#include <fstream>
#include <iostream>
int main(int argc,char**argv){
    if(argc > 2 && std::string(argv[1]) == "write-v3"){
        AgenticMemorySystem writer;
        writer.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"native v3 independent fact",{{"project","RawrXD"}});
        if(!writer.persistRamfV3(argv[2]))return 20;
        std::cout<<"RAMF_V3_WRITER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "read-v3"){
        AgenticMemorySystem reader;
        reader.storeMemory(AgenticMemorySystem::MemoryType::Working,"preexisting live state",{});
        if(reader.restoreRamfV3(argv[2])) {
            if(reader.searchMemories("native v3 independent").size()!=1)return 21;
        } else return 22;
        std::cout<<"RAMF_V3_READER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "write"){
        AgenticMemorySystem writer;
        writer.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"independent process fact",{{"project","RawrXD"}});
        if(!writer.persistRamf(argv[2]))return 10;
        std::cout<<"RAMF_WRITER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "read"){
        AgenticMemorySystem reader;
        if(!reader.restoreRamf(argv[2]))return 11;
        if(reader.searchMemories("independent process").size()!=1)return 12;
        std::cout<<"RAMF_INDEPENDENT_READER=PASS\n"; return 0;
    }
    AgenticMemorySystem m;
    const auto id=m.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"Vulkan header blocker",{{"project","RawrXD"}});
    const auto strategy=m.storeMemory(AgenticMemorySystem::MemoryType::Procedural,"two workers wins",{{"project","RawrXD"}});
    if(id.empty()||strategy.empty()||m.getTotalMemories()!=2)return 1;
    if(m.searchMemories("Vulkan").size()!=1)return 2;
    m.recordSuccess("IR benchmark","two workers",1.0f);
    if(m.getStrategyEffectiveness("two workers")<=0.0f)return 3;
    const auto exported=m.exportMemories();
    const std::filesystem::path ramf = argc > 1 ? argv[1] : "agentic_memory.ramf";
    if(!m.persistRamf(ramf))return 6;
    AgenticMemorySystem restored;
    if(!restored.importMemories(exported)||restored.getTotalMemories()!=2)return 4;
    AgenticMemorySystem cold;
    if(!cold.restoreRamf(ramf)||cold.getTotalMemories()!=2)return 7;
    if(!m.persistRamf(ramf))return 8;
    std::ofstream invalid(ramf.string()+".invalid");
    invalid << "NOT_RAMF\n";
    invalid.close();
    AgenticMemorySystem rejected;
    if(rejected.restoreRamf(ramf.string()+".invalid"))return 9;
    m.deleteMemory(id);
    if(m.getMemory(id)!=nullptr)return 5;
    m.consolidateMemories();
    std::cout<<"MEMORY_SMOKE=PASS\nRAMF_COLD_RESTORE=PASS\nRAMF_REPLACEMENT=PASS\nRAMF_INVALID_REJECT=PASS\nMEMORIES="<<cold.getTotalMemories()<<"\n";
    return 0;
}
