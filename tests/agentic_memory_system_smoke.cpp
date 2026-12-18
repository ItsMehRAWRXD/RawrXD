#include "agentic_memory_system.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <cstring>
#include "../src/genesis/ramf_v3_abi.hpp"
#include "../src/genesis/ramf_integrity.hpp"
#include "../src/genesis/ramf_crc64_stream_native.hpp"
#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
static std::size_t peakWorkingSetBytes(){ PROCESS_MEMORY_COUNTERS counters{}; if(!GetProcessMemoryInfo(GetCurrentProcess(),&counters,sizeof(counters))) return 0; return static_cast<std::size_t>(counters.PeakWorkingSetSize); }
#endif
int main(int argc,char**argv){
    if(argc > 2 && std::string(argv[1]) == "large-process-writer-v3"){
        AgenticMemorySystem writer; std::vector<std::string> ids; ids.reserve(100000);
        for(int i=0;i<100000;++i) ids.push_back(writer.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"process fact "+std::to_string(i)+";",{{"scope","process-large"}}));
        for(int i=0;i<50000;++i) writer.forgetMemory(ids[static_cast<size_t>(i)]);
        if(!writer.persistRamfV3(argv[2])) return 149;
        std::cout<<"GENESIS_LARGE_PROCESS_WRITER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "large-process-reader-v3"){
        AgenticMemorySystem reader;
        if(!reader.restoreRamfV3(argv[2]) || reader.getTotalMemories()!=100000 ||
           !reader.searchMemoriesInScope("process fact 50000;","process-large").size() ||
           !reader.searchMemoriesInScope("process fact 1;","process-large").empty()) return 150;
        std::cout<<"GENESIS_LARGE_PROCESS_READER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "source-writer-v3"){
        AgenticMemorySystem writer;
        if(writer.learnSourceSymbols("int add(int a,int b) { return a+b; }\n","C++","cold-source") != 1 ||
           writer.learnSourceSymbols("Genesis_Init PROC\n ret\nGenesis_Init ENDP\n","MASM","cold-source") != 1 || !writer.persistRamfV3(argv[2])) return 82;
        std::cout<<"GENESIS_SOURCE_WRITER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "relationship-v3"){
        AgenticMemorySystem source;
        const std::string cpp="int add(int a,int b) { return a+b; }\nint boot() { add(1,2); return 0; }\n";
        const std::string masm="Genesis_Boot PROC\n call Genesis_Init\n ret\nGenesis_Boot ENDP\n";
        if(source.learnSourceSymbols(cpp,"C++","relations")!=2 || source.learnSourceRelationships(cpp,"C++","relations")!=1 || source.learnSourceRelationships(cpp,"C++","relations")!=0 ||
           source.learnSourceSymbols("Genesis_Init PROC\n ret\nGenesis_Init ENDP\n","MASM","relations")!=1 || source.learnSourceSymbols(masm,"MASM","relations")!=1 ||
           source.learnSourceRelationships(masm,"MASM","relations")!=1 || source.learnSourceRelationships(masm,"MASM","relations")!=0 || source.searchMemoriesInScope("C++ call boot -> add","relations").size()!=1 ||
           source.searchMemoriesInScope("MASM call Genesis_Boot -> Genesis_Init","relations").size()!=1 || !source.persistRamfV3(argv[2])) return 84;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.searchMemoriesInScope("C++ call boot -> add","relations").size()!=1 ||
           restored.searchMemoriesInScope("MASM call Genesis_Boot -> Genesis_Init","relations").size()!=1) return 85;
        if(!restored.verifySourceProvenance(cpp,"relations","C++") || restored.verifySourceProvenance(cpp+"\n","relations","C++")) return 87;
        std::cout<<"GENESIS_SOURCE_RELATIONSHIP_LEARNING=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "corpus-v3"){
        AgenticMemorySystem source;
        const std::vector<std::pair<std::string,std::string>> files={
            {"int add(int a,int b) { return a+b; }\n","C++"},
            {"Genesis_Boot PROC\n call Genesis_Init\n ret\nGenesis_Boot ENDP\n","MASM"}};
        if(source.learnSourceSymbols(files[0].first,files[0].second,"corpus")!=1 || source.learnSourceSymbols("Genesis_Init PROC\n ret\nGenesis_Init ENDP\n","MASM","corpus")!=1 || source.learnSourceSymbols("Genesis_Boot PROC\n ret\nGenesis_Boot ENDP\n","MASM","corpus")!=1 || source.learnSourceRelationships(files[0].first,"C++","corpus")!=0 || source.learnSourceRelationships("Genesis_Boot PROC\n call Genesis_Init\n ret\nGenesis_Boot ENDP\n","MASM","corpus")!=1 || !source.validateSourceGraph("corpus") || !source.persistRamfV3(argv[2])) return 88;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.searchMemoriesInScope("C++ symbol add","corpus").size()!=1 ||
           restored.searchMemoriesInScope("MASM call Genesis_Boot -> Genesis_Init","corpus").size()!=1) return 89;
        if(restored.explainSourceRelationship("Genesis_Boot","Genesis_Init","corpus") != "MASM procedure Genesis_Boot calls Genesis_Init." ||
           restored.explainSourceRelationship("Unknown","Genesis_Init","corpus") != "I don't have enough source evidence to determine that.") return 90;
        if(restored.findSourceCallers("Genesis_Init","corpus").size()!=1 || restored.findSourceCallers("missing","corpus").size()!=0) return 91;
        if(restored.findSourceCallees("Genesis_Boot","corpus").size()!=1 || restored.findSourceCallees("missing","corpus").size()!=0) return 92;
        if(restored.exportSourceGraph("corpus") != "MASM:Genesis_Boot->Genesis_Init") return 101;
        if(restored.hashSourceGraph("corpus").size()!=64 || restored.hashSourceGraph("corpus") != source.hashSourceGraph("corpus")) return 102;
        if(!restored.validateSourceGraph("corpus")) return 103;
        if(restored.findReachableSourceSymbols("Genesis_Boot","corpus",1).size()!=1 || !restored.findReachableSourceSymbols("missing","corpus",2).empty()) return 93;
        std::cout<<"GENESIS_MULTI_FILE_CORPUS=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "cycle-v3"){
        AgenticMemorySystem source;
        const std::string cpp="int alpha() { beta(); return 0; }\nint beta() { alpha(); return 0; }\n";
        if(source.learnSourceSymbols(cpp,"C++","cycle")!=2 || source.learnSourceRelationships(cpp,"C++","cycle")!=2 || !source.persistRamfV3(argv[2])) return 94;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2])) return 95;
        const auto reachable=restored.findReachableSourceSymbols("alpha","cycle",8);
        if(reachable.size()!=1 || reachable[0]!="beta") return 96;
        std::cout<<"GENESIS_CYCLE_SAFE_TRAVERSAL=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "depth-v3"){
        AgenticMemorySystem source;
        const std::string cpp="int alpha() { beta(); return 0; }\nint beta() { gamma(); return 0; }\nint gamma() { return 0; }\n";
        if(source.learnSourceSymbols(cpp,"C++","depth")!=3 || source.learnSourceRelationships(cpp,"C++","depth")!=2 || !source.persistRamfV3(argv[2])) return 97;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2])) return 98;
        const auto direct=restored.findReachableSourceSymbols("alpha","depth",1);
        const auto transitive=restored.findReachableSourceSymbols("alpha","depth",2);
        if(direct.size()!=1 || direct[0]!="beta" || transitive.size()!=2) return 99;
        if(restored.explainSourcePath("alpha","gamma","depth",2)!="alpha -> beta -> gamma" || restored.explainSourcePath("alpha","gamma","depth",1)!="I don't have enough source evidence to determine that.") return 100;
        std::cout<<"GENESIS_DEPTH_BOUNDED_REASONING=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "invalid-graph-v3"){
        AgenticMemorySystem source;
        source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"dangling edge",{{"scope","invalid"},{"language","C++"},{"relation","calls"},{"caller","missing"},{"callee","also_missing"}});
        if(!source.persistRamfV3(argv[2])) return 104;
        AgenticMemorySystem live; live.storeMemory(AgenticMemorySystem::MemoryType::Working,"preserved live state",json::object());
        if(live.restoreRamfV3(argv[2]) || live.searchMemories("preserved live state").size()!=1) return 105;
        std::cout<<"GENESIS_DANGLING_GRAPH_REJECTION=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "dedup-v3"){
        AgenticMemorySystem source; const std::string cpp="int add(int a,int b) { return a+b; }\n";
        if(source.learnSourceSymbols(cpp,"C++","dedup")!=1 || source.learnSourceSymbols(cpp,"C++","dedup")!=0 || source.searchMemoriesInScope("C++ symbol add","dedup").size()!=1 || !source.persistRamfV3(argv[2])) return 106;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.searchMemoriesInScope("C++ symbol add","dedup").size()!=1) return 107;
        std::cout<<"GENESIS_SOURCE_DEDUPLICATION=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-v3"){
        AgenticMemorySystem source; for(int i=0;i<20;++i) source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"capacity fact "+std::to_string(i),{{"scope","capacity"}});
        if(!source.persistRamfV3(argv[2])) return 108;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=20 || restored.searchMemoriesInScope("capacity fact","capacity").size()!=10) return 109;
        std::cout<<"GENESIS_DYNAMIC_RAMF_CAPACITY=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "tombstone-capacity-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        for(int i=0;i<20;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"forgettable fact "+std::to_string(i),{{"scope","forget-capacity"}}));
        for(int i=0;i<10;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 110;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=20 || restored.searchMemoriesInScope("forgettable fact","forget-capacity").size()!=10) return 111;
        std::cout<<"GENESIS_DYNAMIC_TOMBSTONE_CAPACITY=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-stress-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        for(int i=0;i<100;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"stress fact "+std::to_string(i),{{"scope","stress"}}));
        for(int i=0;i<50;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 112;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=100 || restored.searchMemoriesInScope("stress fact","stress").size()!=10) return 113;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_STRESS=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-large-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        for(int i=0;i<1000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"large fact "+std::to_string(i),{{"scope","large"}}));
        for(int i=0;i<500;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 114;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=1000 || restored.searchMemoriesInScope("large fact","large").size()!=10) return 115;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_1000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-5000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(5000); for(int i=0;i<5000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"large-scale fact "+std::to_string(i),{{"scope","large-scale"}}));
        for(int i=0;i<2500;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 116;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=5000 || restored.searchMemoriesInScope("large-scale fact","large-scale").size()!=10) return 117;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_5000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-10000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(10000); for(int i=0;i<10000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"scale ceiling fact "+std::to_string(i),{{"scope","scale-ceiling"}}));
        for(int i=0;i<5000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 118;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=10000 || restored.searchMemoriesInScope("scale ceiling fact","scale-ceiling").size()!=10) return 119;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_10000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-20000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(20000); for(int i=0;i<20000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"extended scale fact "+std::to_string(i),{{"scope","extended-scale"}}));
        for(int i=0;i<10000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 120;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=20000 || restored.searchMemoriesInScope("extended scale fact","extended-scale").size()!=10) return 121;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_20000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-50000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(50000); for(int i=0;i<50000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"frontier scale fact "+std::to_string(i),{{"scope","frontier-scale"}}));
        for(int i=0;i<25000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 122;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=50000 || restored.searchMemoriesInScope("frontier scale fact","frontier-scale").size()!=10) return 123;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_50000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-100000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(100000); for(int i=0;i<100000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"maximum scale fact "+std::to_string(i),{{"scope","maximum-scale"}}));
        for(int i=0;i<50000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 124;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=100000 || restored.searchMemoriesInScope("maximum scale fact","maximum-scale").size()!=10) return 125;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_100000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-250000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(250000); for(int i=0;i<250000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"high scale fact "+std::to_string(i),{{"scope","high-scale"}}));
        for(int i=0;i<125000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 126;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=250000 || restored.searchMemoriesInScope("high scale fact","high-scale").size()!=10) return 127;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_250000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-500000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(500000); for(int i=0;i<500000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"ultra scale fact "+std::to_string(i),{{"scope","ultra-scale"}}));
        for(int i=0;i<250000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 128;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=500000 || restored.searchMemoriesInScope("ultra scale fact","ultra-scale").size()!=10) return 129;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_500000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-1000000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(1000000); for(int i=0;i<1000000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"million scale fact "+std::to_string(i),{{"scope","million-scale"}}));
        for(int i=0;i<500000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 130;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=1000000 || restored.searchMemoriesInScope("million scale fact","million-scale").size()!=10) return 131;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_1000000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-2000000-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids;
        ids.reserve(2000000); for(int i=0;i<2000000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"two million scale fact "+std::to_string(i),{{"scope","two-million-scale"}}));
        for(int i=0;i<1000000;++i) source.forgetMemory(ids[i]);
        if(!source.persistRamfV3(argv[2])) return 132;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=2000000 || restored.searchMemoriesInScope("two million scale fact","two-million-scale").size()!=10) return 133;
        std::cout<<"GENESIS_DYNAMIC_CAPACITY_2000000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "multiscope-capacity-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids; ids.reserve(100000);
        const std::array<const char*,4> scopes{"conversation-a","conversation-b","conversation-c","conversation-d"};
        for(int i=0;i<100000;++i){ const auto scope=scopes[static_cast<size_t>(i)%scopes.size()]; ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"multiscope fact "+std::to_string(i)+";",{{"scope",scope}})); }
        for(int i=0;i<40000;++i) source.forgetMemory(ids[static_cast<size_t>(i)]);
        if(!source.persistRamfV3(argv[2])) return 134;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=100000) return 135;
        for(const auto scope:scopes){
            if(restored.searchMemoriesInScope("multiscope fact",scope).size()!=10) return 136;
        }
        for(int i=0;i<100000;++i){
            const auto scope=scopes[static_cast<size_t>(i)%scopes.size()];
            const auto* entry=restored.getMemory(ids[static_cast<size_t>(i)]);
            if(!entry || entry->scopeId!=scope || entry->tombstoned!=(i<40000)){ std::cerr<<"identity state mismatch i="<<i<<" scope="<<scope<<"\n"; return 137; }
        }
        const auto* active=restored.getMemory(ids[5]);
        if(!active || active->scopeId!="conversation-b" || restored.searchMemoriesInScope("multiscope fact 5;","conversation-a").size()!=0) return 138;
        std::cout<<"GENESIS_MULTISCOPE_CAPACITY_100000=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "capacity-telemetry-v3"){
#ifdef _WIN32
        AgenticMemorySystem source; std::vector<std::string> ids; ids.reserve(100000);
        for(int i=0;i<100000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"telemetry fact "+std::to_string(i),{{"scope","telemetry"}}));
        for(int i=0;i<50000;++i) source.forgetMemory(ids[static_cast<size_t>(i)]);
        if(!source.persistRamfV3(argv[2])) return 140;
        const auto peak=peakWorkingSetBytes(); AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=100000) return 141;
        std::cout<<"GENESIS_CAPACITY_TELEMETRY=PASS\nPEAK_WORKING_SET_BYTES="<<peak<<"\n"; return peak==0 ? 142 : 0;
#else
        return 143;
#endif
    }
    if(argc > 2 && std::string(argv[1]) == "storage-telemetry-v3"){
        AgenticMemorySystem source; std::vector<std::string> ids; ids.reserve(100000);
        for(int i=0;i<100000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"storage fact "+std::to_string(i),{{"scope","storage"}}));
        for(int i=0;i<50000;++i) source.forgetMemory(ids[static_cast<size_t>(i)]);
        if(!source.persistRamfV3(argv[2])) return 144;
        const auto bytes=std::filesystem::file_size(argv[2]);
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.getTotalMemories()!=100000 || bytes==0) return 145;
        std::cout<<"GENESIS_STORAGE_TELEMETRY=PASS\nRAMF_IMAGE_BYTES="<<bytes<<"\nBYTES_PER_RECORD="<<(static_cast<double>(bytes)/100000.0)<<"\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "image-budget-v3"){
        AgenticMemorySystem source; source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"budget fixture",{{"scope","budget"}});
        if(!source.persistRamfV3(argv[2])) return 146;
        const auto size=std::filesystem::file_size(argv[2]); AgenticMemorySystem::setRamfV3MaxImageBytes(size-1);
        AgenticMemorySystem rejected; if(rejected.restoreRamfV3(argv[2])) return 147;
        AgenticMemorySystem::setRamfV3MaxImageBytes(size); AgenticMemorySystem accepted;
        if(!accepted.restoreRamfV3(argv[2])) return 148;
        AgenticMemorySystem::setRamfV3MaxImageBytes(0);
        std::cout<<"GENESIS_RAMF_IMAGE_BUDGET=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "resident-budget-v3"){
#ifdef _WIN32
        AgenticMemorySystem source; source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"resident budget fixture",{{"scope","resident-budget"}});
        if(!source.persistRamfV3(argv[2])) return 151;
        const auto size=std::filesystem::file_size(argv[2]); AgenticMemorySystem::setRamfV3MaxResidentBytes(size);
        AgenticMemorySystem rejected; if(rejected.restoreRamfV3(argv[2])) return 152;
        AgenticMemorySystem::setRamfV3MaxResidentBytes(0); AgenticMemorySystem accepted;
        if(!accepted.restoreRamfV3(argv[2])) return 153;
        std::cout<<"GENESIS_RAMF_RESIDENT_BUDGET=PASS\n"; return 0;
#else
        return 154;
#endif
    }
    if(argc > 2 && std::string(argv[1]) == "indexed-retrieval-v3"){
        AgenticMemorySystem source;
        for(int i=0;i<1000;++i) source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"indexed distractor "+std::to_string(i),{{"scope","indexed"}});
        const auto target=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"needle associative retrieval",{{"scope","indexed"}});
        if(!source.persistRamfV3(argv[2])) return 155;
        AgenticMemorySystem restored;
        const auto matches=restored.restoreRamfV3(argv[2]) ? restored.searchMemoriesInScope("needle associative retrieval","indexed") : std::vector<AgenticMemorySystem::MemoryEntry*>{};
        if(matches.size()!=1 || matches.front()->id!=target) return 156;
        restored.forgetMemory(target);
        if(!restored.searchMemoriesInScope("needle associative retrieval","indexed").empty()) return 157;
        std::cout<<"GENESIS_INDEXED_RETRIEVAL=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "retrieval-parity-v3"){
        AgenticMemorySystem source;
        const auto oldId=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"parity blue fact",{{"scope","parity-a"}});
        source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"parity red fact",{{"scope","parity-b"}});
        const auto replacement=source.supersedeMemory(oldId,"parity green correction");
        if(replacement.empty()) return 158;
        source.forgetMemory(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"parity forgotten fact",{{"scope","parity-a"}}));
        for(const auto& query : {std::string("parity"),std::string("green correction"),std::string("absent-token")}) {
            const auto indexed=source.searchMemories(query,0), exhaustive=source.searchMemoriesExhaustive(query,0);
            if(indexed.size()!=exhaustive.size()) return 159;
            std::unordered_set<std::string> ids; for(const auto* entry:indexed) ids.insert(entry->id);
            for(const auto* entry:exhaustive) if(!ids.count(entry->id)) return 160;
        }
        const auto scoped=source.searchMemoriesInScope("parity","parity-a",0), scopedExhaustive=source.searchMemoriesInScopeExhaustive("parity","parity-a",0);
        if(scoped.size()!=scopedExhaustive.size()) return 161;
        const auto global=source.searchMemories("parity",0), scopeB=source.searchMemoriesInScope("parity","parity-b",0);
        if(global.size()!=2 || scoped.size()!=1 || scopeB.size()!=1 || global[0]->scopeId==global[1]->scopeId) return 165;
        const auto topIndexed=source.searchMemories("parity",1), topExhaustive=source.searchMemoriesExhaustive("parity",1);
        if(topIndexed.size()!=1 || topExhaustive.size()!=1 || topIndexed[0]->id!=topExhaustive[0]->id || topIndexed[0]->id!=source.searchMemories("parity",1)[0]->id) return 167;
        source.updateMemory(replacement,"parity yellow updated");
        if(!source.searchMemories("yellow updated",0).size() || !source.searchMemories("green correction",0).empty()) return 166;
        if(!source.persistRamfV3(argv[2])) return 162;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2])) return 163;
        if(restored.searchMemories("parity",0).size()!=restored.searchMemoriesExhaustive("parity",0).size()) return 164;
        std::cout<<"GENESIS_RETRIEVAL_PARITY=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "ramf-index-rebuild-v3"){
        std::vector<std::string> ids;
        {
            AgenticMemorySystem source;
            for(int i=0;i<2000;++i) ids.push_back(source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"rebuild fact "+std::to_string(i),{{"scope",i%2?"rebuild-b":"rebuild-a"}}));
            if(!source.persistRamfV3(argv[2])) return 168;
        }
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2])) return 169;
        const auto a=restored.searchMemoriesInScope("rebuild fact 100","rebuild-a",0), b=restored.searchMemoriesInScope("rebuild fact 101","rebuild-b",0);
        const auto hasId=[](const auto& results,const std::string& id){ return std::any_of(results.begin(),results.end(),[&](const auto* entry){ return entry && entry->id==id; }); };
        if(!hasId(a,ids[100]) || !hasId(b,ids[101])) return 170;
        std::cout<<"GENESIS_RAMF_INDEX_REBUILD=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "ramf-section-read-v3"){
        AgenticMemorySystem source; source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"direct section addressable fact",{{"scope","page"}}); if(!source.persistRamfV3(argv[2])) return 174;
        std::vector<std::byte> bytes; if(!AgenticMemorySystem::readRamfV3Section(argv[2],rawr::genesis::ramf_v3::generation,0,sizeof(rawr::genesis::ramf_v3::GenerationRecord),bytes) || bytes.size()!=sizeof(rawr::genesis::ramf_v3::GenerationRecord)) return 175;
        std::cout<<"GENESIS_RAMF_DIRECT_SECTION_READ=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "ramf-page-read-v3"){
        AgenticMemorySystem source; source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"owned page buffer fact",{{"scope","page"}}); if(!source.persistRamfV3(argv[2])) return 176;
        std::array<std::byte,4096> page{}; std::size_t valid=0; if(!AgenticMemorySystem::readRamfV3Page(argv[2],rawr::genesis::ramf_v3::generation,0,page,valid) || valid==0 || valid>4096) return 177;
        std::size_t invalid=0; if(AgenticMemorySystem::readRamfV3Page(argv[2],rawr::genesis::ramf_v3::generation,UINT64_MAX/4096,page,invalid)) return 178;
        const auto truncated=std::filesystem::path(argv[2]).replace_filename("ramf_page_truncated_v3.ramf"); std::filesystem::copy_file(argv[2],truncated,std::filesystem::copy_options::overwrite_existing); std::filesystem::resize_file(truncated,std::filesystem::file_size(truncated)-1); if(AgenticMemorySystem::readRamfV3Page(truncated,rawr::genesis::ramf_v3::generation,0,page,invalid)) return 184; std::filesystem::remove(truncated);
        std::cout<<"GENESIS_RAMF_PAGE_BUFFER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "ramf-recovery-v3"){
        AgenticMemorySystem source; source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"independent recovery fact",{{"scope","recovery"}}); if(!source.persistRamfV3(argv[2])) return 198;
        const auto candidate=std::filesystem::path(std::string(argv[2])+".fg081.recovery.tmp"); { std::ofstream out(candidate,std::ios::binary); out << "abandoned"; }
        if(!AgenticMemorySystem::recoverRamfV3InterruptedCommit(argv[2]) || std::filesystem::exists(candidate)) return 199;
        AgenticMemorySystem reader; if(!reader.restoreRamfV3(argv[2]) || reader.searchMemoriesInScope("independent recovery fact","recovery").empty()) return 200;
        std::cout<<"GENESIS_RAMF_RECOVERY=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "ramf-replay-v3"){
        AgenticMemorySystem source; source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"durable replay fact",{{"scope","replay"}}); if(!source.persistRamfV3(argv[2])) return 201;
        const auto ledger=std::filesystem::path(std::string(argv[2])+".fg083.replay"); std::filesystem::remove(ledger);
        if(!AgenticMemorySystem::claimRamfV3RequestId(argv[2],"request-001") || AgenticMemorySystem::claimRamfV3RequestId(argv[2],"request-001") || !AgenticMemorySystem::claimRamfV3RequestId(argv[2],"request-002")) return 202;
        if(!std::filesystem::exists(ledger)) return 203; std::cout<<"GENESIS_RAMF_REPLAY_GUARD=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "ramf-page-lease-v3"){
        AgenticMemorySystem source; source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"leased page fact",{{"scope","lease"}}); if(!source.persistRamfV3(argv[2])) return 179;
        RamfPageLease first; if(!AgenticMemorySystem::acquireRamfV3PageLease(argv[2],rawr::genesis::ramf_v3::generation,0,first) || !first.valid() || first.useCount()!=1) return 180;
        RamfPageLease deduplicated; if(!AgenticMemorySystem::acquireRamfV3PageLease(argv[2],rawr::genesis::ramf_v3::generation,0,deduplicated) || deduplicated.bytes.get()!=first.bytes.get() || AgenticMemorySystem::ramfV3ResidentPageBytes()!=4096) return 185;
        { auto second=first; if(second.useCount()!=3 || second.validBytes!=first.validBytes) return 181; }
        if(first.useCount()!=2) return 182; first={}; deduplicated={}; if(AgenticMemorySystem::ramfV3ResidentPageBytes()!=0 || AgenticMemorySystem::evictRamfV3UnleasedPages()!=1) return 186; RamfPageLease reader; if(!AgenticMemorySystem::acquireRamfV3PageLease(argv[2],rawr::genesis::ramf_v3::generation,0,reader)) return 190; RamfPageTransaction transaction; if(!AgenticMemorySystem::beginRamfV3PageTransaction(argv[2],rawr::genesis::ramf_v3::generation,0,transaction) || !transaction.active || transaction.dirty) return 187; const auto original=transaction.original[0]; if(!transaction.stageByte(0,original==std::byte{0}?std::byte{1}:std::byte{0}) || !transaction.dirty || transaction.staged[0]==original || (*reader.bytes)[0]!=original) return 188; if(!AgenticMemorySystem::commitRamfV3PageTransaction(transaction) || transaction.dirty || !transaction.committed || transaction.original[0]!=transaction.staged[0] || (*reader.bytes)[0]!=original) return 191; std::array<std::byte,4096> committedPage{}; std::size_t committedBytes=0; if(!AgenticMemorySystem::readRamfV3Page(argv[2],rawr::genesis::ramf_v3::generation,0,committedPage,committedBytes) || committedPage[0]!=transaction.staged[0]) return 193; RamfPageTransaction failed; if(!AgenticMemorySystem::beginRamfV3PageTransaction(argv[2],rawr::genesis::ramf_v3::generation,0,failed) || !failed.stageByte(0,failed.original[0]==std::byte{0}?std::byte{2}:std::byte{0})) return 194; AgenticMemorySystem::setRamfV3CommitFailureInjection(true); if(AgenticMemorySystem::commitRamfV3PageTransaction(failed)) return 195; std::array<std::byte,4096> preserved{}; std::size_t preservedBytes=0; if(!AgenticMemorySystem::readRamfV3Page(argv[2],rawr::genesis::ramf_v3::generation,0,preserved,preservedBytes) || preserved[0]!=committedPage[0]) return 196; transaction.rollback(); if(transaction.dirty || transaction.staged[0]!=transaction.original[0]) return 189; reader={}; if(AgenticMemorySystem::ramfV3ResidentPageBytes()!=0) return 192; RamfPageLease rejected; if(AgenticMemorySystem::acquireRamfV3PageLease(argv[2],rawr::genesis::ramf_v3::generation,UINT64_MAX/4096,rejected) || rejected.valid()) return 183; std::cout<<"GENESIS_RAMF_PAGE_LEASE=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "source-reader-v3"){
        AgenticMemorySystem reader;
        if(!reader.restoreRamfV3(argv[2]) || reader.searchMemoriesInScope("C++ symbol add","cold-source").size()!=1 ||
           reader.searchMemoriesInScope("MASM symbol Genesis_Init","cold-source").size()!=1) return 83;
        std::cout<<"GENESIS_SOURCE_COLD_RESTART=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "reasoning-v3"){
        AgenticMemorySystem learner;
        if(!learner.learnStatement("A dax is a type of mineral.","reasoning") ||
           !learner.learnStatement("All minerals in the Zorin region glow when heated.","reasoning") ||
           !learner.learnStatement("Dax is found in the Zorin region.","reasoning") ||
           learner.answerQuestion("What would happen if I heated a dax?","reasoning") != "It would glow because dax is a mineral found in the Zorin region.") return 60;
        if(!learner.persistRamfV3(argv[2])) return 61;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2])) return 62;
        if(restored.answerQuestion("What would happen if I heated a dax?","reasoning") != "It would glow because dax is a mineral found in the Zorin region.") return 63;
        if(restored.answerQuestion("What color would a heated dax emit?","reasoning") != "It would glow because dax is a mineral found in the Zorin region.") return 68;
        if(restored.answerQuestion("What would happen if I heated a zorb?","reasoning") != "I don't have enough information to determine that.") return 64;
        std::cout<<"GENESIS_LEARNED_REASONING=PASS\nGENESIS_COLD_RESTART_REASONING=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "adaptive-v3"){
        AgenticMemorySystem source;
        const auto oldId=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"favorite color is blue",{{"scope","adaptive"}});
        const auto newId=source.supersedeMemory(oldId,"favorite color is red");
        if(newId.empty() || source.searchMemoriesInScope("blue","adaptive").size()!=0 ||
           source.searchMemoriesInScope("red","adaptive").size()!=1) return 65;
        source.forgetMemory(newId);
        if(!source.searchMemoriesInScope("red","adaptive").empty() || !source.persistRamfV3(argv[2])) return 66;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || !restored.searchMemoriesInScope("blue","adaptive").empty() ||
           !restored.searchMemoriesInScope("red","adaptive").empty()) return 67;
        std::cout<<"GENESIS_ADAPTIVE_CORRECTION=PASS\nGENESIS_PERSISTENT_FORGETTING=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "contradiction-v3"){
        AgenticMemorySystem source;
        if(!source.learnStatement("A dax is a type of mineral.","contradiction") ||
           !source.learnStatement("Dax is found in the Zorin region.","contradiction") ||
           !source.learnStatement("All minerals in the Zorin region glow when heated.","contradiction") ||
           !source.learnStatement("All minerals in the Zorin region freeze when heated.","contradiction") ||
           source.answerQuestion("What would happen if I heated a dax?","contradiction") != "I don't have enough information to determine that.") return 69;
        if(!source.persistRamfV3(argv[2])) return 70;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2]) || restored.answerQuestion("What would happen if I heated a dax?","contradiction") != "I don't have enough information to determine that.") return 71;
        std::cout<<"GENESIS_CONTRADICTION_ABSTENTION=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "project-v3"){
        AgenticMemorySystem source;
        source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"private alpha fact",{{"scope","conversation-A"},{"project","alpha"}});
        source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"private beta fact",{{"scope","conversation-B"},{"project","beta"}});
        if(source.searchMemoriesInProject("private","conversation-A","alpha").size()!=1 ||
           !source.searchMemoriesInProject("private","conversation-A","beta").empty() || !source.persistRamfV3(argv[2])) return 72;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.searchMemoriesInProject("private","conversation-A","alpha").size()!=1 ||
           !restored.searchMemoriesInProject("private","conversation-A","beta").empty() || !restored.searchMemoriesInProject("private","conversation-B","alpha").empty()) return 73;
        std::cout<<"GENESIS_PROJECT_ISOLATION=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "reinforce-v3"){
        AgenticMemorySystem source;
        const auto id=source.storeMemory(AgenticMemorySystem::MemoryType::Procedural,"measured winning strategy",{{"scope","strategy"}});
        if(!source.reinforceMemory(id,0.2f) || !source.reinforceMemory(id,0.2f)) return 74;
        const auto* reinforced=source.getMemory(id);
        if(!reinforced || reinforced->accessCount!=3 || reinforced->relevanceScore < 0.99f) return 74;
        if(!source.persistRamfV3(argv[2])) return 75;
        AgenticMemorySystem restored; if(!restored.restoreRamfV3(argv[2])) return 76;
        const auto found=restored.searchMemoriesInScope("winning strategy","strategy");
        if(found.size()!=1 || found[0]->accessCount!=3 || found[0]->relevanceScore < 0.99f) return 77;
        std::cout<<"GENESIS_REINFORCEMENT_PERSISTENCE=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "compact-v3"){
        AgenticMemorySystem source;
        const auto first=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"stable learned fact",{{"scope","compact"}});
        const auto second=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"stable learned fact",{{"scope","compact"}});
        source.getMemory(first)->accessCount=2; source.getMemory(second)->accessCount=3;
        source.consolidateMemories();
        if(source.searchMemoriesInScope("stable learned","compact").size()!=1 || !source.persistRamfV3(argv[2])) return 78;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.searchMemoriesInScope("stable learned","compact").size()!=1 || restored.searchMemoriesInScope("stable learned","compact")[0]->accessCount!=5) return 79;
        std::cout<<"GENESIS_BOUNDED_COMPACTION=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "source-v3"){
        AgenticMemorySystem source;
        const std::string cpp="int add(int a, int b) { return a+b; }\nvoid boot() { }\n";
        const std::string masm="Genesis_Init PROC\n ret\nGenesis_Init ENDP\n";
        if(source.learnSourceSymbols(cpp,"C++","source")!=2 || source.learnSourceSymbols(masm,"MASM","source")!=1 ||
           source.searchMemoriesInScope("C++ symbol add","source").size()!=1 || !source.persistRamfV3(argv[2])) return 80;
        AgenticMemorySystem restored;
        if(!restored.restoreRamfV3(argv[2]) || restored.searchMemoriesInScope("C++ symbol add","source").size()!=1 ||
           restored.searchMemoriesInScope("MASM symbol Genesis_Init","source").size()!=1) return 81;
        if(restored.searchMemoriesInScope("C++ symbol add","source")[0]->metadata.value("source_hash",std::string{}).size()!=64) return 86;
        std::cout<<"GENESIS_SOURCE_SYMBOL_LEARNING=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "write-v3"){
        AgenticMemorySystem writer;
        const auto id=writer.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"native v3 independent fact",{{"project","RawrXD"}});
        auto* fact=writer.getMemory(id); fact->tags="native,v3"; fact->isPinned=true; fact->accessCount=7; fact->relevanceScore=0.75f;
        if(!writer.persistRamfV3(argv[2]))return 20;
        std::cout<<"RAMF_V3_WRITER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "read-v3"){
        AgenticMemorySystem reader;
        reader.storeMemory(AgenticMemorySystem::MemoryType::Working,"preexisting live state",json::object());
        if(reader.restoreRamfV3(argv[2])) {
            const auto found=reader.searchMemories("native v3 independent");
            if(found.size()!=1 || found[0]->id.empty() || found[0]->metadata["project"]!="RawrXD" ||
               found[0]->tags!="native,v3" || !found[0]->isPinned || found[0]->accessCount!=7) return 21;
        } else return 22;
        std::cout<<"RAMF_V3_READER=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "scope-v3"){
        AgenticMemorySystem writer;
        writer.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"access color blue",{{"scope","conversation-A"}});
        writer.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"access color red",{{"scope","conversation-B"}});
        if(!writer.persistRamfV3(argv[2])) return 25;
        AgenticMemorySystem reader;
        if(!reader.restoreRamfV3(argv[2])) return 26;
        if(reader.searchMemoriesInScope("access color","conversation-A").size()!=1 ||
           reader.searchMemoriesInScope("red","conversation-A").size()!=0 ||
           reader.searchMemoriesInScope("access color","conversation-B").size()!=1) return 27;
        std::cout<<"RAMF_V3_SCOPE_ISOLATION=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "semantic-v3"){
        AgenticMemorySystem source; const auto id=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"semantic fact",{{"scope","semantic"}});
        if(!source.persistRamfV3(argv[2])) return 41;
        std::ifstream in(argv[2],std::ios::binary); std::vector<char> raw((std::istreambuf_iterator<char>(in)),{}); in.close();
        std::vector<std::byte> image(raw.size()); if(!raw.empty()) std::memcpy(image.data(),raw.data(),raw.size());
        auto* header=reinterpret_cast<rawr::genesis::ramf_v3::Header*>(image.data());
        auto* descriptors=reinterpret_cast<rawr::genesis::ramf_v3::SectionDescriptor*>(image.data()+64);
        auto* generation=reinterpret_cast<rawr::genesis::ramf_v3::GenerationRecord*>(image.data()+descriptors[8].file_offset);
        generation->generation=0;
        descriptors[8].section_crc64=rawr::genesis::RamfCrc64Xz(image.data()+descriptors[8].file_offset,descriptors[8].byte_length);
        header->file_crc64=0; rawr::genesis::Crc64StreamContext crc{}; std::array<std::byte,8> zeros{};
        rawr::genesis::Genesis_RamfCrc64StreamInit(&crc); rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc,image.data(),36);
        rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc,zeros.data(),8); rawr::genesis::Genesis_RamfCrc64StreamUpdate(&crc,image.data()+44,image.size()-44);
        header->file_crc64=rawr::genesis::Genesis_RamfCrc64StreamFinal(&crc);
        const auto bad=std::string(argv[2])+".semantic-bad"; std::ofstream out(bad,std::ios::binary); out.write(reinterpret_cast<const char*>(image.data()),image.size()); out.close();
        if(source.restoreRamfV3(bad) || source.searchMemoriesInScope("semantic fact","semantic").size()!=1) return 42;
        std::filesystem::remove(bad); std::cout<<"RAMF_V3_SEMANTIC_REJECTION=PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "full-lifecycle-v3"){
        const std::filesystem::path path=argv[2];
        for(int cycle=0; cycle<100; ++cycle){
            AgenticMemorySystem source;
            const auto oldId=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"favorite color blue",{{"scope","conversation-A"}});
            const auto newId=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"favorite color red",{{"scope","conversation-A"}});
            auto* corrected=source.getMemory(newId); corrected->scopeId="conversation-A"; corrected->supersedesId=oldId; corrected->generation=2;
            const auto forgottenId=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"temporary fact",{{"scope","conversation-B"}});
            source.forgetMemory(forgottenId);
            if(!source.persistRamfV3(path)) return 50;
            AgenticMemorySystem restored;
            if(!restored.restoreRamfV3(path)) return 51;
            if(restored.searchMemoriesInScope("red","conversation-A").size()!=1 ||
               !restored.searchMemoriesInScope("blue","conversation-A").empty() ||
               !restored.searchMemoriesInScope("temporary","conversation-B").empty() ||
               !restored.searchMemoriesInScope("red","conversation-B").empty()) return 52;
            std::ifstream in(path,std::ios::binary); std::vector<char> raw((std::istreambuf_iterator<char>(in)),{}); in.close();
            if(raw.size()<10) return 53; raw[raw.size()-1]^=1;
            const auto bad=path.string()+".bad"; std::ofstream out(bad,std::ios::binary); out.write(raw.data(),raw.size()); out.close();
            if(restored.restoreRamfV3(bad) || restored.searchMemoriesInScope("red","conversation-A").size()!=1) return 54;
            std::filesystem::remove(bad);
        }
        std::cout<<"RAMF_V3_FULL_LIFECYCLE=100_OF_100_PASS\n"; return 0;
    }
    if(argc > 2 && std::string(argv[1]) == "campaign-v3"){
        const std::filesystem::path path=argv[2];
        AgenticMemorySystem source;
        const auto id=source.storeMemory(AgenticMemorySystem::MemoryType::Semantic,"campaign fact",{{"campaign",true}});
        source.storeMemory(AgenticMemorySystem::MemoryType::Procedural,"campaign strategy",{{"campaign",true}});
        auto* fact=source.getMemory(id); fact->tags="campaign"; fact->isPinned=true; fact->accessCount=11; fact->relevanceScore=0.875f;
        if(!source.persistRamfV3(path)) return 30;
        std::ifstream in(path,std::ios::binary); std::vector<char> bytes((std::istreambuf_iterator<char>(in)),{}); in.close();
        if(bytes.size()<1480) return 31;
        bytes[1472] ^= 1;
        const auto bad=path.string()+".bad"; std::ofstream out(bad,std::ios::binary); out.write(bytes.data(),bytes.size()); out.close();
        if(source.restoreRamfV3(bad) || source.getMemory(id)==nullptr || source.searchMemories("campaign fact").size()!=1) return 32;
        if(!source.restoreRamfV3(path) || source.searchMemories("campaign fact").size()!=1) return 33;
        AgenticMemorySystem::setRamfV3FailureAfter(0);
        if(source.restoreRamfV3(path) || source.searchMemories("campaign fact").size()!=1) return 37;
        AgenticMemorySystem::setRamfV3FailureAfter(1);
        if(source.restoreRamfV3(path) || source.searchMemories("campaign fact").size()!=1) return 38;
        AgenticMemorySystem::setRamfV3FailureAfter(-1);
        for(int cycle=0;cycle<100;++cycle){
            if(!source.persistRamfV3(path)) return 34;
            AgenticMemorySystem restarted;
            if(!restarted.restoreRamfV3(path)) return 35;
            const auto found=restarted.searchMemories("campaign fact");
            if(found.size()!=1 || found[0]->id!=id || found[0]->tags!="campaign" || !found[0]->isPinned || found[0]->accessCount!=11) return 36;
        }
        source.forgetMemory(id);
        if(!source.persistRamfV3(path)) return 39;
        AgenticMemorySystem forgotten;
        if(!forgotten.restoreRamfV3(path) || !forgotten.searchMemories("campaign fact").empty()) return 40;
        std::filesystem::remove(bad);
        std::cout<<"RAMF_V3_ROLLBACK=PASS\nRAMF_V3_RESTART_CYCLES=100\nRAMF_V3_TOMBSTONE=PASS\n"; return 0;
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
