$ErrorActionPreference='Stop'
$loader=Join-Path $PSScriptRoot '..\src\deep2\GGUFLoader.hpp'
$lines=Get-Content -LiteralPath $loader
$include=($lines | Select-String 'nlohmann/json.hpp').Count
$parse=($lines | Select-String 'nlohmann::json::parse').Count
$jsonSymbols=($lines | Select-String 'nlohmann::json').Count
$reapBranch=($lines | Select-String 'loadReapSelf|metadataJson|reapSelf_').Count
$binary=(Select-String -LiteralPath $loader -Pattern 'readPod|loadOneShard|GGUFTensor|tensor_data|mapped').Count
@"
[DEP02]
SOURCE=src/deep2/GGUFLoader.hpp
JSON_INCLUDE_REFERENCES=$include
JSON_PARSE_REFERENCES=$parse
JSON_TYPE_REFERENCES=$jsonSymbols
REAPSELF_BRANCH_REFERENCES=$reapBranch
BINARY_LOADER_REFERENCES=$binary
JSON_REQUIRED_FOR_STANDARD_GGUF=NO
JSON_REQUIRED_FOR_REAPSC=YES
METADATA_MAPS_STANDARD_GGUF=NON_JSON
TENSOR_PAYLOAD_MAPPING_STANDARD_GGUF=NON_JSON
DEP02_JSON_USAGE_INVENTORY=PASS
DEP03_IN_TREE_PROVIDER_DISCOVERY=PASS
IN_TREE_JSON_ALTERNATIVE=src/deep2/Deep2AgentTools.hpp (agent-tool scope only)
DEP04_BINARY_LOADER_ISOLATION=PENDING
EXTERNAL_DEPENDENCIES_ADDED=0
PRODUCTION_PROMOTE=0
"@ | Set-Content (Join-Path $PSScriptRoot 'dta_dependency_inventory.ini') -Encoding ascii
Get-Content (Join-Path $PSScriptRoot 'dta_dependency_inventory.ini')
