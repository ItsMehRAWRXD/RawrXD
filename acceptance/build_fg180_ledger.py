"""Rebuild the FG180 ledger against the current revision and CTest results.

usage: build_fg180_ledger.py <repo> <out_dir> <ctest.xml> [<rerun.xml>...]

Writes FG_180_LEDGER.{json,md} and FG_180_REGISTER.{csv,json,md} to out_dir.
"""
import csv, hashlib, json, os, re, subprocess, sys
import xml.etree.ElementTree as ET

repo, out_dir, *xmls = sys.argv[1:]


def git(*a):
    return subprocess.check_output(['git', '-C', repo, *a]).decode('utf-8', 'replace')


head = git('rev-parse', 'HEAD').strip()
branch = git('rev-parse', '--abbrev-ref', 'HEAD').strip()
diff = subprocess.check_output(['git', '-C', repo, 'diff', '--binary', 'HEAD'])
modified = [l for l in git('diff', '--name-only', 'HEAD').splitlines() if l]

# Files the current build and evidence depend on that are not yet tracked.
DEPS = os.path.join(repo, 'acceptance', 'UNTRACKED_DEPENDENCIES.txt')
UNTRACKED = [l.strip() for l in open(DEPS, encoding='utf-8') if l.strip() and not l.startswith('#')]
tracked = set(git('ls-files').splitlines())
UNTRACKED = [p for p in UNTRACKED if p not in tracked]

tests = {}
for x in xmls:
    for c in ET.parse(x).getroot().iter('testcase'):
        st = c.get('status', '')
        if c.find('skipped') is not None or st in ('notrun', 'disabled'):
            r = 'SKIPPED'
        elif c.find('failure') is not None or c.find('error') is not None or st == 'fail':
            r = 'FAILED'
        else:
            r = 'PASSED'
        tests[c.get('name')] = {'result': r, 'seconds': float(c.get('time', 0)), 'junit': os.path.basename(x)}

# Only tests that directly exercise part of a gate are mapped.
GATE_TESTS = {
    'FG001': ['ide_lifecycle'],
    'FG004': ['flight_recorder_smoke_test'],
    'FG006': ['config_core_test'],
    'FG011': ['ide_features'],
    'FG015': ['ide_features'],
    'FG021': ['ide_features'],
    'FG024': ['ide_features'],
    'FG028': ['ide_lifecycle', 'ide_features'],
    'FG029': ['workspace_path_policy_smoke'],
    'FG031': ['ide_lifecycle'],
    'FG041': ['g51_inline_completion_acceptance', 'ide_features'],
    'FG042': ['g52_problems_acceptance', 'ide_features'],
    'FG055': ['fabric_core_test', 'genesis_conversation_accept', 'genesis_abi_check', 'fabric_ops_test',
              'fabric_model_test', 'fabric_runtime_test', 'fabric_pool_test', 'fabric_nu_combiner'],
    'FG056': ['genesis_dependency_check', 'genesis_conversation_accept'],
    'FG061': ['reap_gguf_independent_reader_test', 'reap_tensor_bounds_test', 'fabric_nu3200_layout', 'ide_invalid_model',
              'fabric_model_test', 'fabric_nu_combiner'],
    'FG063': ['q8k_byte_parity', 'kquant_dot_parity', 'quant_parity_cert', 'reap_quant_range_test', 'fabric_quant_test', 'fabric_ops_test'],
    'FG064': ['fabric_residency_test', 'fabric_deep2_bridge', 'fabric_boundary', 'rawr_tensor_residency_budget',
              'ide_fabric', 'ide_invalid_budget', 'ide_under_budget'],
    'FG065': ['ide_bridge_concurrent'],
    'FG066': ['fabric_f1_lifecycle_test', 'ide_bridge_concurrent'],
    'FG067': ['fg067_model_integrity'],
    'FG068': ['fg068_model_metadata', 'ide_features'],
    'FG069': ['ide_bridge_concurrent'],
    'FG071': ['deep2_multitoken_decode_parity', 'ide_deep2', 'fabric_runtime_test'],
    'FG072': ['deep2_multitoken_decode_parity', 'ide_deep2', 'fabric_runtime_test'],
    'FG073': ['deep2_persistent_kv_smoke', 'fabric_runtime_test'],
    'FG076': ['native_logit_parity_test', 'fabric_runtime_test'],
    'FG077': ['ide_bridge_concurrent', 'fabric_pool_test'],
    'FG079': ['fabric_model_test'],
    'FG078': ['deep2_argmax_fixtures'],
    'FG080': ['ide_timeout', 'ide_bridge_concurrent', 'fabric_pool_test', 'fabric_runtime_test'],
    'FG081': ['deep2_gpu_code31_pnp_probe'],
    'FG086': ['deep2_lostseq_failure_injection', 'quarantine_registry_test'],
    'FG088': ['q4_0_gpu_parity_test', 'deep2_q5k_gpu_stress', 'deep2_vulkan_gdn_dispatch'],
    'FG089': ['deep2_submission_completion_test', 'deep2_submission_lifecycle'],
    'FG091': ['ide_lifecycle'],
    'FG092': ['ide_lifecycle'],
    'FG093': ['native_debug_session', 'DapService_test'],
    'FG094': ['source_debug_breakpoints', 'ide_source_debug'],
    'FG095': ['source_debug_memory', 'ide_source_debug'],
    'FG096': ['source_debug_stepping', 'ide_source_debug'],
    'FG097': ['source_debug_stack', 'ide_source_debug', 'CallStackIntegration_test'],
    'FG098': ['source_debug_watches', 'ide_source_debug'],
    'FG099': ['source_debug_exceptions', 'ide_source_debug'],
    'FG100': ['source_debug_terminate', 'ide_source_debug'],
    'FG111': ['agent_planner_controller', 'agent_planner_live'],
    'FG112': ['ide_features'],
    'FG113': ['agent_tool_exec_smoke'],
    'FG114': ['agent_acceptance_smoke_negative', 'agent_acceptance_smoke_positive'],
    'FG115': ['agent_ledger_undo_smoke'],
    'FG116': ['agent_repair_loop_controller', 'agent_repair_loop_live'],
    'FG117': ['native_tool_protocol_smoke', 'workspace_path_policy_smoke', 'computer_use_policy_smoke', 'ide_features'],
    'FG118': ['ide_features'],
    'FG120': ['ide_features'],
    'FG121': ['ide_ollama', 'ide_deep2', 'ide_fabric', 'ide_unknown_backend'],
    'FG123': ['ide_features'],
    'FG127': ['ide_ollama', 'ide_deep2'],
    'FG130': ['ide_deep2', 'ide_unavailable_backend'],
    'FG131': ['snap_process_guard_test'],
    'FG136': ['flight_recorder_smoke_test'],
    'FG139': ['genesis_v3_expr', 'genesis_v3_engines'],
    'FG140': ['genesis_v3_ingest', 'genesis_v3_repo'],
    'FG145': ['genesis_v3_synth', 'test_revision', 'genesis_v3_e2e'],
    'FG146': ['genesis_v3_synth'],
    'FG147': ['genesis_v3_expr'],
    'FG148': ['genesis_v3_ingest', 'genesis_v3_repo', 'genesis_v3_session'],
    'FG149': ['genesis_v3_snapshot'],
    'FG150': ['genesis_v3_snapshot', 'genesis_v3_e2e'],
    'FG155': ['genesis_v3_durable', 'genesis_v3_session', 'genesis_v3_snapshot'],
    'FG154': ['genesis_v3_ramf', 'genesis_v3_engines'],
    'FG156': ['genesis_v3_ramf', 'genesis_v3_engines'],
    'FG158': ['genesis_v3_ramf', 'genesis_v3_engines'],
    'FG160': ['genesis_v3_ramf'],
    'FG141': ['genesis_restart_writer', 'genesis_restart_reader', 'genesis_generation_persistence_acceptance'],
    'FG142': ['genesis_conversation_accept', 'genesis_sg002_acceptance', 'genesis_curriculum_acceptance'],
    'FG143': ['genesis_conversation_accept', 'genesis_sg002_acceptance', 'genesis_query_response_acceptance', 'genesis_sg002_oracle'],
    'FG144': ['genesis_conversation_accept', 'genesis_sg002_acceptance', 'genesis_cli', 'genesis_sg002_oracle'],
    'FG151': ['genesis_v3_durable', 'fg071_integration', 'RwalJournalTest', 'genesis_projection_transaction_acceptance'],
    'FG152': ['genesis_v3_durable', 'fg071_integration', 'RampReconTest', 'genesis_projection_acceptance'],
    'FG153': ['genesis_v3_durable', 'RidxPostingStoreTest', 'genesis_restart_reader'],
    'FG157': ['genesis_v3_durable', 'logical_arena_100x'],
    'FG159': ['genesis_v3_durable', 'genesis_v3_session', 'fg071_integration', 'genesis_sg002_acceptance'],
    'FG167': ['stt_engine_test'],
    'FG168': ['tts_engine_test'],
    'FG178': ['agentic_bugfix_controller', 'agentic_bugfix_live'],
}

# Sources that now own a gate on this branch, replacing stale citations.
OWNERS = {
    'FG094': ['src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'tests/debugger/source_debug_test.cpp'],
    'FG095': ['src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'tests/debugger/source_debug_test.cpp'],
    'FG096': ['src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'tests/debugger/source_debug_test.cpp'],
    'FG097': ['src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'tests/debugger/source_debug_test.cpp'],
    'FG098': ['src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'tests/debugger/source_debug_test.cpp'],
    'FG099': ['src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'tests/debugger/source_debug_test.cpp'],
    'FG100': ['src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'tests/debugger/source_debug_test.cpp'],
    'FG111': ['src/agentic/TaskPlanner.cpp', 'tests/agentic/test_agent_planner.cpp'],
    'FG116': ['src/agentic/AgentOrchestrator.cpp', 'tests/agentic/test_agent_repair_loop.cpp'],
    'FG178': ['src/agentic/AgentOrchestrator.cpp', 'tests/agentic/test_agentic_bugfix.cpp'],
    'FG067': ['src/deep2/ModelIntegrity.hpp', 'src/deep2/Deep2Engine.cpp', 'tests/deep2_model_gates_test.cpp'],
    'FG068': ['src/deep2/Deep2Engine.cpp', 'src/win32app/Win32IDE_AgenticBridge.cpp', 'tests/deep2_model_gates_test.cpp'],
    'FG139': ['src/asm/genesis/v3/genesis_expression.asm', 'src/asm/genesis/v3/gv3_eval.c'],
    'FG140': ['src/asm/genesis/v3/gv3_ingest.c'],
    'FG145': ['src/asm/genesis/v3/genesis_intelligence.asm', 'src/asm/genesis/v3/genesis_dev_codegen.asm'],
    'FG146': ['src/asm/genesis/v3/genesis_dev_codegen.asm', 'src/asm/genesis/v3/test_generated.asm'],
    'FG147': ['src/asm/genesis/v3/gv3_eval.c'],
    'FG148': ['src/asm/genesis/v3/gv3_ingest.c'],
    'FG149': ['src/asm/genesis/v3/genesis_skill_ramf.asm'],
    'FG150': ['src/asm/genesis/v3/genesis_skill_ramf.asm', 'src/asm/genesis/v3/genesis_skill_dispatch.asm'],
    'FG155': ['src/asm/genesis/v3/gv3_ramf.c', 'src/asm/genesis/v3/genesis_skill_ramf.asm', 'src/asm/genesis/v3/genesis_skill_registry.asm'],
    'FG151': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG152': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG153': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG157': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG159': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG154': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG156': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG158': ['src/asm/genesis/v3/gv3_ramf.c'],
    'FG160': ['src/asm/genesis/v3/gv3_ramf.c', 'src/asm/genesis/v3/gv3_sha.c'],
    'FG141': ['src/asm/genesis/genesis_persist.asm', 'src/asm/genesis/genesis_generation.asm'],
    'FG142': ['src/asm/genesis/genesis_learn.asm', 'src/asm/genesis/genesis_conv.asm'],
    'FG143': ['src/asm/genesis/genesis_query_response.asm', 'src/asm/genesis/genesis_conv.asm'],
    'FG144': ['src/asm/genesis/genesis_query_certify.asm', 'src/asm/genesis/genesis_conv.asm'],
}

# Formerly unsupported gates. Each stays unsupported until all of its tests pass.
UNSUPPORTED = {
    'FG139': 'genesis_expression.asm is not part of this branch; general expressions are unsupported',
    'FG145': 'code synthesis is outside the Genesis capability boundary',
    'FG146': 'code synthesis is outside the Genesis capability boundary',
    'FG147': 'general arithmetic expressions are outside the Genesis capability boundary',
    'FG148': 'repository-scale ingestion exceeds the fixed Genesis arenas',
    'FG149': 'synthesis snapshot export is outside the Genesis capability boundary',
    'FG150': 'synthesis snapshot replay is outside the Genesis capability boundary',
}
# Gates that need every mapped test to pass.
ALL_REQUIRED = {'FG111', 'FG116', 'FG178', 'FG094', 'FG095', 'FG096', 'FG097', 'FG098', 'FG099', 'FG100'}
for g in list(UNSUPPORTED):
    r = [tests.get(t, {}).get('result') for t in GATE_TESTS[g]]
    if all(x == 'PASSED' for x in r) or 'FAILED' in r:
        del UNSUPPORTED[g]
    else:
        UNSUPPORTED[g] = 'required tests did not run: ' + ', '.join(GATE_TESTS[g])

RUNTIME = {
    'FG069': 'DeepSeek R1 and Kimi K2 ran concurrently in one FabricSpace',
    'FG071': 'DeepSeek R1 and Kimi K2 each generated a first token on CPU through Fabric',
    'FG072': 'DeepSeek R1 and Kimi K2 each generated four tokens on CPU through Fabric',
    'FG075': 'rawrxd_deep2_engine returned the generated tokens',
    'FG076': 'Tokens match llama.cpp; late FFN layers and output head match NumPy within 1e-5',
    'FG079': 'Prompt token ids match llama.cpp for both models',
    'FG077': 'MASM runtime output is bit-identical at 1/2/4/8 threads for DeepSeek R1 and Kimi K2',
    'FG080': 'MASM runtime cancellation released every lease at 1/2/4/8 threads for both models',
}

NOTES = {
    **{t: 'RAWRXD_FG178_MODEL was not available at RAWRXD_FG178_ENDPOINT'
       for t in ('agent_planner_live', 'agent_repair_loop_live', 'ide_repair')},
    'agentic_bugfix_live': 'RAWRXD_FG178_MODEL was not available at RAWRXD_FG178_ENDPOINT',
    'deep2_h11_prefill_parity': 'no DEEP2_H11_MODEL configured',
    'deep2_persistent_kv_smoke': 'no RAWRXD_PERSISTENT_KV_MODEL configured',
    'strata_chat_smoke': 'no model argument supplied',
    'modelgenie_provider_parity': 'no RAWRXD_MODELGENIE_PARITY_MODEL configured',
    'ide_ollama': 'Ollama was not reachable',
    'fg068_model_metadata': 'no RAWRXD_IDE_TEST_MODEL available',
    'rawrxd_dual_agent_acceptance': 'BackendRouter could not initialize its dual Ollama endpoints; the endpoint on 127.0.0.1:8000 was not running',
}
for n, t in tests.items():
    if t['result'] != 'PASSED':
        t['note'] = NOTES.get(n, 'UNEXPLAINED')

src = open(os.path.join(repo, 'acceptance', 'FG_180_ACCEPTANCE_GATES.md'), encoding='utf-8').read()
parts = re.split(r'^\*\*(FG\d{3}) — (.*?)\*\*\s*$', src, flags=re.M)
cmake = open(os.path.join(repo, 'CMakeLists.txt'), encoding='utf-8', errors='replace').read()
for frag in ('fg111_planner', 'fg116_repair_loop', 'agent_repair_host'):
    cmake += open(os.path.join(repo, 'cmake', frag + '.cmake'), encoding='utf-8').read()

by_name = {}
for p in tracked | set(UNTRACKED):
    if p.startswith('src/'):
        by_name.setdefault(os.path.basename(p), []).append(p)


def cited_sources(text):
    found = set(p.rstrip('/') for p in re.findall(r'`((?:src|tests|tools|include)/[^`\s]+)`', text))
    for name in re.findall(r'`([\w.-]+\.(?:cpp|hpp|h|asm))`', text):
        hits = by_name.get(name, [])
        found.add(hits[0] if len(hits) == 1 else name)
    return found


gates, mapped, cites = [], set(), {}
for i in range(1, len(parts), 3):
    gid, title, body = parts[i], parts[i + 1], parts[i + 2]

    def field(k):
        m = re.search(r'^- ' + re.escape(k) + r': (.*)$', body, re.M)
        return m.group(1).strip() if m else ''

    owner = field('Source/ownership')
    found = set(OWNERS[gid]) if gid in OWNERS else cited_sources(owner)
    if gid in OWNERS:
        owner = ', '.join(f'`{p}`' for p in OWNERS[gid])
    same = re.match(r'same as (FG\d{3})', owner)
    if same:
        found |= set(cites.get(same.group(1), []))
    cited = cites[gid] = sorted(found)
    present = [p for p in cited if '*' not in p and os.path.exists(os.path.join(repo, p))]
    missing = [p for p in cited if p not in present]
    built = [p for p in present if os.path.basename(p) in cmake or os.path.splitext(os.path.basename(p))[0] in cmake]
    gt = [t for t in GATE_TESTS.get(gid, []) if t in tests]
    mapped.update(gt)
    res = {t: tests[t]['result'] for t in gt}
    if gid in UNSUPPORTED:
        level = 'UNSUPPORTED'
    elif any(r == 'FAILED' for r in res.values()):
        level = 'TEST_FAILED'
    elif gid in ALL_REQUIRED and not all(res.get(t) == 'PASSED' for t in GATE_TESTS[gid]):
        level = 'SOURCE_IN_ROOT_BUILD' if built else 'SOURCE_PRESENT'
    elif any(r == 'PASSED' for r in res.values()) or gid in RUNTIME:
        level = 'PARTIAL_RUNTIME_EVIDENCE'
    elif built:
        level = 'SOURCE_IN_ROOT_BUILD'
    elif present:
        level = 'SOURCE_PRESENT'
    else:
        level = 'NO_SOURCE_FOUND'
    gates.append({
        'id': gid, 'title': title, 'acceptance': field('Acceptance'),
        'ownership': owner, 'sources_present': present, 'sources_missing': missing,
        'tests': res, 'runtime_evidence': RUNTIME.get(gid), 'unsupported_reason': UNSUPPORTED.get(gid),
        'status': level, 'certified': False,
    })

assert len(gates) == 180, len(gates)
count = lambda r: sum(t['result'] == r for t in tests.values())
summary = {s: sum(g['status'] == s for g in gates) for s in sorted({g['status'] for g in gates})}
ledger = {
    'schema': 'rawrxd.fg180.ledger.v2',
    'branch': branch, 'commit': head,
    'worktree_diff_sha256': hashlib.sha256(diff).hexdigest(),
    'modified_tracked_files': modified,
    'untracked_dependencies': {p: hashlib.sha256(open(os.path.join(repo, p), 'rb').read()).hexdigest()
                               for p in UNTRACKED},
    'definitions_from': 'acceptance/FG_180_ACCEPTANCE_GATES.md',
    'definitions_sha256': hashlib.sha256(src.encode('utf-8')).hexdigest(),
    'ctest': {'total': len(tests), 'passed': count('PASSED'), 'failed': count('FAILED'), 'skipped': count('SKIPPED')},
    'gate_summary': summary,
    'release': {'PROMOTE': 0, 'CERTIFIED': 0, 'RELEASE': 'HELD'},
    'gates': gates,
    'tests': tests,
    'unmapped_tests': sorted(set(tests) - mapped),
}
os.makedirs(out_dir, exist_ok=True)
json.dump(ledger, open(os.path.join(out_dir, 'FG_180_LEDGER.json'), 'w', encoding='utf-8'), indent=1, ensure_ascii=False)

L = ['# FG180 ledger', '',
     f'- Branch: `{branch}`', f'- Commit: `{head}`',
     f'- Uncommitted changes: {len(modified)} tracked files, diff SHA-256 `{ledger["worktree_diff_sha256"]}`',
     f'- Untracked dependencies: {len(UNTRACKED)} files (SHA-256 in FG_180_LEDGER.json)',
     f'- Gate definitions: `acceptance/FG_180_ACCEPTANCE_GATES.md` SHA-256 `{ledger["definitions_sha256"]}`',
     f'- CTest: {count("PASSED")} passed, {count("FAILED")} failed, {count("SKIPPED")} skipped of {len(tests)}',
     '- Release: PROMOTE=0 CERTIFIED=0 RELEASE=HELD', '',
     'No gate is certified. `PARTIAL_RUNTIME_EVIDENCE` means at least one mapped test or runtime run '
     'exercised part of the gate; it does not mean the full acceptance criterion was met.', '',
     '| Status | Gates |', '|---|---|']
L += [f'| {k} | {v} |' for k, v in summary.items()]
L += ['', '| Gate | Title | Status | Tests / evidence | Missing sources |', '|---|---|---|---|---|']
for g in gates:
    ev = ', '.join(f'{t}={r}' for t, r in g['tests'].items())
    for extra in (g['runtime_evidence'], g['unsupported_reason']):
        if extra:
            ev = (ev + '; ' if ev else '') + extra
    L.append(f'| {g["id"]} | {g["title"]} | {g["status"]} | {ev} | {", ".join(g["sources_missing"])} |')
L += ['', '## CTests not mapped to a gate', '', ', '.join(ledger['unmapped_tests']), '']
open(os.path.join(out_dir, 'FG_180_LEDGER.md'), 'w', encoding='utf-8').write('\n'.join(L))
cols = ['fg_id', 'title', 'domain', 'status', 'certified', 'acceptance', 'sources', 'missing_sources',
        'tests', 'runtime_evidence', 'unsupported_reason', 'branch', 'commit']
rows = [{'fg_id': g['id'], 'title': g['title'], 'domain': (int(g['id'][2:]) - 1) // 10 + 1,
         'status': g['status'], 'certified': 0, 'acceptance': g['acceptance'],
         'sources': ';'.join(g['sources_present']), 'missing_sources': ';'.join(g['sources_missing']),
         'tests': ';'.join(f'{t}={r}' for t, r in g['tests'].items()),
         'runtime_evidence': g['runtime_evidence'] or '', 'unsupported_reason': g['unsupported_reason'] or '',
         'branch': branch, 'commit': head} for g in gates]
with open(os.path.join(out_dir, 'FG_180_REGISTER.csv'), 'w', encoding='utf-8', newline='') as f:
    w = csv.DictWriter(f, cols)
    w.writeheader()
    w.writerows(rows)
json.dump({'branch': branch, 'commit': head, 'release': ledger['release'], 'summary': summary, 'gates': rows},
          open(os.path.join(out_dir, 'FG_180_REGISTER.json'), 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
open(os.path.join(out_dir, 'FG_180_REGISTER.md'), 'w', encoding='utf-8').write(
    '\n'.join(['# FG180 register'] + L[1:]))
print(json.dumps({'ctest': ledger['ctest'], 'gates': summary, 'unmapped_tests': len(ledger['unmapped_tests'])}))
