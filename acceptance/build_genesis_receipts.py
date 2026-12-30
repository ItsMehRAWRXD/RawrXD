"""Run the Genesis CTest suite and write one receipt per test.

usage: build_genesis_receipts.py <repo> <build_dir> <out_dir> [config]
"""
import datetime, hashlib, json, os, subprocess, sys
import xml.etree.ElementTree as ET

repo, build, out = (os.path.abspath(p) for p in sys.argv[1:4])
config = sys.argv[4] if len(sys.argv) > 4 else 'Release'
os.makedirs(out, exist_ok=True)

G = 'src/asm/genesis/'
V = G + 'v3/'
T = 'tests/genesis_v3_test.py'
SOURCES = {
    'genesis_cli': [G + 'genesis_main.asm', G + 'genesis_query_certify.asm'],
    'genesis_conversation_accept': ['genesis_conversation_accept.asm', G + 'genesis_conv.asm'],
    'genesis_cert_harness': [G + 'genesis_cert_harness.asm'],
    'genesis_creative_codec_test': [G + 'test_creative_codec.asm', G + 'genesis_creative_property.asm'],
    'genesis_rawr': [G + 'rawr.asm'],
    'genesis_gcf_accept': [G + 'gcf_state_accept.asm', G + 'gcf_acceptance.asm'],
    'genesis_dependency_check': ['tests/genesis_dependency_check.ps1'],
    'genesis_abi_check': ['tests/masm_abi_check.py'],
    'genesis_sg002_oracle': ['tests/genesis_sg002_oracle.py', G + 'genesis_query_certify.asm'],
    'genesis_v3_engines': ['tests/genesis_v3_engines.py', V + 'gv3_api.def'],
    'genesis_v3_expr': [T, V + 'gv3_eval.c', V + 'genesis_expression.asm'],
    'genesis_v3_synth': [T, V + 'genesis_intelligence.asm', V + 'genesis_dev_codegen.asm', V + 'test_generated.asm'],
    'genesis_v3_snapshot': [T, V + 'genesis_skill_ramf.asm', V + 'genesis_skill_registry.asm', V + 'genesis_skill_dispatch.asm'],
    'genesis_v3_ingest': [T, V + 'gv3_ingest.c'],
    'genesis_v3_repo': [T, V + 'gv3_ingest.c'],
    'genesis_v3_ramf': [T, V + 'gv3_ramf.c', V + 'gv3_sha.c', G + 'genesis_main.asm'],
    'genesis_v3_engine': [T, V + 'gv3_engine.c', V + 'gv3_sha.c', V + 'genesis_epistemic_persist.asm', V + 'genesis_side_tables.asm'],
    'genesis_v3_durable': [T, V + 'gv3_ramf.c', V + 'gv3_util.c', V + 'genesis_skill_ramf.asm'],
    'genesis_v3_session': [T, V + 'gv3_engine.c', V + 'gv3_ingest.c', V + 'gv3_cli.c', V + 'gv3_ramf.c'],
    'genesis_v3_e2e': [T, V + 'gv3_cli.c', G + 'genesis_main.asm'],
    **{h: [V + h + '.asm'] for h in ('genesis_closure_test', 'genesis_frontier_b01_test', 'genesis_frontier_b02_test',
                                     'genesis_frontier_b03_test', 'genesis_frontier_b04_test',
                                     'genesis_epistemic_persist_harness', 'genesis_side_tables_harness', 'test_revision')},
    'genesis_beaconism_bridge_test': ['tests/genesis_beaconism_bridge_test.cpp', G + 'genesis_beaconism_bridge.asm'],
}
GATES = {
    'genesis_restart_writer': ['FG141'], 'genesis_restart_reader': ['FG141', 'FG153'],
    'genesis_generation_persistence_acceptance': ['FG141'],
    'genesis_conversation_accept': ['FG055', 'FG056', 'FG142', 'FG143', 'FG144'],
    'genesis_sg002_acceptance': ['FG142', 'FG143', 'FG144', 'FG159'],
    'genesis_curriculum_acceptance': ['FG142'], 'genesis_query_response_acceptance': ['FG143'],
    'genesis_cli': ['FG144'], 'genesis_projection_transaction_acceptance': ['FG151'],
    'genesis_projection_acceptance': ['FG152'], 'genesis_dependency_check': ['FG056'],
    'genesis_abi_check': ['FG055'],
    'genesis_sg002_oracle': ['FG143', 'FG144'],
    'genesis_v3_expr': ['FG139', 'FG147'], 'genesis_v3_synth': ['FG145', 'FG146'],
    'genesis_v3_snapshot': ['FG149', 'FG150', 'FG155'],
    'genesis_v3_ingest': ['FG140', 'FG148'], 'genesis_v3_repo': ['FG140', 'FG148'],
    'genesis_v3_ramf': ['FG154', 'FG156', 'FG158', 'FG160'],
    'genesis_v3_engines': ['FG154', 'FG156', 'FG158'],
    'genesis_v3_durable': ['FG151', 'FG152', 'FG153', 'FG155', 'FG157', 'FG159'],
    'genesis_v3_session': ['FG148', 'FG155', 'FG159'],
    'genesis_v3_e2e': ['FG145', 'FG150'], 'test_revision': ['FG145'],
}


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def git(*a):
    return subprocess.check_output(['git', '-C', repo, *a])


ctest = ['ctest', '--test-dir', build, '-C', config, '-L', 'genesis']
listing = json.loads(subprocess.check_output(ctest + ['--show-only=json-v1']))['tests']
junit = os.path.join(out, 'genesis_ctest.xml')
rc = subprocess.run(ctest + ['--output-junit', junit, '--test-output-size-passed', '65536', '-j', '4'], stdout=subprocess.DEVNULL).returncode
results = {}
for c in ET.parse(junit).getroot().iter('testcase'):
    o = c.find('system-out')
    results[c.get('name')] = (c.get('status'), float(c.get('time', 0)), o.text if o is not None and o.text else '')

head = git('rev-parse', 'HEAD').decode().strip()
branch = git('rev-parse', '--abbrev-ref', 'HEAD').decode().strip()
diff = hashlib.sha256(git('diff', '--binary', 'HEAD')).hexdigest()
stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

receipts = []
for t in listing:
    name = t['name']
    cmd = t.get('command', [])
    exe = cmd[0] if cmd else ''
    srcs = SOURCES.get(name, [f'tests/{name}.asm'])
    if srcs[0].endswith(('.ps1', '.py')):
        exe = os.path.join(repo, srcs[0])
    for s in srcs:
        if not os.path.isfile(os.path.join(repo, s)):
            sys.exit(f'{name}: missing source {s}')
    if not os.path.isfile(exe):
        sys.exit(f'{name}: missing executable {exe}')
    status, secs, output = results.get(name, ('notrun', 0.0, ''))
    driven = [c for c in cmd[1:] if c.lower().endswith(('.exe', '.dll')) and os.path.isfile(c)]
    receipts.append({
        'ctest': name, 'gates': GATES.get(name, []),
        'sources': {s: sha(os.path.join(repo, s)) for s in srcs},
        'executable': exe, 'executable_sha256': sha(exe), 'command': cmd,
        'driven_binaries': {c: sha(c) for c in driven},
        'result': 'PASSED' if status == 'run' else status.upper(), 'seconds': secs,
        'output': output, 'branch': branch, 'commit': head, 'worktree_diff_sha256': diff,
        'captured_utc': stamp,
    })

modules = {}
for d, _, files in os.walk(os.path.join(repo, 'src', 'asm', 'genesis')):
    for f in files:
        if f.endswith(('.asm', '.inc', '.c', '.h', '.def', '.tsv')) or os.path.basename(d) == 'fixtures':
            p = os.path.join(d, f)
            modules[os.path.relpath(p, repo).replace('\\', '/')] = sha(p)

sg = next(r for r in receipts if r['ctest'] == 'genesis_sg002_acceptance')
checks = {l[7:].strip(): True for l in sg['output'].splitlines() if l.startswith('[PASS] ')}
doc = {
    'schema': 'rawrxd.genesis.receipts.v1', 'branch': branch, 'commit': head,
    'worktree_diff_sha256': diff, 'config': config, 'captured_utc': stamp,
    'ctest_exit': rc, 'passed': sum(r['result'] == 'PASSED' for r in receipts), 'total': len(receipts),
    'sg002_checks': sorted(checks), 'modules': dict(sorted(modules.items())), 'receipts': receipts,
    'release': {'PROMOTE': 0, 'CERTIFIED': 0, 'RELEASE': 'HELD'},
}
path = os.path.join(out, 'GENESIS_RECEIPTS.json')
with open(path, 'w', encoding='utf-8', newline='\n') as f:
    json.dump(doc, f, indent=1)
with open(path + '.sha256', 'w', encoding='utf-8', newline='\n') as f:
    f.write(f'{sha(path)}  GENESIS_RECEIPTS.json\n')
print(f'genesis passed={doc["passed"]}/{doc["total"]} sg002_checks={len(checks)} receipt={path}')
sys.exit(0 if rc == 0 and doc['passed'] == doc['total'] else 1)
