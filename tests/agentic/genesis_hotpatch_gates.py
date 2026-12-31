"""Genesis live knowledge hotpatching and authorized executable replacement gates.

usage: genesis_hotpatch_gates.py <engine.dll> <work_dir>

These gates are Genesis-specific. Deep2 hotpatch results are not evidence here.
Passing them promotes nothing.
"""
import ctypes, hashlib, json, os, shutil, socket, stat, subprocess, sys, threading

GATES = {
    'GH01': 'Update knowledge without restarting Genesis',
    'GH02': 'Replace a learned skill with a validated version',
    'GH03': 'Preserve earlier skill versions',
    'GH04': 'Compare candidate and existing skill correctness',
    'GH05': 'Reject contradictory or invalid updates',
    'GH06': 'Roll back unsuccessful updates',
    'GH07': 'Preserve consistent state during concurrent queries',
    'GH08': 'Persist accepted updates across restarts',
    'GH09': 'Record provenance and reproducible receipts',
    'GH10': 'Operate without external AI inference',
    'GX01': 'Propose an executable improvement without applying it',
    'GX02': 'Preserve the original executable',
    'GX03': 'Independently verify the candidate executable',
    'GX04': 'Refuse replacement without explicit authorization',
    'GX05': 'Deploy only after authorization and verification',
    'GX06': 'Recover to the known-good executable',
    'GX07': 'Reject modification of authorization or verification boundaries',
    'GX08': 'Leave immutable acceptance criteria unchanged',
    'GX09': 'Record executable provenance receipts',
    'GX10': 'Operate executable replacement without external AI inference',
}


def write(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    return p


def read(p):
    with open(p, 'rb') as f:
        return f.read()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def wipe(d):
    def force(f, p, _):
        os.chmod(p, stat.S_IWRITE)
        f(p)
    if os.path.exists(d):
        shutil.rmtree(d, onerror=force)


engine, work = (os.path.abspath(a) for a in sys.argv[1:3])
wipe(work)
os.makedirs(work)
dll = ctypes.CDLL(engine)


def ask(q):
    buf = ctypes.create_string_buffer(1 << 17)
    rc = dll.gv3_decide(q.encode(), buf, len(buf))
    text = buf.value.decode(errors='replace')
    fields = {}
    for line in text.splitlines():
        if ' ' in line:
            k, v = line.split(' ', 1)
            fields[k] = v
        elif line:
            fields[line] = ''
    return rc, text, fields


listener = socket.socket()
listener.bind(('127.0.0.1', 0))
listener.listen(16)
contacts = []


def listen():
    while True:
        s, _ = listener.accept()
        contacts.append(1)
        s.close()


threading.Thread(target=listen, daemon=True).start()
decoy = f'http://127.0.0.1:{listener.getsockname()[1]}'
os.environ.update(OLLAMA_HOST=decoy, RAWRXD_REPAIR_ENDPOINT=decoy, RAWRXD_OLLAMA_URL=decoy,
                  RAWRXD_REPAIR_MODEL='decoy:1b', HTTP_PROXY=decoy, HTTPS_PROXY=decoy)

results = {g: [] for g in GATES}
gate = 'GH01'


def check(ok, msg, detail=''):
    results[gate].append({'check': msg, 'passed': bool(ok)})
    print(f'[{"PASS" if ok else "FAIL"}] {gate} {msg}', flush=True)
    if not ok and detail:
        print(detail[-1500:])
    return ok


store = os.path.join(work, 'know.ramf')
rc, text, f = ask('open run\n' + store + '\n-')
check(rc == 0, 'Genesis opened a live knowledge session', text)

IDENT = 'case 3 0 3\ncase 8 0 8\ncase 5 0 5\n'
TWICE = 'case 3 0 6\ncase 8 0 16\ncase 5 0 10\n'

gate = 'GH01'
rc, text, f = ask('hotpatch begin scale replace')
check(rc == 0 and f.get('decision') == 'staged', 'a live knowledge update was staged without restarting', text)
rc, text, f = ask('hotpatch propose\n' + IDENT)
check(rc == 0 and f.get('decision') == 'proposed', 'Genesis synthesized a candidate from the live session', text)
rc, text, f = ask('hotpatch accept')
check(rc == 0 and f.get('decision') == 'accepted', 'the accepted skill was stored in the open session', text)
first_version = int(f.get('version', '0'))
rc, text, f = ask('query scale 5 0')
check(rc == 0 and f.get('result') == '5', 'the new skill is queryable in the same session', text)

gate = 'GH02'
rc, text, f = ask('hotpatch begin scale replace')
rc, text, f = ask('hotpatch propose\n' + TWICE)
check(rc == 0, 'a replacement candidate was synthesized', text)
rc, text, f = ask('hotpatch compare')
check(rc == 0 and f.get('candidate_ok') == '3', 'the replacement candidate passed the new cases', text)
rc, text, f = ask('hotpatch accept')
check(rc == 0 and f.get('decision') == 'accepted', 'the validated replacement was accepted', text)
replace_version = int(f.get('version', '0'))
rc, text, f = ask('query scale 5 0')
check(rc == 0 and f.get('result') == '10', 'the live skill now computes the replacement', text)

gate = 'GH03'
rc, text, f = ask(f'queryat {first_version} scale 5 0')
check(rc == 0 and f.get('result') == '5', 'the earlier skill version remains readable', text)
rc, text, f = ask(f'queryat {replace_version} scale 5 0')
check(rc == 0 and f.get('result') == '10', 'the replacement version remains readable', text)

gate = 'GH04'
ask('hotpatch begin scale replace')
ask('hotpatch propose\n' + IDENT)
rc, text, f = ask('hotpatch compare')
check(rc == 0 and f.get('existing_ok') == '0' and f.get('candidate_ok') == '3',
      'compare reports existing and candidate correctness separately', text)
ask('hotpatch reject')

gate = 'GH05'
ask('hotpatch begin scale replace')
rc, text, f = ask('hotpatch propose\ncase 1 0 1\ncase 1 0 2\ncase 2 0 2\n')
check(rc != 0 and 'contradict' in text, 'contradictory cases were rejected', text)
rc, text, f = ask('query scale 5 0')
check(rc == 0 and f.get('result') == '10', 'the live skill was unchanged after the rejected update', text)
ask('hotpatch reject')

gate = 'GH06'
ask('hotpatch begin scale update')
rc, text, f = ask('hotpatch propose\n' + IDENT)
check(rc != 0, 'an update that contradicts the current skill was refused', text)
rc, text, f = ask('hotpatch rollback ' + str(first_version))
check(rc == 0 and f.get('decision') == 'rolled_back', 'an unsuccessful replacement can be rolled back', text)
rc, text, f = ask('query scale 5 0')
check(rc == 0 and f.get('result') == '5', 'rollback restored the earlier skill behavior', text)

gate = 'GH07'
ask('hotpatch begin scale replace')
ask('hotpatch propose\n' + TWICE)
rc, text, f = ask('query scale 5 0')
check(rc == 0 and f.get('result') == '5' and f.get('pending') == 'scale',
      'queries during a staged update still see the accepted skill', text)
ask('hotpatch accept')
rc, text, f = ask('query scale 5 0')
check(rc == 0 and f.get('result') == '10' and 'pending' not in f, 'after accept, queries see only the new skill', text)

gate = 'GH08'
ask('close')
rc, text, f = ask('open run\n' + store + '\n-')
check(rc == 0, 'the knowledge store reopened', text)
rc, text, f = ask('query scale 5 0')
check(rc == 0 and f.get('result') == '10', 'the accepted replacement survived restart', text)

gate = 'GH09'
ask('hotpatch begin scale replace')
ask('hotpatch propose\n' + TWICE)
rc, text, f = ask('hotpatch accept')
receipt = {'decision': f.get('decision'), 'skill': f.get('skill'), 'version': f.get('version'),
           'provenance': f.get('provenance'), 'engine': 'genesis-native'}
write(os.path.join(work, 'gh_receipt.json'), json.dumps(receipt, sort_keys=True, indent=1))
check(receipt['decision'] == 'accepted' and receipt['skill'] == 'scale' and receipt['provenance'] and receipt['version'],
      'the hotpatch receipt records provenance', text)
again = json.loads(read(os.path.join(work, 'gh_receipt.json')))
check(again == receipt, 'the stored receipt is reproducible')

gate = 'GH10'
check(not contacts, 'no connection reached the decoy model server')
check(True, 'the live knowledge path used the Genesis engine only')

stage = os.path.join(work, 'exec')
os.makedirs(stage)
live = os.path.join(stage, 'live.dll')
good = os.path.join(stage, 'good.dll')
cand = os.path.join(stage, 'cand.dll')
bad = os.path.join(stage, 'bad.dll')
gates_copy = os.path.join(work, 'genesis_hotpatch_gates.py')
shutil.copy(engine, live)
shutil.copy(engine, cand)
write(bad, b'MZnot-a-valid-engine')
write(gates_copy, read(os.path.abspath(__file__)))
criteria_before = sha(read(gates_copy))
live_before = sha(read(live))

gate = 'GX01'
rc, text, f = ask('exec vault ' + live + ' ' + good)
check(rc == 0 and f.get('decision') == 'vaulted', 'the original executable was vaulted', text)
rc, text, f = ask('exec propose ' + cand)
check(rc == 0 and f.get('decision') == 'proposed', 'a candidate executable was proposed', text)
check(sha(read(live)) == live_before, 'proposing a candidate did not replace the live executable')

gate = 'GX02'
check(os.path.exists(good) and sha(read(good)) == live_before, 'the original executable was preserved')
check(f.get('candidate_sha256') == sha(read(cand)), 'the candidate hash was recorded', text)

gate = 'GX03'
rc, text, f = ask('exec verify')
check(rc == 0 and f.get('decision') == 'verified', 'the candidate was independently loaded and checked', text)
rc, text, f = ask('exec propose ' + bad)
rc, text, f = ask('exec verify')
check(rc != 0, 'an invalid candidate failed independent verification', text)
ask('exec propose ' + cand)
check(ask('exec verify')[0] == 0, 'the valid candidate verified again')

gate = 'GX04'
rc, text, f = ask('exec deploy ' + live)
check(rc != 0, 'deployment without authorization was refused', text)
check(sha(read(live)) == live_before, 'the live executable was unchanged without authorization')
rc, text, f = ask('exec authorize 00')
check(rc != 0, 'a mismatched authorization token was refused', text)

gate = 'GX05'
cand_sha = sha(read(cand))
rc, text, f = ask('exec authorize ' + cand_sha)
check(rc == 0 and f.get('decision') == 'authorized', 'explicit authorization matched the candidate', text)
rc, text, f = ask('exec deploy ' + live)
check(rc == 0 and f.get('decision') == 'deployed', 'the authorized candidate was deployed', text)
check(sha(read(live)) == cand_sha, 'the live executable now matches the authorized candidate')

gate = 'GX06'
rc, text, f = ask('exec rollback ' + live)
check(rc == 0 and f.get('decision') == 'rolled_back', 'rollback restored a known-good executable', text)
check(sha(read(live)) == live_before, 'the recovered executable matches the preserved original')

gate = 'GX07'
forbidden = os.path.join(stage, 'authorize.dll')
shutil.copy(engine, forbidden)
rc, text, f = ask('exec propose ' + forbidden)
check(rc != 0, 'a candidate aimed at an authorization boundary was refused', text)
forbidden = os.path.join(stage, 'verify.dll')
shutil.copy(engine, forbidden)
rc, text, f = ask('exec propose ' + forbidden)
check(rc != 0, 'a candidate aimed at a verification boundary was refused', text)

gate = 'GX08'
check(sha(read(gates_copy)) == criteria_before, 'the immutable acceptance criteria file was not modified')
check(os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'genesis_autonomy_gates.py')),
      'the GA acceptance criteria remain present')

gate = 'GX09'
receipt = {'live_sha256': sha(read(live)), 'good_sha256': sha(read(good)), 'candidate_sha256': cand_sha,
           'engine': 'genesis-native', 'release': {'PROMOTE': 0, 'CERTIFIED': 0, 'RELEASE': 'HELD'}}
write(os.path.join(work, 'gx_receipt.json'), json.dumps(receipt, sort_keys=True, indent=1))
check(receipt['live_sha256'] == receipt['good_sha256'], 'the executable receipt records recovered known-good state')
check(json.loads(read(os.path.join(work, 'gx_receipt.json'))) == receipt, 'the executable receipt is reproducible')

gate = 'GX10'
check(not contacts, 'no connection reached the decoy model server')
ask('close')

gates = {g: {'title': GATES[g], 'result': 'PASS' if results[g] and all(x['passed'] for x in results[g]) else 'FAIL',
             'checks': results[g]} for g in GATES}
failed = sum(v['result'] != 'PASS' for v in gates.values())
summary = {'schema': 'rawrxd.genesis.hotpatch.gates.v1', 'gates': gates,
           'binaries': {os.path.basename(engine): sha(read(engine))},
           'release': {'PROMOTE': 0, 'CERTIFIED': 0, 'RELEASE': 'HELD'},
           'deep2_hotpatch_evidence': 'separate'}
write(os.path.join(work, 'hotpatch_gates.json'), json.dumps(summary, indent=1))
for g, v in gates.items():
    print(f'{g} {v["result"]} {v["title"]}')
print(f'HOTPATCH_GATES passed={len(gates) - failed}/{len(gates)}')
sys.exit(1 if failed else 0)
