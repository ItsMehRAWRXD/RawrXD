"""Genesis Phase 4 language-intelligence gates.

usage: genesis_language_gates.py <genesis.exe> <engine.dll> <work_dir>

These gates exercise the native --lang product path. Passing them promotes nothing.
"""
import ctypes, hashlib, json, os, shutil, socket, stat, subprocess, sys, threading

GATES = {
    'GA26': 'Unrestricted natural-language interpretation',
    'GA27': 'Semantic understanding beyond keyword matching',
    'GA28': 'Contextual ambiguity resolution',
    'GA29': 'Multi-turn conversational understanding',
    'GA30': 'Long-context reasoning',
    'GA31': 'Summarization and information extraction',
    'GA32': 'Multilingual understanding and translation',
    'GA33': 'Original long-form text generation',
    'GA34': 'Instruction following with multiple constraints',
    'GA35': 'Contextually grounded question answering',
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


exe, engine, work = (os.path.abspath(a) for a in sys.argv[1:4])
wipe(work)
os.makedirs(work)
store = os.path.join(work, 'lang.store')
dll = ctypes.CDLL(engine)
results = {g: [] for g in GATES}
gate = 'GA26'


def check(ok, title, detail=''):
    results[gate].append({'check': title, 'passed': bool(ok), 'detail': detail[-400:]})
    if not ok:
        print(f'FAIL {gate} {title} {detail[-200:]}')
    return ok


def fields(text):
    out = {}
    for line in text.splitlines():
        if ' ' in line:
            k, v = line.split(' ', 1)
            out[k] = v
        elif line:
            out[line] = ''
    if 'MODE_DISPATCH_BEGIN' in text:
        text = text.split('MODE_DISPATCH_BEGIN', 1)[1]
        out = {}
        for line in text.splitlines():
            if line.startswith('[OK]') or line.startswith('ARGV_') or line.startswith('PROCESS_'):
                break
            if ' ' in line:
                k, v = line.split(' ', 1)
                out[k] = v
            elif line:
                out[line] = ''
    return out


def lang(req):
    r = subprocess.run([exe, '--lang', store, req], capture_output=True, text=True, errors='replace', timeout=60)
    text = r.stdout + r.stderr
    return r.returncode, text, fields(text)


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
os.environ['OLLAMA_HOST'] = f'127.0.0.1:{listener.getsockname()[1]}'

rc, text, f = lang('reset')
check(rc == 0 and f.get('decision') == 'accept', 'language store reset', text)
for req in (
    'teach synonym feline cat',
    'teach synonym canine dog',
    'teach synonym pursued chased',
    'teach synonym condense summarize',
    'teach synonym writing document',
    'teach intent summarize please summarize this document',
    'teach intent summarize give a summary of the text',
    'teach intent translate convert this sentence into spanish',
    'teach intent answer answer the question from the supplied context',
):
    rc, text, f = lang(req)
    check(rc == 0 and f.get('decision') == 'accept', 'taught language knowledge', text)

held = 'could you please condense the following writing about the local archive'
rc, text, f = lang('interpret\n' + held)
check(rc == 0 and f.get('intent') == 'summarize' and f.get('decision') == 'accept',
      'held-out paraphrase mapped to the learned summarize intent', text)
long_req = held + ' ' + ('please ' * 80) + 'now'
check(len(long_req) > 400, 'held-out request exceeds the earlier 400-byte task bound')
rc, text, f = lang('interpret\n' + long_req)
check(rc == 0 and f.get('intent') == 'summarize', 'a request longer than 400 bytes was interpreted', text)
rc, text, f = lang('interpret\nplease launch the orbital telescope')
check(f.get('decision') == 'abstain', 'an unknown request abstained', text)
check(f.get('model') == 'none' and f.get('engine') == 'genesis-native', 'interpretation used the native engine', text)

gate = 'GA27'
rc, text, f = lang('compare\nThe cat chased the dog.\n||\nThe feline pursued the canine.')
check(rc == 0 and f.get('equivalent') == '1', 'paraphrase with no shared content words was equivalent', text)
rc, text, f = lang('compare\nThe cat chased the dog.\n||\nThe dog chased the cat.')
check(rc == 0 and f.get('equivalent') == '0', 'the same keywords in reverse roles were not equivalent', text)

gate = 'GA28'
for req in (
    'teach sense bank river water boat shore stream',
    'teach sense bank money cash deposit account loan',
):
    rc, text, f = lang(req)
    check(rc == 0 and f.get('decision') == 'accept', 'taught contextual senses', text)
rc, text, f = lang('disambiguate\nI sat on the bank and watched a boat on the stream.')
check(rc == 0 and f.get('sense') == 'river', 'river context selected the river sense', text)
rc, text, f = lang('disambiguate\nI deposited cash at the bank after the loan.')
check(rc == 0 and f.get('sense') == 'money', 'money context selected the money sense', text)
rc, text, f = lang('disambiguate\nThe bank is closed today.')
check(f.get('decision') == 'abstain', 'an unresolved ambiguous sentence abstained', text)

gate = 'GA29'
rc, text, f = lang('say\nAda wrote the report.')
check(rc == 0 and f.get('subject') == 'ada', 'first dialogue turn stored the writer', text)
rc, text, f = lang('ask\nWho wrote it?')
check(rc == 0 and f.get('answer') == 'ada', 'a pronoun question used the previous turn', text)
rc, text, f = lang('ask\nWhat did she write?')
check(rc == 0 and f.get('answer') == 'report', 'a later turn resolved she from dialogue focus', text)

gate = 'GA30'
paras = [
    'Mira owns a blue bicycle.',
    'The town market opens at dawn and sells bread, lamps and rope.',
    'Travelers often stop beside the fountain before walking north.',
    'A clerk records each parcel that leaves the western gate.',
    'Rain fell through the afternoon and the streets stayed quiet.',
    'The owner of the bicycle lives in Oslo.',
    'Several unused crates remain behind the empty warehouse.',
]
doc = '\n\n'.join(paras + ['The archive keeps maps of the valley and the northern ridge.'] * 40)
check(len(doc) > 2000, 'long-context document exceeds 2000 bytes')
rc, text, f = lang('learn\n' + doc)
check(rc == 0 and f.get('decision') == 'accept', 'the long document was learned', text)
rc, text, f = lang('ask\nWhere does Mira live?')
check(rc == 0 and f.get('answer') == 'oslo', 'a question chained facts that were far apart', text)

gate = 'GA31'
rc, text, f = lang('extract')
check(rc == 0 and 'fact mira owns bicycle' in text and 'fact o:bicycle lives oslo' in text,
      'extracted facts from the learned document', text)
rc, text, f = lang('summarize')
summary = f.get('summary', '')
check(rc == 0 and 'Mira owns a blue bicycle' in summary and 'lives in Oslo' in summary,
      'the summary kept the distant source facts', text)
check('The archive keeps maps of the valley' not in summary or summary.count('archive') <= 1,
      'the summary did not copy the repeated filler unchanged', text)

gate = 'GA32'
for req in (
    'teach pair es the cat | el gato',
    'teach pair es the dog | el perro',
    'teach pair es sleeps | duerme',
    'teach pair es runs | corre',
):
    rc, text, f = lang(req)
    check(rc == 0 and f.get('decision') == 'accept', 'taught translation pairs', text)
rc, text, f = lang('translate es the cat sleeps')
check(rc == 0 and f.get('translation') == 'el gato duerme', 'held-out composition translated from learned pairs', text)
rc, text, f = lang('translate es the dog runs')
check(rc == 0 and f.get('translation') == 'el perro corre', 'a second held-out composition translated', text)
rc, text, f = lang('translate es the bird sleeps')
check(f.get('decision') == 'abstain', 'an unknown source word abstained', text)

gate = 'GA33'
rc, text, f = lang('say\nMira wrote the journal.')
check(rc == 0, 'an extra fact was stored for generation', text)
rc, text, f = lang('generate\nWrite an original account of Mira.')
generated = f.get('text', '')
check(rc == 0 and generated.count('.') >= 3, 'generation produced a multi-sentence passage', text)
check('mira owns bicycle' in generated and 'mira wrote journal' in generated, 'the passage used learned facts', text)
check(generated not in doc and 'Mira owns a blue bicycle.' not in generated,
      'the passage was not a copy of a stored sentence', text)

gate = 'GA34'
rc, text, f = lang('follow\nWrite a sentence about Mira that starts with Mira includes bicycle excludes warehouse at most 8 words.')
sent = f.get('sentence', '')
words = [w.strip('.,').lower() for w in sent.split() if w.strip('.,')]
check(rc == 0 and sent.lower().startswith('mira') and 'bicycle' in words and 'warehouse' not in words and len(words) <= 8,
      'the generated sentence satisfied every constraint', text)
rc, text, f = lang('follow\nWrite a sentence about Mira that starts with Mira includes bicycle excludes bicycle at most 8 words.')
check(f.get('decision') == 'abstain', 'contradictory constraints abstained', text)

gate = 'GA35'
rc, text, f = lang('ground\nWhere does Mira live?\nNia owns a red canoe. The owner of the canoe lives in Lima.')
check(f.get('decision') == 'abstain', 'grounded answering did not use earlier session knowledge', text)
rc, text, f = lang('ground\nWhere does Nia live?\nNia owns a red canoe. The owner of the canoe lives in Lima.')
check(rc == 0 and f.get('answer') == 'lima', 'the answer was taken from the supplied context', text)
rc, text, f = lang('ground\nWhere does Nia live?\nThe market opens at dawn.')
check(f.get('decision') == 'abstain', 'an unanswerable grounded question abstained', text)

buf = ctypes.create_string_buffer(1 << 16)
check(dll.gv3_lang(store, b'status', buf, len(buf)) == 0 and b'model none' in buf.value,
      'the DLL language entry point matches the CLI store')
check(not contacts, 'no connection reached the decoy model server')

report = {g: {'title': GATES[g], 'result': 'PASS' if results[g] and all(x['passed'] for x in results[g]) else 'FAIL',
              'checks': results[g]} for g in GATES}
failed = sum(v['result'] != 'PASS' for v in report.values())
summary = {'schema': 'rawrxd.genesis.language.gates.v1', 'gates': report,
           'binaries': {os.path.basename(exe): sha(read(exe)), os.path.basename(engine): sha(read(engine))},
           'release': {'PROMOTE': 0, 'CERTIFIED': 0, 'RELEASE': 'HELD'}}
write(os.path.join(work, 'language_gates.json'), json.dumps(summary, indent=1))
for g, v in report.items():
    print(f'{g} {v["result"]} {v["title"]}')
print(f'LANGUAGE_GATES passed={len(report) - failed}/{len(report)}')
sys.exit(1 if failed else 0)
