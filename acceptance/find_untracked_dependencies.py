"""List untracked files that the configured root build and its tests use.

usage: find_untracked_dependencies.py <repo> <build_dir> [<output.txt>]
"""
import glob, os, re, subprocess, sys

repo, build = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
out = sys.argv[3] if len(sys.argv) > 3 else os.path.join(repo, 'acceptance', 'UNTRACKED_DEPENDENCIES.txt')


def git(*a):
    return subprocess.check_output(['git', '-C', repo, *a]).decode('utf-8', 'replace')


tracked = set(git('ls-files', '-z').split('\0'))
untracked = set(git('ls-files', '--others', '--exclude-standard', '-z').split('\0')) - {''}


def rel(p):
    p = os.path.normpath(p)
    try:
        r = os.path.relpath(p, repo).replace('\\', '/')
    except ValueError:
        return None
    return None if r.startswith('..') else r


def read(p):
    with open(p, 'rb') as f:
        return f.read().decode('utf-8', 'replace')


sources, incdirs = set(), set()
for proj in glob.glob(os.path.join(build, '**', '*.vcxproj'), recursive=True):
    s = read(proj)
    for m in re.finditer(r'<(?:ClCompile|MASM|CustomBuild|ClInclude|ResourceCompile|Object|None) Include="([^"]+)"', s):
        r = rel(m.group(1))
        if r and os.path.isfile(os.path.join(repo, r)) and not os.path.abspath(m.group(1)).startswith(build):
            sources.add(r)
    for m in re.finditer(r'<(?:AdditionalIncludeDirectories|IncludePaths)>([^<]+)<', s):
        for d in m.group(1).split(';'):
            r = rel(d) if os.path.isabs(d) else None
            if r:
                incdirs.add(os.path.join(repo, r))

found = set()
# Files named by CMake and by the generated CTest definitions.
texts = [re.sub(r'(?m)^\s*#.*$', '', read(os.path.join(repo, 'CMakeLists.txt')))]
texts += [read(p) for p in glob.glob(os.path.join(build, '**', 'CTestTestfile.cmake'), recursive=True)]
root_fwd = repo.replace('\\', '/')
for t in texts:
    t = t.replace('${CMAKE_SOURCE_DIR}', root_fwd).replace('${CMAKE_CURRENT_SOURCE_DIR}', root_fwd)
    for m in re.finditer(r'[\w./\\:+-]+\.(?:cpp|c|h|hpp|asm|inc|ps1|py|txt|json|cmake|cmd|bat|glsl|comp|spv|rc|manifest|def|lib|dll|yaml|ini|tsv|csv|md)', t):
        tok = m.group(0)
        r = rel(tok) if os.path.isabs(tok) else rel(os.path.join(repo, tok))
        if r in untracked:
            found.add(r)

found |= {s for s in sources if s in untracked}

# Follow includes from every compiled source.
inc_re = re.compile(r'^\s*(?:#\s*include\s*"([^"]+)"|(?i:include)\s+([^\s;]+))', re.M)
dirs = sorted(incdirs)
seen, stack = set(), list(sources)
while stack:
    s = stack.pop()
    if s in seen:
        continue
    seen.add(s)
    if not s.endswith(('.cpp', '.c', '.h', '.hpp', '.asm', '.inc', '.cc', '.cxx', '.inl')):
        continue
    base = os.path.dirname(os.path.join(repo, s))
    for m in inc_re.finditer(read(os.path.join(repo, s))):
        name = (m.group(1) or m.group(2)).strip('<>"')
        for d in [base] + dirs:
            cand = os.path.join(d, name)
            if os.path.isfile(cand):
                r = rel(cand)
                if r:
                    if r in untracked:
                        found.add(r)
                    if r not in seen:
                        stack.append(r)
                break

# Evidence and documentation that belong with this change set.
extra = [
    'acceptance/FG_180_ACCEPTANCE_GATES.md', 'acceptance/build_fg180_ledger.py',
    'acceptance/find_untracked_dependencies.py', 'acceptance/build_genesis_receipts.py',
    'acceptance/GENESIS_CHECKPOINT.ini', 'acceptance/UNTRACKED_DEPENDENCIES.txt',
    'acceptance/nu3200/Test-Nu3200ReceiptDigests.ps1',
    'src/fabric/FABRIC_BASELINE.md', 'src/asm/genesis/GENESIS_CAPABILITIES.md',
    'acceptance/fabric/FABRIC_ACCEPTANCE.ini', 'tools/nu3200/nu_combiner_semantics_oracle.py',
    'src/win32app/IDE_CAPABILITIES.md',
    'acceptance/WORKTREE_INVENTORY.csv',
    'evidence/GAP_AUDIT_2026-10-13/GATE4_CERTIFICATION_2026-10-13.md',
    'evidence/GAP_AUDIT_2026-10-13/GATE6_KVCACHE_CONTEXT.md',
    'evidence/GAP_AUDIT_2026-10-13/GATE4_NATIVE_FORWARD.md',
    'tools/nu3200/Invoke-Nu3200Evidence.ps1', 'tools/nu3200/nu3200_combiner_oracle.py',
    'tools/nu3200/test_nu3200_layout.py',
]
extra += [rel(p) for p in glob.glob(os.path.join(repo, 'src', 'asm', 'genesis', 'fixtures', '*'))]
for p in extra:
    if p in untracked or p == 'acceptance/UNTRACKED_DEPENDENCIES.txt':
        found.add(p)

# Python modules imported by the selected scripts.
for p in sorted(x for x in found if x.endswith('.py')):
    d = os.path.dirname(p)
    for m in re.finditer(r'^(?:from|import)\s+(\w+)', read(os.path.join(repo, p)), re.M):
        r = f'{d}/{m.group(1)}.py'
        if r in untracked:
            found.add(r)

found -= tracked
# Generated into the build directory by the ggml Vulkan build.
found.discard('3rdparty/ggml/src/ggml-vulkan/ggml-vulkan-shaders.hpp')
with open(out, 'w', encoding='utf-8', newline='\n') as f:
    f.write('# Untracked files required by the root build, its tests and its evidence.\n')
    for p in sorted(found):
        f.write(p + '\n')
print(f'untracked_dependencies={len(found)}')
