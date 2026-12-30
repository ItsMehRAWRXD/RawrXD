#include "Win32NativeDebugBackend.h"

#include <dbghelp.h>
#include <oleauto.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#pragma comment(lib, "dbghelp.lib")

namespace rawrxd {
namespace {

constexpr DWORD kTrapFlag = 0x100;
constexpr int kMaxStepInstructions = 200000;
constexpr uint32_t kMaxLineSlide = 50;

// DbgHelp is single-threaded across the whole process.
std::recursive_mutex& dbghelpLock() {
    static std::recursive_mutex m;
    return m;
}

bool readProc(HANDLE process, uint64_t addr, void* buf, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(addr), buf, n, &got) && got == n;
}

bool writeProc(HANDLE process, uint64_t addr, const void* buf, size_t n) {
    SIZE_T put = 0;
    DWORD oldProtect = 0;
    auto* p = reinterpret_cast<LPVOID>(addr);
    if (!VirtualProtectEx(process, p, n, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return false;
    }
    const bool ok = WriteProcessMemory(process, p, buf, n, &put) && put == n;
    DWORD unused = 0;
    VirtualProtectEx(process, p, n, oldProtect, &unused);
    FlushInstructionCache(process, p, n);
    return ok;
}

std::string hex(uint64_t v) {
    char b[32];
    std::snprintf(b, sizeof b, "0x%llX", static_cast<unsigned long long>(v));
    return b;
}

std::string normPath(const std::string& p) {
    char full[MAX_PATH * 4]{};
    const DWORD n = GetFullPathNameA(p.c_str(), sizeof full, full, nullptr);
    std::string s = n && n < sizeof full ? std::string(full, n) : p;
    for (char& c : s) c = c == '/' ? '\\' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string leaf(const std::string& p) {
    const size_t s = p.find_last_of("\\/");
    return s == std::string::npos ? p : p.substr(s + 1);
}

std::string trim(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

bool isIdent(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$'; }

// DbgHelp symbol tags and basic types (cvconst.h).
enum : DWORD { TagData = 7, TagUdt = 11, TagEnum = 12, TagFunctionType = 13, TagPointer = 14, TagArray = 15,
               TagBase = 16, TagTypedef = 17, TagBaseClass = 18 };
enum : DWORD { BtVoid = 1, BtChar = 2, BtWChar = 3, BtInt = 6, BtUInt = 7, BtFloat = 8, BtBool = 10, BtLong = 13,
               BtULong = 14, BtChar16 = 32, BtChar32 = 33 };

struct Type { uint64_t mod = 0; DWORD id = 0; };

struct Value {
    bool ok = false;
    Type type;
    uint64_t addr = 0;
    bool inMemory = false;
    double num = 0;
    int64_t integer = 0;
    bool isFloat = false;
    bool literal = false;
};

struct SymBuf {
    union { SYMBOL_INFO info; char raw[sizeof(SYMBOL_INFO) + MAX_SYM_NAME + 8]; };
    SymBuf() { std::memset(raw, 0, sizeof raw); info.SizeOfStruct = sizeof(SYMBOL_INFO); info.MaxNameLen = MAX_SYM_NAME; }
};

bool regValue(const CONTEXT& c, ULONG reg, uint64_t& v) {
    switch (reg) {
    case 328: v = c.Rax; return true;
    case 329: v = c.Rbx; return true;
    case 330: v = c.Rcx; return true;
    case 331: v = c.Rdx; return true;
    case 332: v = c.Rsi; return true;
    case 333: v = c.Rdi; return true;
    case 334: v = c.Rbp; return true;
    case 335: v = c.Rsp; return true;
    case 336: v = c.R8; return true;
    case 337: v = c.R9; return true;
    case 338: v = c.R10; return true;
    case 339: v = c.R11; return true;
    case 340: v = c.R12; return true;
    case 341: v = c.R13; return true;
    case 342: v = c.R14; return true;
    case 343: v = c.R15; return true;
    default: return false;
    }
}

}  // namespace

struct NativeDebugSymbols {
    struct Module { uint64_t base, size; std::string name; };
    HANDLE proc = nullptr;
    std::vector<Module> modules;
    CONTEXT ctx{};
    std::map<std::string, bool> exists;
    std::string mapFrom, mapTo;  // RAWRXD_DEBUG_SOURCE_MAP=<recorded folder>|<actual folder>

    // Moves a source path recorded in the PDB to where the sources now live.
    std::string mapped(const std::string& file) const {
        if (mapFrom.empty() || file.size() <= mapFrom.size()) return file;
        const std::string n = normPath(file);
        if (n.compare(0, mapFrom.size(), mapFrom) != 0 || n[mapFrom.size()] != '\\') return file;
        char full[MAX_PATH * 4]{};
        const DWORD len = GetFullPathNameA(file.c_str(), sizeof full, full, nullptr);
        const std::string rest = len && len < sizeof full ? std::string(full, len) : n;
        return mapTo + rest.substr(mapFrom.size());
    }

    explicit NativeDebugSymbols(HANDLE p, const std::string& exe) : proc(p) {
        char map[4096]{};
        const DWORD len = GetEnvironmentVariableA("RAWRXD_DEBUG_SOURCE_MAP", map, sizeof map);
        if (len && len < sizeof map) {
            const std::string m(map, len);
            const size_t bar = m.find('|');
            if (bar != std::string::npos && bar > 0 && bar + 1 < m.size()) {
                mapFrom = normPath(m.substr(0, bar));
                mapTo = m.substr(bar + 1);
                std::replace(mapTo.begin(), mapTo.end(), '/', '\\');
                while (!mapFrom.empty() && mapFrom.back() == '\\') mapFrom.pop_back();
                while (!mapTo.empty() && mapTo.back() == '\\') mapTo.pop_back();
            }
        }
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        SymSetOptions(SYMOPT_UNDNAME | SYMOPT_LOAD_LINES | SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS |
                      SYMOPT_NO_PROMPTS | SYMOPT_OMAP_FIND_NEAREST);
        const size_t s = exe.find_last_of("\\/");
        const std::string dir = s == std::string::npos ? "." : exe.substr(0, s);
        if (!SymInitialize(proc, dir.c_str(), FALSE)) proc = nullptr;
    }
    ~NativeDebugSymbols() {
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        if (proc) SymCleanup(proc);
    }

    const Module* moduleAt(uint64_t a) const {
        for (const auto& m : modules) if (a >= m.base && a < m.base + m.size) return &m;
        return nullptr;
    }

    void load(HANDLE file, uint64_t base, std::string path) {
        if (!proc) return;
        if (file) {
            char buf[MAX_PATH * 4]{};
            const DWORD n = GetFinalPathNameByHandleA(file, buf, sizeof buf, 0);
            if (n && n < sizeof buf) path.assign(buf, n);
            if (path.rfind("\\\\?\\", 0) == 0) path.erase(0, 4);
        }
        IMAGE_DOS_HEADER dos{};
        IMAGE_NT_HEADERS64 nt{};
        if (!readProc(proc, base, &dos, sizeof dos) || !readProc(proc, base + dos.e_lfanew, &nt, sizeof nt)) return;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        SymLoadModuleEx(proc, file, path.empty() ? nullptr : path.c_str(), nullptr, base, nt.OptionalHeader.SizeOfImage, nullptr, 0);
        modules.push_back({base, nt.OptionalHeader.SizeOfImage, leaf(path)});
    }

    void unload(uint64_t base) {
        if (!proc) return;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        SymUnloadModule64(proc, base);
        modules.erase(std::remove_if(modules.begin(), modules.end(), [&](const Module& m) { return m.base == base; }), modules.end());
    }

    bool lineAt(uint64_t a, std::string& file, uint32_t& line, uint64_t* start = nullptr) const {
        file.clear();
        line = 0;
        if (!proc) return false;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        IMAGEHLP_LINE64 li{};
        li.SizeOfStruct = sizeof li;
        DWORD disp = 0;
        if (!SymGetLineFromAddr64(proc, a, &disp, &li) || !li.FileName) return false;
        if (li.LineNumber == 0 || li.LineNumber == 0xF00F00 || li.LineNumber == 0xFEEFEE) return false;
        file = mapped(li.FileName);
        line = li.LineNumber;
        if (start) *start = li.Address;
        return true;
    }

    // Line information for code the user can read. Runtime library sources
    // recorded in the PDB are usually absent from the machine.
    bool userLineAt(uint64_t a, std::string& file, uint32_t& line) {
        if (!lineAt(a, file, line)) return false;
        auto it = exists.find(file);
        if (it == exists.end()) it = exists.emplace(file, GetFileAttributesA(file.c_str()) != INVALID_FILE_ATTRIBUTES).first;
        if (!it->second) { file.clear(); line = 0; }
        return it->second;
    }

    bool functionAt(uint64_t a, std::string& name, uint64_t* start = nullptr) const {
        if (!proc) return false;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        SymBuf b;
        DWORD64 disp = 0;
        if (!SymFromAddr(proc, a, &disp, &b.info)) return false;
        name.assign(b.info.Name, b.info.NameLen);
        if (start) *start = b.info.Address;
        return true;
    }

    // Lookups by name skip modules whose symbols are still deferred.
    void forceLoad(uint64_t base) const {
        SymBuf b;
        DWORD64 disp = 0;
        SymFromAddr(proc, base + 0x1000, &disp, &b.info);
    }

    // Address of the first line with code at or after `line`.
    bool findLine(const std::string& file, uint32_t line, uint64_t& addr, uint32_t& bound) const {
        if (!proc) return false;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        const std::string want = normPath(file);
        struct Find { std::string want; uint32_t line; const NativeDebugSymbols* s; uint32_t best = 0; uint64_t addr = 0; } f{want, line, this};
        auto cb = [](PSRCCODEINFO info, PVOID user) -> BOOL {
            auto* f = static_cast<Find*>(user);
            if (info->LineNumber < f->line || info->LineNumber > f->line + kMaxLineSlide) return TRUE;
            if (f->best && info->LineNumber > f->best) return TRUE;
            if (normPath(f->s->mapped(info->FileName)) != f->want) return TRUE;
            if (!f->best || info->LineNumber < f->best || info->Address < f->addr) {
                f->best = info->LineNumber;
                f->addr = info->Address;
            }
            return TRUE;
        };
        for (const auto& m : modules) {
            if (m.base != modules.front().base) {
                // Only user modules with a PDB beside them are worth loading.
                char sys[MAX_PATH]{};
                GetWindowsDirectoryA(sys, MAX_PATH);
                IMAGEHLP_MODULE64 mi{};
                mi.SizeOfStruct = sizeof mi;
                if (!SymGetModuleInfo64(proc, m.base, &mi) || _strnicmp(mi.ImageName, sys, strlen(sys)) == 0) continue;
            }
            forceLoad(m.base);
            SymEnumLines(proc, m.base, nullptr, ("*" + leaf(file)).c_str(), cb, &f);
            if (f.best) break;
        }
        addr = f.addr;
        bound = f.best;
        return f.best != 0;
    }

    // First address after a function's prologue.
    uint64_t bodyStart(uint64_t fn) const {
        std::string file;
        uint32_t line = 0;
        if (!lineAt(fn, file, line)) return fn;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        IMAGEHLP_LINE64 li{};
        li.SizeOfStruct = sizeof li;
        DWORD disp = 0;
        if (!SymGetLineFromAddr64(proc, fn, &disp, &li) || !SymGetLineNext64(proc, &li)) return fn;
        std::string name;
        uint64_t start = 0;
        return functionAt(li.Address, name, &start) && start == fn ? li.Address : fn;
    }

    // ------------------------------------------------------------ types
    template <class T> T info(Type t, IMAGEHLP_SYMBOL_TYPE_INFO what) const {
        T v{};
        SymGetTypeInfo(proc, t.mod, t.id, what, &v);
        return v;
    }
    DWORD tag(Type t) const { return info<DWORD>(t, TI_GET_SYMTAG); }
    Type inner(Type t) const { return {t.mod, info<DWORD>(t, TI_GET_TYPEID)}; }
    uint64_t size(Type t) const { return info<ULONG64>(t, TI_GET_LENGTH); }
    Type strip(Type t) const {
        for (int i = 0; i < 16 && tag(t) == TagTypedef; ++i) t = inner(t);
        return t;
    }
    std::string typeName(Type t) const {
        WCHAR* w = nullptr;
        if (!SymGetTypeInfo(proc, t.mod, t.id, TI_GET_SYMNAME, &w) || !w) return {};
        char b[512]{};
        WideCharToMultiByte(CP_ACP, 0, w, -1, b, sizeof b - 1, nullptr, nullptr);
        LocalFree(w);
        return b;
    }
    std::vector<Type> children(Type t) const {
        const DWORD n = info<DWORD>(t, TI_GET_CHILDRENCOUNT);
        std::vector<Type> out;
        if (!n || n > 4096) return out;
        std::vector<DWORD> buf(2 + n);
        auto* p = reinterpret_cast<TI_FINDCHILDREN_PARAMS*>(buf.data());
        p->Count = n;
        p->Start = 0;
        if (!SymGetTypeInfo(proc, t.mod, t.id, TI_FINDCHILDREN, p)) return out;
        for (DWORD i = 0; i < n; ++i) out.push_back({t.mod, p->ChildId[i]});
        return out;
    }

    bool isSigned(DWORD bt) const { return bt == BtInt || bt == BtLong || bt == BtChar; }

    Value at(Type t, uint64_t addr) const {
        Value v;
        v.type = strip(t);
        v.addr = addr;
        v.inMemory = true;
        v.ok = true;
        const DWORD k = tag(v.type);
        if (k == TagBase || k == TagEnum || k == TagPointer) {
            uint64_t n = size(v.type);
            if (!n || n > 8) n = k == TagPointer ? 8 : 4;
            uint64_t raw = 0;
            if (!readProc(proc, addr, &raw, static_cast<size_t>(n))) { v.ok = false; return v; }
            const DWORD bt = k == TagBase ? info<DWORD>(v.type, TI_GET_BASETYPE) : k == TagEnum ? DWORD(BtInt) : DWORD(BtUInt);
            if (bt == BtFloat) {
                v.isFloat = true;
                if (n == 4) { float f; std::memcpy(&f, &raw, 4); v.num = f; }
                else std::memcpy(&v.num, &raw, 8);
                v.integer = static_cast<int64_t>(v.num);
            } else {
                if (isSigned(bt) && n < 8 && (raw >> (n * 8 - 1)) & 1) raw |= ~0ull << (n * 8);
                v.integer = static_cast<int64_t>(raw);
                v.num = static_cast<double>(v.integer);
            }
        }
        return v;
    }

    static Value lit(int64_t i) { Value v; v.ok = v.literal = true; v.integer = i; v.num = static_cast<double>(i); return v; }
    static Value litf(double d) { Value v; v.ok = v.literal = v.isFloat = true; v.num = d; v.integer = static_cast<int64_t>(d); return v; }

    std::string cstr(uint64_t a) const {
        std::string s = "\"";
        for (int i = 0; i < 120; ++i) {
            char c = 0;
            if (!readProc(proc, a + i, &c, 1)) return {};
            if (!c) return s + "\"";
            s += (c >= 32 && c < 127) ? c : '.';
        }
        return s + "...\"";
    }

    bool isChar(Type t) const {
        t = strip(t);
        return tag(t) == TagBase && info<DWORD>(t, TI_GET_BASETYPE) == BtChar;
    }

    std::string format(const Value& v, int depth = 0) const {
        if (!v.ok) return "<unavailable>";
        char b[64];
        if (v.isFloat) { std::snprintf(b, sizeof b, "%.10g", v.num); return b; }
        if (v.literal) return std::to_string(v.integer);
        const DWORD k = tag(v.type);
        if (k == TagBase) {
            const DWORD bt = info<DWORD>(v.type, TI_GET_BASETYPE);
            if (bt == BtBool) return v.integer ? "true" : "false";
            if (bt == BtChar && v.integer >= 32 && v.integer < 127) return std::to_string(v.integer) + " '" + static_cast<char>(v.integer) + "'";
            if (!isSigned(bt)) return std::to_string(static_cast<uint64_t>(v.integer));
            return std::to_string(v.integer);
        }
        if (k == TagEnum) {
            for (Type c : children(v.type)) {
                VARIANT var{};
                if (SymGetTypeInfo(proc, c.mod, c.id, TI_GET_VALUE, &var) && var.intVal == static_cast<int>(v.integer))
                    return typeName(c) + " (" + std::to_string(v.integer) + ")";
            }
            return std::to_string(v.integer);
        }
        if (k == TagPointer) {
            if (!v.integer) return "nullptr";
            std::string s = hex(static_cast<uint64_t>(v.integer));
            if (isChar(inner(v.type))) { const std::string t = cstr(static_cast<uint64_t>(v.integer)); if (!t.empty()) s += " " + t; }
            return s;
        }
        if (k == TagArray) {
            const Type e = strip(inner(v.type));
            if (isChar(e)) return cstr(v.addr);
            const uint64_t n = size(e), count = n ? size(v.type) / n : 0;
            if (depth > 1) return "[...]";
            std::string s = "[";
            for (uint64_t i = 0; i < count && i < 8; ++i) s += (i ? ", " : "") + format(at(e, v.addr + i * n), depth + 1);
            return s + (count > 8 ? ", ...]" : "]");
        }
        if (k == TagUdt) {
            if (depth > 1) return "{...}";
            std::string s = "{";
            int shown = 0;
            for (Type c : children(v.type)) {
                if (tag(c) != TagData || info<DWORD>(c, TI_GET_DATAKIND) != 7) continue;
                if (shown == 8) { s += ", ..."; break; }
                s += (shown++ ? ", " : "") + typeName(c) + "=" + format(at(inner(c), v.addr + info<DWORD>(c, TI_GET_OFFSET)), depth + 1);
            }
            return s + "}";
        }
        return hex(v.addr);
    }

    // ------------------------------------------------------------ lookup
    bool addressOf(const SYMBOL_INFO& s, uint64_t& addr) const {
        if (s.Flags & SYMFLAG_REGREL) {
            uint64_t base = 0;
            if (!regValue(ctx, s.Register, base)) return false;
            addr = base + s.Address;
            return true;
        }
        if (s.Flags & SYMFLAG_FRAMEREL) { addr = ctx.Rsp + s.Address; return true; }
        if (s.Flags & (SYMFLAG_REGISTER | SYMFLAG_CONSTANT)) return false;
        addr = s.Address;
        return addr != 0;
    }

    struct Local { std::string name; Type type; uint64_t addr; };
    std::vector<Local> locals() const {
        std::vector<Local> out;
        if (!proc || !ctx.Rip) return out;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        IMAGEHLP_STACK_FRAME f{};
        f.InstructionOffset = ctx.Rip;
        f.StackOffset = ctx.Rsp;
        f.FrameOffset = ctx.Rsp;
        SymSetContext(proc, &f, nullptr);
        struct C { const NativeDebugSymbols* s; std::vector<Local>* out; } c{this, &out};
        SymEnumSymbols(proc, 0, nullptr, [](PSYMBOL_INFO s, ULONG, PVOID u) -> BOOL {
            auto* c = static_cast<C*>(u);
            uint64_t a = 0;
            if (s->Tag == TagData && c->s->addressOf(*s, a) && c->out->size() < 200)
                c->out->push_back({std::string(s->Name, s->NameLen), {s->ModBase, s->TypeIndex}, a});
            return TRUE;
        }, &c);
        return out;
    }

    bool member(const Value& obj, const std::string& name, Value& out, int depth = 0) const {
        if (depth > 8) return false;
        for (Type c : children(obj.type)) {
            const DWORD k = tag(c);
            if (k == TagData && info<DWORD>(c, TI_GET_DATAKIND) == 7 && typeName(c) == name) {
                out = at(inner(c), obj.addr + info<DWORD>(c, TI_GET_OFFSET));
                return true;
            }
            if (k == TagBaseClass && member(at(inner(c), obj.addr + info<DWORD>(c, TI_GET_OFFSET)), name, out, depth + 1)) return true;
        }
        return false;
    }

    Value deref(const Value& v) const {
        if (!v.ok || v.literal) return {};
        const DWORD k = tag(v.type);
        if (k == TagPointer) return v.integer ? at(inner(v.type), static_cast<uint64_t>(v.integer)) : Value{};
        if (k == TagArray) return at(inner(v.type), v.addr);
        return {};
    }

    Value lookup(const std::string& name) const {
        if (!proc) return {};
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        const auto ls = locals();
        for (const auto& l : ls) if (l.name == name) return at(l.type, l.addr);
        for (const auto& l : ls) {
            Value out;
            if (l.name == "this" && member(deref(at(l.type, l.addr)), name, out)) return out;
        }
        SymBuf b;
        if (!modules.empty() && SymFromName(proc, name.c_str(), &b.info)) {
            if (b.info.Tag == TagData) return at({b.info.ModBase, b.info.TypeIndex}, b.info.Address);
            return lit(static_cast<int64_t>(b.info.Address));
        }
        return {};
    }

    uint64_t symbol(const std::string& name) const {
        if (!proc) return 0;
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        if (!modules.empty()) forceLoad(modules.front().base);
        SymBuf b;
        return SymFromName(proc, name.c_str(), &b.info) ? b.info.Address : 0;
    }
};

namespace {

// Small C expression evaluator for watches.
struct Eval {
    const NativeDebugSymbols& s;
    const std::map<std::string, uint64_t>& regs;
    std::string e;
    size_t i = 0;

    void ws() { while (i < e.size() && isspace(static_cast<unsigned char>(e[i]))) ++i; }
    bool eat(const char* t) {
        ws();
        const size_t n = strlen(t);
        if (e.compare(i, n, t) != 0) return false;
        i += n;
        return true;
    }
    char peek() { ws(); return i < e.size() ? e[i] : 0; }
    std::string ident() {
        ws();
        size_t a = i;
        while (i < e.size() && (isIdent(e[i]) || (e[i] == ':' && i + 1 < e.size() && e[i + 1] == ':') || (i > a && e[i] == ':' && e[i - 1] == ':'))) ++i;
        return e.substr(a, i - a);
    }
    static bool truth(const Value& v) { return v.isFloat ? v.num != 0 : v.integer != 0; }

    Value primary() {
        if (eat("(")) { Value v = expr(); return eat(")") ? v : Value{}; }
        const char c = peek();
        if (isdigit(static_cast<unsigned char>(c))) {
            char* end = nullptr;
            const char* p = e.c_str() + i;
            if (e.compare(i, 2, "0x") == 0 || e.compare(i, 2, "0X") == 0) {
                const uint64_t v = strtoull(p, &end, 16);
                i = end - e.c_str();
                return NativeDebugSymbols::lit(static_cast<int64_t>(v));
            }
            const double d = strtod(p, &end);
            const std::string t(p, static_cast<size_t>(end - p));
            i = end - e.c_str();
            return t.find_first_of(".eE") != std::string::npos ? NativeDebugSymbols::litf(d) : NativeDebugSymbols::lit(strtoll(p, nullptr, 10));
        }
        if (eat("'") && i + 1 < e.size() && e[i + 1] == '\'') { i += 2; return NativeDebugSymbols::lit(e[i - 2]); }
        const std::string n = ident();
        if (n.empty()) return {};
        if (n == "true") return NativeDebugSymbols::lit(1);
        if (n == "false" || n == "nullptr" || n == "NULL") return NativeDebugSymbols::lit(0);
        if (n[0] == '$') {
            auto it = regs.find(n.substr(1));
            return it == regs.end() ? Value{} : NativeDebugSymbols::lit(static_cast<int64_t>(it->second));
        }
        return s.lookup(n);
    }

    Value postfix() {
        Value v = primary();
        while (v.ok) {
            if (eat("->") || eat(".")) {
                const std::string n = ident();
                Value obj = v;
                // References and pointers both read through.
                if (!v.literal && s.tag(v.type) == TagPointer) obj = s.deref(v);
                if (!obj.ok || obj.literal || !s.member(obj, n, v)) return {};
            } else if (eat("[")) {
                const Value idx = expr();
                if (!idx.ok || !eat("]") || v.literal) return {};
                const DWORD k = s.tag(v.type);
                if (k != TagPointer && k != TagArray) return {};
                const Type el = s.strip(s.inner(v.type));
                const uint64_t base = k == TagPointer ? static_cast<uint64_t>(v.integer) : v.addr;
                v = s.at(el, base + static_cast<uint64_t>(idx.integer) * s.size(el));
            } else break;
        }
        return v;
    }

    Value unary() {
        if (eat("*")) return s.deref(unary());
        if (peek() == '&' && e.compare(i, 2, "&&") != 0) {
            ++i;
            const Value v = unary();
            return v.ok && v.inMemory ? NativeDebugSymbols::lit(static_cast<int64_t>(v.addr)) : Value{};
        }
        if (eat("-")) { const Value v = unary(); return !v.ok ? v : v.isFloat ? NativeDebugSymbols::litf(-v.num) : NativeDebugSymbols::lit(-v.integer); }
        if (peek() == '!' && e.compare(i, 2, "!=") != 0) { ++i; const Value v = unary(); return v.ok ? NativeDebugSymbols::lit(!truth(v)) : v; }
        return postfix();
    }

    Value binary(int level) {
        static const std::vector<std::vector<const char*>> ops = {
            {"||"}, {"&&"}, {"==", "!="}, {"<=", ">=", "<", ">"}, {"+", "-"}, {"*", "/", "%"}};
        if (level == static_cast<int>(ops.size())) return unary();
        Value a = binary(level + 1);
        while (a.ok) {
            const char* op = nullptr;
            for (const char* o : ops[level]) if (eat(o)) { op = o; break; }
            if (!op) break;
            const Value b = binary(level + 1);
            if (!b.ok) return {};
            const std::string o = op;
            const bool f = a.isFloat || b.isFloat;
            auto cmp = [&](auto x, auto y) -> int64_t {
                if (o == "==") return x == y;
                if (o == "!=") return x != y;
                if (o == "<") return x < y;
                if (o == ">") return x > y;
                if (o == "<=") return x <= y;
                return x >= y;
            };
            if (o == "||") a = NativeDebugSymbols::lit(truth(a) || truth(b));
            else if (o == "&&") a = NativeDebugSymbols::lit(truth(a) && truth(b));
            else if (level == 2 || level == 3) a = NativeDebugSymbols::lit(f ? cmp(a.num, b.num) : cmp(a.integer, b.integer));
            else if ((o == "/" || o == "%") && !truth(b)) return {};
            else if (o == "%") { if (!b.integer) return {}; a = NativeDebugSymbols::lit(b.integer == -1 ? 0 : a.integer % b.integer); }
            else if (f) a = NativeDebugSymbols::litf(o == "+" ? a.num + b.num : o == "-" ? a.num - b.num : o == "*" ? a.num * b.num : a.num / b.num);
            else {
                const uint64_t x = static_cast<uint64_t>(a.integer), y = static_cast<uint64_t>(b.integer);
                a = NativeDebugSymbols::lit(o == "+" ? static_cast<int64_t>(x + y) : o == "-" ? static_cast<int64_t>(x - y) :
                                            o == "*" ? static_cast<int64_t>(x * y) : b.integer == -1 ? static_cast<int64_t>(0 - x) : a.integer / b.integer);
            }
        }
        return a;
    }
    Value expr() { return binary(0); }
    Value run() { Value v = expr(); return peek() ? Value{} : v; }
};

std::string exceptionName(DWORD code) {
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION: return "Access violation";
    case EXCEPTION_INT_DIVIDE_BY_ZERO: return "Integer divide by zero";
    case EXCEPTION_STACK_OVERFLOW: return "Stack overflow";
    case EXCEPTION_ILLEGAL_INSTRUCTION: return "Illegal instruction";
    case EXCEPTION_PRIV_INSTRUCTION: return "Privileged instruction";
    case EXCEPTION_IN_PAGE_ERROR: return "In-page error";
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED: return "Array bounds exceeded";
    case EXCEPTION_DATATYPE_MISALIGNMENT: return "Datatype misalignment";
    case EXCEPTION_FLT_DIVIDE_BY_ZERO: return "Floating-point divide by zero";
    case EXCEPTION_FLT_INVALID_OPERATION: return "Invalid floating-point operation";
    case 0xC0000374: return "Heap corruption";
    case 0xC0000409: return "Stack buffer overrun";
    case 0xE06D7363: return "C++ exception";
    default: return {};
    }
}

}  // namespace

Win32NativeDebugBackend::Win32NativeDebugBackend() = default;

Win32NativeDebugBackend::~Win32NativeDebugBackend() {
    stop(true);
}

void Win32NativeDebugBackend::setOutputCallback(OutputFn fn) {
    std::lock_guard<std::mutex> lock(m_mu);
    m_onOutput = std::move(fn);
}

void Win32NativeDebugBackend::setStateCallback(StateFn fn) {
    std::lock_guard<std::mutex> lock(m_mu);
    m_onState = std::move(fn);
}

void Win32NativeDebugBackend::setBreakOnEntry(bool enable) {
    std::lock_guard<std::mutex> lock(m_mu);
    m_breakOnEntry = enable;
}

void Win32NativeDebugBackend::output(const std::string& text) const {
    if (m_onOutput) m_onOutput(text);
}

NativeDebugState Win32NativeDebugBackend::state() const {
    std::lock_guard<std::mutex> lock(m_mu);
    return m_state;
}

bool Win32NativeDebugBackend::isActive() const {
    std::lock_guard<std::mutex> lock(m_mu);
    return m_state == NativeDebugState::Running ||
           m_state == NativeDebugState::Paused ||
           m_state == NativeDebugState::Stepping ||
           m_state == NativeDebugState::Launching;
}

bool Win32NativeDebugBackend::launch(const std::string& exePath,
                                     const std::string& args,
                                     const std::string& workingDir) {
    stop(true);

    {
        std::lock_guard<std::mutex> lock(m_mu);
        m_exePath = exePath;
        m_args = args;
        m_cwd = workingDir;
        m_exitCode = 0;
        m_imageBase = 0;
        m_currentRip = m_currentRsp = 0;
        m_exports.clear();
        m_variables.clear();
        m_registers.clear();
        m_threads.clear();
        m_exception = {};
        // Export and source breakpoints carry over; raw addresses do not.
        m_bps.erase(std::remove_if(m_bps.begin(), m_bps.end(),
                                   [](const NativeDebugBp& b) { return !b.byExport; }),
                    m_bps.end());
        for (auto& bp : m_bps) {
            bp.address = 0;
            bp.applied = false;
            bp.hitCount = 0;
            bp.original = 0;
        }
        for (auto& bp : m_sourceBps) { bp.address = 0; bp.boundLine = 0; bp.hitCount = 0; }
        m_stopRequested = m_detach = m_pendingContinue = m_loaderBreakSeen = m_pauseRequested = false;
        m_step = Step::None;
        m_inSingleStep = m_runToActive = false;
        m_passTid = 0;
        m_runTo = {};
        m_continueStatus = DBG_CONTINUE;
        m_stopReason.clear();
        ZeroMemory(&m_pi, sizeof(m_pi));
        m_state = NativeDebugState::Launching;
    }

    // CreateProcess(DEBUG_*) binds debug events to THIS thread. The event
    // loop thread must therefore own CreateProcess — never the UI caller.
    m_thread = std::thread(&Win32NativeDebugBackend::eventThreadMain, this);

    std::unique_lock<std::mutex> lock(m_mu);
    m_cv.wait_for(lock, std::chrono::seconds(10), [this] { return m_state != NativeDebugState::Launching; });
    if (m_state == NativeDebugState::Error || m_state == NativeDebugState::Launching) return false;
    output("[native-debug] launched pid=" + std::to_string(m_pi.dwProcessId));
    return true;
}

bool Win32NativeDebugBackend::stop(bool terminate) {
    {
        std::lock_guard<std::mutex> lock(m_mu);
        m_stopRequested = true;
        const bool live = m_pi.hProcess && m_state != NativeDebugState::Terminated && m_state != NativeDebugState::Idle &&
                          m_state != NativeDebugState::Error;
        if (live && terminate) {
            TerminateProcess(m_pi.hProcess, 0xDEAD);
            m_continueStatus = DBG_CONTINUE;
        } else if (live) {
            m_detach = true;
            for (auto& bp : m_bps) restoreBreakpoint(bp);
            clearRunTo();
            if (m_state == NativeDebugState::Paused) {
                setTrapFlag(false);
                m_dataBps.clear();
                armDataBreakpointsUnlocked();
            }
        }
        m_pendingContinue = true;
        m_cv.notify_all();
    }

    if (m_thread.joinable()) {
        m_thread.join();
    }

    std::lock_guard<std::mutex> lock(m_mu);
    cleanupHandles();
    m_dataBps.clear();
    if (m_state != NativeDebugState::Terminated) {
        m_state = NativeDebugState::Idle;
    }
    return true;
}

bool Win32NativeDebugBackend::restart() {
    std::string exe, args, cwd;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        exe = m_exePath;
        args = m_args;
        cwd = m_cwd;
    }
    if (exe.empty()) {
        return false;
    }
    return launch(exe, args, cwd);
}

// Leaves a stop. A breakpoint under the instruction pointer is stepped past
// and re-armed on the following single-step event.
bool Win32NativeDebugBackend::resumeUnlocked(NativeDebugState next, const char* reason) {
    if (m_exception.code) {
        m_continueStatus = DBG_EXCEPTION_NOT_HANDLED;
        m_exception = {};
        clearRunTo();
        m_step = Step::None;
        next = NativeDebugState::Running;
    } else {
        m_continueStatus = DBG_CONTINUE;
        bool under = false;
        for (auto& bp : m_bps) {
            if (!bp.enabled || !bp.address) continue;
            if (bp.address == m_currentRip) { restoreBreakpoint(bp); under = true; }
            else applyBreakpoint(bp);
        }
        if (under && !m_inSingleStep) {
            if (m_step == Step::None) { m_step = Step::Rearm; m_stepTid = m_activeTid; }
            if (!singleStep()) return false;
        }
    }
    m_pendingContinue = true;
    m_state = next;
    m_stopReason = reason;
    m_cv.notify_all();
    return true;
}

bool Win32NativeDebugBackend::continueExecution() {
    std::lock_guard<std::mutex> lock(m_mu);
    if (m_state != NativeDebugState::Paused) {
        output("[native-debug] continue ignored, state=" + std::to_string((int)m_state));
        return false;
    }
    output("[native-debug] continue -> running");
    return resumeUnlocked(NativeDebugState::Running, "continue");
}

bool Win32NativeDebugBackend::pauseExecution() {
    std::lock_guard<std::mutex> lock(m_mu);
    if (!m_pi.hProcess || (m_state != NativeDebugState::Running && m_state != NativeDebugState::Stepping)) {
        return false;
    }
    m_pauseRequested = DebugBreakProcess(m_pi.hProcess) != FALSE;
    return m_pauseRequested;
}

bool Win32NativeDebugBackend::singleStep() {
    if (!setTrapFlag(true)) return false;
    m_prevRip = m_currentRip;
    m_prevRsp = m_currentRsp;
    m_inSingleStep = true;
    return true;
}

bool Win32NativeDebugBackend::runTo(uint64_t address, uint64_t minRsp) {
    clearRunTo();
    m_runTo = {};
    m_runTo.address = address;
    m_runToRsp = minRsp;
    NativeDebugBp* user = findBpByAddress(address);
    if (!user || !user->enabled) {
        if (!applyBreakpoint(m_runTo)) return false;
    }
    m_runToActive = true;
    return true;
}

void Win32NativeDebugBackend::clearRunTo() {
    if (m_runTo.applied) restoreBreakpoint(m_runTo);
    m_runToActive = false;
}

bool Win32NativeDebugBackend::runOut() {
    std::vector<NativeDebugFrame> frames;
    walkStackUnlocked(frames);
    if (frames.size() < 2) return false;
    return runTo(frames[1].rip, frames[1].rsp);
}

bool Win32NativeDebugBackend::beginStep(Step kind) {
    std::lock_guard<std::mutex> lock(m_mu);
    if (m_state != NativeDebugState::Paused || !m_pi.hProcess) return false;
    m_step = kind;
    m_stepTid = m_activeTid;
    m_stepBudget = kMaxStepInstructions;
    m_stepFile.clear();
    m_stepLine = 0;
    if (m_sym) m_sym->userLineAt(m_currentRip, m_stepFile, m_stepLine);
    const bool ok = m_exception.code ? true : kind == Step::Out ? runOut() : singleStep();
    if (!ok) { m_step = Step::None; return false; }
    return resumeUnlocked(NativeDebugState::Stepping, kind == Step::Into ? "step_into" : kind == Step::Over ? "step_over" : "step_out");
}

bool Win32NativeDebugBackend::stepInto() { return beginStep(Step::Into); }
bool Win32NativeDebugBackend::stepOver() { return beginStep(Step::Over); }
bool Win32NativeDebugBackend::stepOut() { return beginStep(Step::Out); }

void Win32NativeDebugBackend::finishStep() {
    const bool entry = m_step == Step::Entry;
    pause(entry ? "entry" : "step");
}

// Decides, after one instruction or a completed call, whether the step is over.
void Win32NativeDebugBackend::advanceStep() {
    if (m_step == Step::Out || m_step == Step::Entry || !m_stepLine || --m_stepBudget <= 0) { finishStep(); return; }
    std::string file;
    uint32_t line = 0;
    const bool known = m_sym->userLineAt(m_currentRip, file, line);
    if (known && (line != m_stepLine || file != m_stepFile)) {
        finishStep();
        return;
    }
    if (!known) {
        // Left code with source. Run back out if a caller has any.
        std::vector<NativeDebugFrame> frames;
        walkStackUnlocked(frames);
        for (size_t i = 1; i < frames.size(); ++i) {
            if (!frames[i].line) continue;
            std::string f;
            uint32_t l = 0;
            if (m_sym->userLineAt(frames[i].rip - 1, f, l)) {
                if (runTo(frames[i].rip, frames[i].rsp)) return;
                break;
            }
        }
        m_step = Step::None;
        m_state = NativeDebugState::Running;
        m_stopReason = "continue";
        return;
    }
    if (!singleStep()) finishStep();
}

bool Win32NativeDebugBackend::addBreakpointAddressUnlocked(uint64_t address,
                                                           const std::string& label) {
    if (findBpByAddress(address)) {
        return true;
    }
    NativeDebugBp bp{};
    bp.address = address;
    bp.label = label;
    if (m_runToActive && m_runTo.applied && m_runTo.address == address) restoreBreakpoint(m_runTo);
    if (m_pi.hProcess && !(m_state == NativeDebugState::Paused && address == m_currentRip)) {
        if (!applyBreakpoint(bp)) {
            return false;
        }
    }
    m_bps.push_back(bp);
    return true;
}

bool Win32NativeDebugBackend::addBreakpointExport(const std::string& exportName) {
    std::lock_guard<std::mutex> lock(m_mu);
    for (const auto& bp : m_bps) if (bp.byExport && bp.label == exportName) return true;
    auto it = m_exports.find(exportName);
    if (it == m_exports.end() || !m_pi.hProcess) {
        NativeDebugBp bp{};
        bp.label = exportName;
        bp.byExport = true;
        m_bps.push_back(bp);
        return true;
    }
    if (!addBreakpointAddressUnlocked(it->second, exportName)) return false;
    findBpByAddress(it->second)->byExport = true;
    return true;
}

bool Win32NativeDebugBackend::addBreakpointAddress(uint64_t address, const std::string& label) {
    if (address == 0) return addBreakpointExport(label);
    std::lock_guard<std::mutex> lock(m_mu);
    return addBreakpointAddressUnlocked(address, label);
}

bool Win32NativeDebugBackend::bindSource(NativeSourceBp& bp) {
    if (bp.address) return true;
    uint64_t addr = 0;
    uint32_t bound = 0;
    if (!m_sym || !m_sym->findLine(bp.file, bp.line, addr, bound)) return false;
    const bool fresh = !findBpByAddress(addr);
    if (!addBreakpointAddressUnlocked(addr, leaf(bp.file) + ":" + std::to_string(bound))) return false;
    if (fresh) findBpByAddress(addr)->source = true;
    bp.address = addr;
    bp.boundLine = bound;
    return true;
}

bool Win32NativeDebugBackend::addSourceBreakpoint(const std::string& file, uint32_t line) {
    if (file.empty() || !line) return false;
    std::lock_guard<std::mutex> lock(m_mu);
    const std::string key = normPath(file);
    for (const auto& bp : m_sourceBps) if (bp.line == line && normPath(bp.file) == key) return true;
    NativeSourceBp bp;
    bp.file = file;
    bp.line = line;
    if (m_sym && !bindSource(bp)) return false;
    m_sourceBps.push_back(bp);
    return true;
}

bool Win32NativeDebugBackend::removeSourceBreakpoint(const std::string& file, uint32_t line) {
    std::lock_guard<std::mutex> lock(m_mu);
    const std::string key = normPath(file);
    auto it = std::find_if(m_sourceBps.begin(), m_sourceBps.end(),
                           [&](const NativeSourceBp& b) { return b.line == line && normPath(b.file) == key; });
    if (it == m_sourceBps.end()) return false;
    const uint64_t addr = it->address;
    m_sourceBps.erase(it);
    if (addr && std::none_of(m_sourceBps.begin(), m_sourceBps.end(), [&](const NativeSourceBp& b) { return b.address == addr; })) {
        NativeDebugBp* bp = findBpByAddress(addr);
        if (bp && bp->source) {
            restoreBreakpoint(*bp);
            m_bps.erase(m_bps.begin() + (bp - m_bps.data()));
            if (m_runToActive && m_runTo.address == addr) applyBreakpoint(m_runTo);
        }
    }
    return true;
}

std::vector<NativeSourceBp> Win32NativeDebugBackend::sourceBreakpoints() const {
    std::lock_guard<std::mutex> lock(m_mu);
    return m_sourceBps;
}

bool Win32NativeDebugBackend::addDataBreakpointAddress(uint64_t address,
                                                       uint32_t size,
                                                       const std::string& label) {
    std::lock_guard<std::mutex> lock(m_mu);
    if (address == 0) return false;
    for (auto& bp : m_dataBps) {
        if (bp.address == address) {
            bp.size = size;
            bp.label = label;
            bp.enabled = true;
            armDataBreakpointsUnlocked();
            return true;
        }
    }
    DataBp bp;
    bp.address = address;
    bp.size = size;
    bp.label = label;
    m_dataBps.push_back(bp);
    return armDataBreakpointsUnlocked();
}

void Win32NativeDebugBackend::clearDataBreakpoints() {
    std::lock_guard<std::mutex> lock(m_mu);
    m_dataBps.clear();
    armDataBreakpointsUnlocked();
}

// Arm the first enabled data breakpoint in DR0 on every live thread.
bool Win32NativeDebugBackend::armDataBreakpointsUnlocked() {
    DWORD64 dr0 = 0, dr7 = 0;
    for (const auto& d : m_dataBps) {
        if (!d.enabled) continue;
        // LEN0: 00=1, 01=2, 11=4, 10=8 bytes. RW0=11 watches reads and writes.
        const uint64_t len = d.size >= 8 ? 2 : d.size >= 4 ? 3 : d.size >= 2 ? 1 : 0;
        dr0 = d.address;
        dr7 = 0x1ull | (0x3ull << 16) | (len << 18);
        break;
    }
    bool ok = false;
    for (auto& t : m_threads) {
        if (!t.alive) continue;
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (!GetThreadContext(t.handle, &ctx)) continue;
        ctx.Dr0 = dr0;
        ctx.Dr6 = 0;
        ctx.Dr7 = dr7;
        ok = SetThreadContext(t.handle, &ctx) != FALSE || ok;
    }
    if (dr0) output("[native-debug] arm dr0=" + std::to_string(dr0) + " dr7=" + std::to_string(dr7) + " ok=" + (ok ? "1" : "0"));
    return ok || m_threads.empty();
}

bool Win32NativeDebugBackend::removeBreakpointAddress(uint64_t address) {
    std::lock_guard<std::mutex> lock(m_mu);
    auto it = std::find_if(m_bps.begin(), m_bps.end(),
                           [&](const NativeDebugBp& b) { return b.address == address; });
    if (it == m_bps.end()) {
        return false;
    }
    restoreBreakpoint(*it);
    m_bps.erase(it);
    if (m_runToActive && m_runTo.address == address) applyBreakpoint(m_runTo);
    return true;
}

bool Win32NativeDebugBackend::clearBreakpoints() {
    std::lock_guard<std::mutex> lock(m_mu);
    for (auto& bp : m_bps) {
        restoreBreakpoint(bp);
    }
    m_bps.clear();
    m_sourceBps.clear();
    if (m_runToActive) applyBreakpoint(m_runTo);
    return true;
}

bool Win32NativeDebugBackend::readMemory(uint64_t address, void* buffer, size_t size) const {
    std::lock_guard<std::mutex> lock(m_mu);
    if (!m_pi.hProcess || !buffer || size == 0) {
        return false;
    }
    if (!readProc(m_pi.hProcess, address, buffer, size)) return false;
    // Show the program's own bytes under planted breakpoints.
    auto* out = static_cast<uint8_t*>(buffer);
    for (const auto& bp : m_bps)
        if (bp.applied && bp.address >= address && bp.address - address < size) out[bp.address - address] = bp.original;
    if (m_runTo.applied && m_runTo.address >= address && m_runTo.address - address < size) out[m_runTo.address - address] = m_runTo.original;
    return true;
}

bool Win32NativeDebugBackend::evaluateExpression(const std::string& expression,
                                                 std::string& outValue) const {
    std::lock_guard<std::mutex> lock(m_mu);
    const std::string e = trim(expression);
    auto vit = m_variables.find(e);
    if (vit != m_variables.end()) {
        outValue = vit->second;
        return true;
    }
    if (m_sym && m_state == NativeDebugState::Paused) {
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        const Value v = m_sym->lookup(e);
        if (v.ok) { outValue = m_sym->format(v); return true; }
    }
    auto eit = m_exports.find(e);
    if (eit != m_exports.end() && m_pi.hProcess) {
        int32_t v = 0;
        if (readProc(m_pi.hProcess, eit->second, &v, sizeof(v))) {
            outValue = std::to_string(v) + " (" + hex(eit->second) + ")";
            return true;
        }
    }
    if ((e.rfind("0x", 0) == 0 || e.rfind("0X", 0) == 0) && e.find_first_not_of("0123456789abcdefABCDEF", 2) == std::string::npos) {
        int32_t v = 0;
        if (m_pi.hProcess && readProc(m_pi.hProcess, strtoull(e.c_str(), nullptr, 16), &v, sizeof(v))) {
            outValue = std::to_string(v);
            return true;
        }
    }
    if (m_sym && m_state == NativeDebugState::Paused) {
        std::lock_guard<std::recursive_mutex> g(dbghelpLock());
        Eval ev{*m_sym, m_registers, e};
        const Value v = ev.run();
        if (v.ok) {
            outValue = v.literal && !e.empty() && (e[0] == '&' || e[0] == '$') ? hex(static_cast<uint64_t>(v.integer)) : m_sym->format(v);
            return true;
        }
    }
    outValue = "<unevaluable>";
    return false;
}

bool Win32NativeDebugBackend::resolveAddress(const std::string& expression, uint64_t& address) const {
    std::lock_guard<std::mutex> lock(m_mu);
    const std::string e = trim(expression);
    if (e.rfind("0x", 0) == 0 || e.rfind("0X", 0) == 0) {
        char* end = nullptr;
        address = strtoull(e.c_str(), &end, 16);
        if (end && !*end) return true;
    }
    auto r = m_registers.find(!e.empty() && e[0] == '$' ? e.substr(1) : e);
    if (r != m_registers.end()) { address = r->second; return true; }
    if (!m_sym || m_state != NativeDebugState::Paused) return false;
    std::lock_guard<std::recursive_mutex> g(dbghelpLock());
    Eval ev{*m_sym, m_registers, e};
    const Value v = ev.run();
    if (!v.ok) return false;
    // A bare variable names its own storage; a pointer names its target.
    const bool pointer = !v.literal && m_sym->tag(v.type) == TagPointer;
    address = v.inMemory && !pointer ? v.addr : static_cast<uint64_t>(v.integer);
    return true;
}

NativeDebugSnapshot Win32NativeDebugBackend::snapshotUnlocked() const {
    NativeDebugSnapshot s;
    s.state = m_state;
    s.pid = m_pi.dwProcessId;
    s.exitCode = m_exitCode;
    s.rip = m_currentRip;
    s.rsp = m_currentRsp;
    s.imageBase = m_imageBase;
    s.stopReason = m_stopReason;
    s.threads = m_threads;
    s.exports = m_exports;
    s.variables = m_variables;
    s.registers = m_registers;
    s.exception = m_exception;
    s.stopCount = m_stopCount;
    if (m_state == NativeDebugState::Paused) walkStackUnlocked(s.stack);
    return s;
}

NativeDebugSnapshot Win32NativeDebugBackend::snapshot() const {
    std::lock_guard<std::mutex> lock(m_mu);
    return snapshotUnlocked();
}

void Win32NativeDebugBackend::cleanupHandles() {
    m_sym.reset();
    // Windows closes the handles delivered with debug events itself.
    if (m_pi.hThread) CloseHandle(m_pi.hThread);
    if (m_pi.hProcess) CloseHandle(m_pi.hProcess);
    m_threads.clear();
    m_activeThread = nullptr;
    m_activeTid = 0;
    ZeroMemory(&m_pi, sizeof(m_pi));
}

NativeDebugBp* Win32NativeDebugBackend::findBpByAddress(uint64_t address) {
    for (auto& bp : m_bps) {
        if (bp.address == address && address) {
            return &bp;
        }
    }
    return nullptr;
}

bool Win32NativeDebugBackend::applyBreakpoint(NativeDebugBp& bp) {
    if (!m_pi.hProcess || bp.address == 0 || bp.applied) {
        return bp.address != 0;
    }
    if (!readProc(m_pi.hProcess, bp.address, &bp.original, 1)) {
        return false;
    }
    const uint8_t int3 = 0xCC;
    if (!writeProc(m_pi.hProcess, bp.address, &int3, 1)) {
        return false;
    }
    bp.applied = true;
    return true;
}

bool Win32NativeDebugBackend::restoreBreakpoint(NativeDebugBp& bp) {
    if (!m_pi.hProcess || !bp.applied || bp.address == 0) {
        bp.applied = false;
        return true;
    }
    bp.applied = false;
    return writeProc(m_pi.hProcess, bp.address, &bp.original, 1);
}

bool Win32NativeDebugBackend::getContext(CONTEXT& ctx) const {
    if (!m_activeThread) {
        return false;
    }
    ctx.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
    return GetThreadContext(m_activeThread, &ctx) != FALSE;
}

bool Win32NativeDebugBackend::setContext(const CONTEXT& ctx) const {
    if (!m_activeThread) {
        return false;
    }
    return SetThreadContext(m_activeThread, &ctx) != FALSE;
}

bool Win32NativeDebugBackend::setTrapFlag(bool enable) {
    CONTEXT ctx{};
    if (!getContext(ctx)) {
        return false;
    }
    if (enable) {
        ctx.EFlags |= kTrapFlag;
    } else {
        ctx.EFlags &= ~kTrapFlag;
    }
    return setContext(ctx);
}

bool Win32NativeDebugBackend::resolveExportsFromImage() {
    if (!m_pi.hProcess || m_imageBase == 0) {
        return false;
    }
    IMAGE_DOS_HEADER dos{};
    if (!readProc(m_pi.hProcess, m_imageBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!readProc(m_pi.hProcess, m_imageBase + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return false;
    }
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!readProc(m_pi.hProcess, m_imageBase + dir.VirtualAddress, &exp, sizeof(exp))) {
        return false;
    }
    if (exp.NumberOfNames == 0 || exp.NumberOfFunctions == 0) {
        return false;
    }
    std::vector<DWORD> names(exp.NumberOfNames);
    std::vector<WORD> ords(exp.NumberOfNames);
    std::vector<DWORD> funcs(exp.NumberOfFunctions);
    if (!readProc(m_pi.hProcess, m_imageBase + exp.AddressOfNames, names.data(), names.size() * sizeof(DWORD)) ||
        !readProc(m_pi.hProcess, m_imageBase + exp.AddressOfNameOrdinals, ords.data(), ords.size() * sizeof(WORD)) ||
        !readProc(m_pi.hProcess, m_imageBase + exp.AddressOfFunctions, funcs.data(), funcs.size() * sizeof(DWORD))) {
        return false;
    }
    m_exports.clear();
    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
        char name[256]{};
        SIZE_T got = 0;
        ReadProcessMemory(m_pi.hProcess, reinterpret_cast<LPCVOID>(m_imageBase + names[i]), name, sizeof(name) - 1, &got);
        if (!got) continue;
        const WORD ord = ords[i];
        if (ord >= funcs.size()) {
            continue;
        }
        uint64_t abs = m_imageBase + funcs[ord];
        // Follow incremental-link thunks: E9 rel32 or FF 25 abs64.
        uint8_t stub[16]{};
        if (readProc(m_pi.hProcess, abs, stub, sizeof(stub))) {
            int32_t rel = 0;
            if (stub[0] == 0xE9) {
                std::memcpy(&rel, &stub[1], 4);
                abs = abs + 5 + static_cast<int64_t>(rel);
            } else if (stub[0] == 0xFF && stub[1] == 0x25) {
                std::memcpy(&rel, &stub[2], 4);
                const uint64_t slot = abs + 6 + static_cast<int64_t>(rel);
                uint64_t target = 0;
                if (readProc(m_pi.hProcess, slot, &target, sizeof(target)) && target) {
                    abs = target;
                }
            }
        }
        m_exports[name] = abs;
    }
    for (auto& bp : m_bps) {
        if (bp.address == 0 && !bp.label.empty()) {
            auto it = m_exports.find(bp.label);
            if (it != m_exports.end()) {
                bp.address = it->second;
                const bool applied = applyBreakpoint(bp);
                output("[native-debug] BP_BIND label=" + bp.label + " address=" + hex(bp.address) + " applied=" + (applied ? "1" : "0"));
            } else {
                output("[native-debug] BP_BIND_MISSING label=" + bp.label);
            }
        }
    }
    return !m_exports.empty();
}

void Win32NativeDebugBackend::loadModule(HANDLE file, uint64_t base) {
    if (m_sym) {
        m_sym->load(file, base, base == m_imageBase ? m_exePath : std::string());
        for (auto& bp : m_sourceBps) bindSource(bp);
    }
    if (file) CloseHandle(file);
}

bool Win32NativeDebugBackend::refreshVariablesUnlocked() {
    m_variables.clear();
    m_registers.clear();
    if (!m_pi.hProcess) {
        return false;
    }
    CONTEXT c{};
    if (getContext(c)) {
        m_registers = {{"rax", c.Rax}, {"rbx", c.Rbx}, {"rcx", c.Rcx}, {"rdx", c.Rdx}, {"rsi", c.Rsi}, {"rdi", c.Rdi},
                       {"rbp", c.Rbp}, {"rsp", c.Rsp}, {"r8", c.R8}, {"r9", c.R9}, {"r10", c.R10}, {"r11", c.R11},
                       {"r12", c.R12}, {"r13", c.R13}, {"r14", c.R14}, {"r15", c.R15}, {"rip", c.Rip}, {"eflags", c.EFlags}};
        if (m_sym) {
            std::lock_guard<std::recursive_mutex> g(dbghelpLock());
            m_sym->ctx = c;
            for (const auto& l : m_sym->locals()) m_variables[l.name] = m_sym->format(m_sym->at(l.type, l.addr));
        }
    }
    // Exported globals of the bundled verification fixture.
    for (const char* name : {"g_watch_value", "g_hit_counter"}) {
        auto it = m_exports.find(name);
        int32_t v = 0;
        if (it != m_exports.end() && readProc(m_pi.hProcess, it->second, &v, sizeof(v))) m_variables[name] = std::to_string(v);
    }
    m_variables["$rip"] = hex(m_currentRip);
    m_variables["$rsp"] = hex(m_currentRsp);
    return true;
}

bool Win32NativeDebugBackend::walkStackUnlocked(std::vector<NativeDebugFrame>& out) const {
    out.clear();
    if (!m_pi.hProcess || !m_activeThread) {
        return false;
    }
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(m_activeThread, &ctx)) {
        return false;
    }
    STACKFRAME64 frame{};
    frame.AddrPC.Offset = ctx.Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = ctx.Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Offset = ctx.Rsp;
    frame.AddrStack.Mode = AddrModeFlat;

    std::lock_guard<std::recursive_mutex> g(dbghelpLock());
    for (int i = 0; i < 64; ++i) {
        if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, m_pi.hProcess, m_activeThread, &frame, &ctx,
                         nullptr, SymFunctionTableAccess64, SymGetModuleBase64, nullptr)) {
            if (i == 0) { frame.AddrPC.Offset = m_currentRip; frame.AddrStack.Offset = m_currentRsp; }
            else break;
        }
        if (frame.AddrPC.Offset == 0) {
            break;
        }
        NativeDebugFrame f;
        f.rip = frame.AddrPC.Offset;
        f.rsp = frame.AddrStack.Offset;
        if (m_sym) {
            const auto* m = m_sym->moduleAt(f.rip);
            if (!m && i > 0) break;
            if (m) f.module = m->name;
            // A return address can sit on the following line.
            const uint64_t at = i ? f.rip - 1 : f.rip;
            m_sym->functionAt(at, f.symbol);
            m_sym->lineAt(at, f.file, f.line);
        }
        if (f.symbol.empty()) {
            for (const auto& e : m_exports) {
                if (f.rip >= e.second && f.rip < e.second + 0x40) { f.symbol = e.first; break; }
            }
        }
        if (f.symbol.empty()) f.symbol = hex(f.rip);
        out.push_back(f);
    }
    return !out.empty();
}

void Win32NativeDebugBackend::pause(const std::string& reason) {
    clearRunTo();
    m_step = Step::None;
    m_inSingleStep = false;
    m_state = NativeDebugState::Paused;
    m_pendingContinue = false;
    ++m_stopCount;
    for (auto& bp : m_bps) if (bp.enabled && bp.address && bp.address != m_currentRip) applyBreakpoint(bp);
    if (!m_dataBps.empty()) armDataBreakpointsUnlocked();
    refreshVariablesUnlocked();
    publishState(reason);
}

void Win32NativeDebugBackend::publishState(const std::string& reason) {
    m_stopReason = reason;
    m_cv.notify_all();
    // Callback must not re-enter backend APIs (PostMessage / queue only).
    if (m_onState) m_onState(snapshotUnlocked());
}

void Win32NativeDebugBackend::eventThreadMain() {
    // Own CreateProcess on the WaitForDebugEvent thread (Windows requirement).
    {
        std::lock_guard<std::mutex> lock(m_mu);
        std::string cmd = "\"" + m_exePath + "\"";
        if (!m_args.empty()) {
            cmd += " ";
            cmd += m_args;
        }
        std::vector<char> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back('\0');
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        ZeroMemory(&m_pi, sizeof(m_pi));
        const char* cwdPtr = m_cwd.empty() ? nullptr : m_cwd.c_str();
        const BOOL ok = CreateProcessA(
            m_exePath.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
            DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, nullptr, cwdPtr, &si,
            &m_pi);
        if (!ok) {
            m_state = NativeDebugState::Error;
            publishState("CreateProcess DEBUG_ONLY_THIS_PROCESS failed");
            return;
        }
        if (m_stopRequested) TerminateProcess(m_pi.hProcess, 0xDEAD);
    }

    DEBUG_EVENT ev{};
    while (true) {
        const BOOL got = WaitForDebugEvent(&ev, 100);
        std::unique_lock<std::mutex> lock(m_mu);
        if (m_detach) {
            if (got) {
                DWORD status = DBG_CONTINUE;
                if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                    const auto& ex = ev.u.Exception.ExceptionRecord;
                    const uint64_t a = reinterpret_cast<uint64_t>(ex.ExceptionAddress);
                    if (ex.ExceptionCode == EXCEPTION_BREAKPOINT && findBpByAddress(a)) {
                        for (auto& t : m_threads) if (t.tid == ev.dwThreadId) {
                            CONTEXT c{};
                            c.ContextFlags = CONTEXT_CONTROL;
                            if (GetThreadContext(t.handle, &c)) { c.Rip = a; SetThreadContext(t.handle, &c); }
                        }
                    } else if (ex.ExceptionCode != EXCEPTION_BREAKPOINT && ex.ExceptionCode != EXCEPTION_SINGLE_STEP) {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                else if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
            }
            m_sym.reset();
            DebugSetProcessKillOnExit(FALSE);
            DebugActiveProcessStop(m_pi.dwProcessId);
            break;
        }
        if (!got) continue;

        handleDebugEvent(ev);
        // Once stopping, every remaining event is drained without waiting.
        m_cv.wait(lock, [this] { return m_state != NativeDebugState::Paused || m_pendingContinue || m_stopRequested; });
        m_pendingContinue = false;
        if (m_detach) {
            for (auto& bp : m_bps) restoreBreakpoint(bp);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, m_continueStatus);
            m_sym.reset();
            DebugSetProcessKillOnExit(FALSE);
            DebugActiveProcessStop(m_pi.dwProcessId);
            break;
        }
        const DWORD status = m_continueStatus;
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) m_sym.reset();
        lock.unlock();
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            WaitForSingleObject(m_pi.hProcess, 5000);
            break;
        }
    }

    std::lock_guard<std::mutex> lock(m_mu);
    m_sym.reset();
    m_state = NativeDebugState::Terminated;
    m_cv.notify_all();
}

void Win32NativeDebugBackend::handleDebugEvent(const DEBUG_EVENT& ev) {
    m_continueStatus = DBG_CONTINUE;

    switch (ev.dwDebugEventCode) {
    case CREATE_PROCESS_DEBUG_EVENT: {
        m_imageBase = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpBaseOfImage);
        NativeDebugThreadInfo t;
        t.tid = ev.dwThreadId;
        t.handle = ev.u.CreateProcessInfo.hThread;
        m_threads.push_back(t);
        m_activeThread = t.handle;
        m_activeTid = t.tid;
        resolveExportsFromImage();
        m_sym = std::make_unique<NativeDebugSymbols>(m_pi.hProcess, m_exePath);
        loadModule(ev.u.CreateProcessInfo.hFile, m_imageBase);
        for (const auto& bp : m_sourceBps)
            output(bp.address ? "[native-debug] BP_BIND " + bp.file + ":" + std::to_string(bp.boundLine)
                              : "[native-debug] BP_UNBOUND " + bp.file + ":" + std::to_string(bp.line));
        if (m_breakOnEntry) {
            for (const char* name : {"main", "wmain", "WinMain", "wWinMain"}) {
                const uint64_t fn = m_sym->symbol(name);
                if (!fn) continue;
                if (runTo(m_sym->bodyStart(fn), 0)) m_step = Step::Entry;
                break;
            }
        }
        m_state = NativeDebugState::Running;
        output("[native-debug] CREATE_PROCESS imageBase resolved exports=" + std::to_string(m_exports.size()));
        m_cv.notify_all();
        break;
    }
    case CREATE_THREAD_DEBUG_EVENT: {
        NativeDebugThreadInfo t;
        t.tid = ev.dwThreadId;
        t.handle = ev.u.CreateThread.hThread;
        m_threads.push_back(t);
        if (!m_dataBps.empty()) armDataBreakpointsUnlocked();
        break;
    }
    case EXIT_THREAD_DEBUG_EVENT: {
        for (auto& t : m_threads) {
            if (t.tid == ev.dwThreadId) t.alive = false;
        }
        if (m_activeTid == ev.dwThreadId) m_activeThread = nullptr;
        if (m_step != Step::None && m_step != Step::Entry && m_stepTid == ev.dwThreadId) {
            clearRunTo();
            m_step = Step::None;
            m_inSingleStep = false;
            for (auto& bp : m_bps) if (bp.enabled && bp.address) applyBreakpoint(bp);
            m_state = NativeDebugState::Running;
        }
        break;
    }
    case EXIT_PROCESS_DEBUG_EVENT: {
        m_exitCode = ev.u.ExitProcess.dwExitCode;
        m_state = NativeDebugState::Terminated;
        m_activeThread = nullptr;
        m_exception = {};
        output("[native-debug] EXIT_PROCESS code=" + std::to_string(m_exitCode));
        publishState("exit_process");
        break;
    }
    case LOAD_DLL_DEBUG_EVENT:
        loadModule(ev.u.LoadDll.hFile, reinterpret_cast<uint64_t>(ev.u.LoadDll.lpBaseOfDll));
        break;
    case UNLOAD_DLL_DEBUG_EVENT:
        if (m_sym) m_sym->unload(reinterpret_cast<uint64_t>(ev.u.UnloadDll.lpBaseOfDll));
        break;
    case OUTPUT_DEBUG_STRING_EVENT: {
        const auto& o = ev.u.DebugString;
        if (o.lpDebugStringData && o.nDebugStringLength > 0 && m_pi.hProcess) {
            std::string text;
            if (o.fUnicode) {
                std::wstring w(o.nDebugStringLength, L'\0');
                SIZE_T got = 0;
                ReadProcessMemory(m_pi.hProcess, o.lpDebugStringData, w.data(), w.size() * 2, &got);
                w.resize(got / 2);
                const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
                text.resize(n > 0 ? n : 0);
                if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), text.data(), n, nullptr, nullptr);
            } else {
                text.assign(o.nDebugStringLength, '\0');
                SIZE_T got = 0;
                ReadProcessMemory(m_pi.hProcess, o.lpDebugStringData, text.data(), text.size(), &got);
                text.resize(got);
            }
            while (!text.empty() && (text.back() == '\0' || text.back() == '\n' || text.back() == '\r')) text.pop_back();
            output("[debuggee] " + text);
        }
        break;
    }
    case EXCEPTION_DEBUG_EVENT:
        handleException(ev);
        break;
    default:
        break;
    }
}

void Win32NativeDebugBackend::handleException(const DEBUG_EVENT& ev) {
    const auto& ex = ev.u.Exception.ExceptionRecord;
    const bool first = ev.u.Exception.dwFirstChance != 0;
    const DWORD code = ex.ExceptionCode;
    const uint64_t addr = reinterpret_cast<uint64_t>(ex.ExceptionAddress);
    if (m_stopRequested) return;

    const bool isBreak = code == EXCEPTION_BREAKPOINT;
    const bool isStep = code == EXCEPTION_SINGLE_STEP;
    if (!isBreak && !isStep && first) {
        // Exceptions programs raise and handle in normal operation.
        const std::string name = exceptionName(code);
        if (name.empty() || code == 0xE06D7363) {
            if (code == 0xE06D7363) output("[native-debug] C++ exception thrown at " + hex(addr));
            m_continueStatus = DBG_EXCEPTION_NOT_HANDLED;
            return;
        }
    }
    if (isBreak && !m_loaderBreakSeen) { m_loaderBreakSeen = true; return; }

    HANDLE thread = nullptr;
    for (auto& t : m_threads) if (t.tid == ev.dwThreadId && t.alive) thread = t.handle;
    if (!thread) return;
    const HANDLE prevThread = m_activeThread;
    const DWORD prevTid = m_activeTid;
    const uint64_t prevRip = m_currentRip, prevRsp = m_currentRsp;
    m_activeThread = thread;
    m_activeTid = ev.dwThreadId;
    CONTEXT ctx{};
    if (!getContext(ctx)) return;
    m_currentRip = ctx.Rip;
    m_currentRsp = ctx.Rsp;

    auto keepOther = [&] {
        m_activeThread = prevThread;
        m_activeTid = prevTid;
        m_currentRip = prevRip;
        m_currentRsp = prevRsp;
    };

    if (isBreak) {
        NativeDebugBp* bp = findBpByAddress(addr);
        const bool reached = m_runToActive && m_runTo.address == addr;
        if ((bp && bp->applied) || reached) {
            ctx.Rip = addr;
            setContext(ctx);
            m_currentRip = addr;
            if (bp) {
                restoreBreakpoint(*bp);
                bp->hitCount++;
                for (auto& s : m_sourceBps) if (s.address == addr) s.hitCount++;
                output("[native-debug] BP hit " + bp->label + " rip=" + hex(addr));
                const std::string label = bp->label;
                pause("breakpoint:" + label);
                return;
            }
            const bool mine = m_step == Step::Entry || m_stepTid == ev.dwThreadId;
            if (!mine || ctx.Rsp < m_runToRsp) {
                // Another thread or a deeper recursive call: pass through.
                restoreBreakpoint(m_runTo);
                m_passTid = ev.dwThreadId;
                setTrapFlag(true);
                return;
            }
            clearRunTo();
            m_stepTid = ev.dwThreadId;
            advanceStep();
            return;
        }
        if (m_pauseRequested) {
            m_pauseRequested = false;
            // Report the main thread, where the program's own code runs.
            if (!m_threads.empty() && m_threads.front().alive) {
                m_activeThread = m_threads.front().handle;
                m_activeTid = m_threads.front().tid;
                CONTEXT c{};
                if (getContext(c)) {
                    if (c.EFlags & kTrapFlag) { c.EFlags &= ~kTrapFlag; setContext(c); }
                    m_currentRip = c.Rip;
                    m_currentRsp = c.Rsp;
                }
            }
            pause("pause");
            return;
        }
        pause("debugbreak");
        return;
    }

    if (isStep) {
        if (m_passTid == ev.dwThreadId) {
            m_passTid = 0;
            setTrapFlag(false);
            if (m_runToActive) applyBreakpoint(m_runTo);
            keepOther();
            return;
        }
        setTrapFlag(false);
        for (auto& bp : m_bps) if (bp.enabled && bp.address) applyBreakpoint(bp);
        const bool stepping = m_inSingleStep && m_stepTid == ev.dwThreadId;
        if (stepping) m_inSingleStep = false;
        if (ctx.Dr6 & 0x1ull) {
            char msg[64];
            std::snprintf(msg, sizeof(msg), "data:0x%llx", static_cast<unsigned long long>(ctx.Dr0));
            pause(msg);
            return;
        }
        if (!stepping) { keepOther(); return; }
        if (m_step == Step::Rearm || m_step == Step::None || m_runToActive) {
            if (!m_runToActive) m_step = Step::None;
            return;
        }
        // A call just pushed the address after the previous instruction.
        uint64_t ret = 0;
        const bool called = m_currentRsp == m_prevRsp - 8 && readProc(m_pi.hProcess, m_currentRsp, &ret, 8) &&
                            ret > m_prevRip && ret <= m_prevRip + 15 && (m_currentRip < m_prevRip || m_currentRip > m_prevRip + 15);
        if (called && m_stepLine) {
            if (m_step == Step::Over) {
                if (runTo(ret, m_prevRsp)) return;
            } else {
                // Follow incremental-link and import thunks.
                uint64_t target = m_currentRip;
                uint8_t op[6]{};
                int32_t rel = 0;
                if (readProc(m_pi.hProcess, target, op, 6)) {
                    if (op[0] == 0xE9) { std::memcpy(&rel, op + 1, 4); target = target + 5 + static_cast<int64_t>(rel); }
                    else if (op[0] == 0xFF && op[1] == 0x25) {
                        std::memcpy(&rel, op + 2, 4);
                        readProc(m_pi.hProcess, target + 6 + static_cast<int64_t>(rel), &target, 8);
                    }
                }
                std::string file;
                uint32_t line = 0;
                if (!m_sym->userLineAt(target, file, line)) {
                    if (runTo(ret, m_prevRsp)) return;
                } else {
                    const uint64_t body = m_sym->bodyStart(target);
                    if (body != target && runTo(body, 0)) { m_step = Step::Out; return; }
                }
            }
        }
        advanceStep();
        return;
    }

    char reason[64];
    std::snprintf(reason, sizeof(reason), "exception=0x%08lX", static_cast<unsigned long>(code));
    setTrapFlag(false);
    m_exception = {};
    m_exception.code = code;
    m_exception.address = addr;
    m_exception.firstChance = first;
    m_exception.name = exceptionName(code);
    if (m_exception.name.empty()) m_exception.name = "Exception";
    if ((code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR) && ex.NumberParameters >= 2) {
        const auto kind = ex.ExceptionInformation[0];
        m_exception.detail = std::string(kind == 0 ? "reading" : kind == 8 ? "executing" : "writing") + " address " + hex(ex.ExceptionInformation[1]);
    }
    m_continueStatus = DBG_EXCEPTION_NOT_HANDLED;
    output(std::string("[native-debug] ") + reason + " " + m_exception.name);
    pause(reason);
}

}  // namespace rawrxd
