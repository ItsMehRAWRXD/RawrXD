# 12 — Data Structures, OOP & C/C++ Keywords (Where Everyday Words Mean Something Very Specific)

This page covers everyday words that become *precise technical tools* in programming — many of which trip people up when they read source code like `gv3_context.c`, `CompactPosting.cpp`, or `gv3_ramf.c`.

---

## 1. Data Structure & Math Words With Secret Meanings

### Tree vs Graph vs Linked List vs DAG
- **Tree**: Casual = oak tree in a forest. Programming = hierarchical data structure where each item (node) has **at most one parent** and children form branches (like folders on your computer!). Root is at the top (`root`), bottom items with no children are **leaves**. Git's internal snapshot structure is also a tree (`tree` objects listing filenames and blobs/subtrees!). Parse trees/ASTs represent source code syntax as a tree.
- **Graph**: Casual = bar chart or line chart of sales over time. Programming = mathematical network of **vertices** (nodes) connected by **edges** (links/arrows) — vertices and edges have **nothing** to do with charts or plots! A **DAG** (Directed Acyclic Graph) is a directed graph with **no cycles** (you can never follow arrows around in a circle back to where you started — task dependency graphs and function call graphs must be DAGs if you want a valid topological execution order!).
- **Linked List**: nodes where each node stores data plus a **pointer** to the next node (`next` — in `gv3_context.c` you literally saw `w->next = c->vh[b]` for chaining collided hash entries!). You cannot jump straight to item 500 by index; you start at head and follow `next` 500 times — an $O(n)$ walk!
- **Example**: `gv3_context.c` uses hash chains (linked lists attached to hash buckets `next` pointers), `CompactPosting` uses vectors, and GTI `plan` solves a shortest path over a graph of nodes and weighted edges.

### Node, Vertex, Edge, Leaf, Root
- **Node**: Casual = knot in wood, or node in a flower stem. Programming = one element/item in a linked list, tree, or graph. In cloud computing ("cluster node" / "worker node"), a node can mean an entire physical server machine!
- **Root**: Casual = tree root underground, or cause of a problem. Programming has **four** major meanings:
  1. Root of a tree (top-most node with no parent).
  2. Root user / `root` account on Linux/Unix — **all-powerful superuser administrator** (UID 0, like Windows `SYSTEM` or Administrator — running malware as `root` gives it total machine control!). Rooting a phone = getting admin/root access on Android.
  3. Root of a filesystem (`F:\` drive root, `/` root directory on Linux).
  4. Root cause of a bug, or mathematical square root $\sqrt{x}$.
- **Leaf**: Casual = green leaf falling off a tree in autumn. Programming = a node in a tree/graph with **no outgoing children** (or a **leaf function** in assembly/RE — a function that makes no calls to other functions!).
- **Branch** (data structure): edge/child subtree of a tree node — distinct from Git branch and CPU jump branch.

### Stack vs Queue vs Deque (Data Structures vs OS Constructs)
- **Stack (LIFO — Last In, First Out)**: like stacking plates in a cafeteria — you push onto the top and pop off the top (`push`, `pop`, `top`). Last plate put on is the first one taken off! Distinct from the **CPU call stack** (though the call stack *is* a LIFO stack data structure used by the CPU). A **stack trace** is a snapshot of nested function calls on a LIFO stack.
- **Queue (FIFO — First In, First Out)**: like a line of people waiting to buy tickets — first person in line is served first (`enqueue`/`push_back` to the tail, `dequeue`/`pop_front` from the head). Used in task schedulers, print queues, Windows **message queues** (`GetMessage` / `PostMessage` UI event queue!), and lock queues. A **priority queue** breaks strict FIFO by serving highest-priority item next (often implemented with a binary heap!).
- **Deque** (Double-Ended Queue, pronounced "deck"): push and pop from **both** ends (`std::deque`). Confusing name when spoken ("deck" vs "deek").

### Heap (Two Meanings in Programming!)
- **Heap #1 — Dynamic Memory Pool**: where `malloc`/`new`/`VirtualAlloc` memory is allocated (opposite of the call stack).
- **Heap #2 — Binary Heap Data Structure**: a binary tree stored in an array with the **heap property** — in a *max-heap*, every parent node is ≥ its children so the **maximum element is always at the root** in $O(1)$ time (`std::priority_queue` uses this!). A min-heap has the minimum at the root. Has nothing to do with `malloc` memory!
- **Heap #3 — Heapdump (`.hprof` / memory dump)**: file dump of heap contents for diagnosing memory leaks.

### Hash Function, Hash Table & Hash Bucket
- **Hash function**: deterministic mathematical function turning a string/key into a number (`chash` in `gv3_context.c` is FNV-1a hash multiplying by `16777619u` after XORing each byte!). Same input always → same hash number.
- **Hash table / hash map**: array of `size` slots (`buckets`) where `index = hash(key) & (size - 1)` (using bitmask `& (size-1)` instead of `% size` is fast when `size` is a power of two!). `O(1)` average lookup time.
- **Collision & Probing**: two different keys producing the **same bucket index** collide. Resolved via:
  - **Chaining** (each bucket holds a small linked list of entries — `vocab[idx]->next` in `gv3_context.c`).
  - **Open addressing / linear probing** (if slot `sl` is occupied by a different key, try `sl+1`, `sl+2`, ... up to probe limit — used in `fact_ht` probing in `gv3_context.c`).
- **Rehashing**: when table gets too full (load factor > threshold), allocate a **2× bigger** table and reinsert all keys so lookups stay fast (`v_grow_hash` in `gv3_context.c` doubles `vocab_size` up to `CX_VOCAB_H`).

### Set vs Map vs Dictionary vs Vector vs Array
- **Set**: Casual = set of dishes or TV set. Programming = collection of **unique** items with no duplicates (`std::set<int>`, Python `set()`). Unordered in hash sets, sorted in tree sets (`std::set`).
- **Map / Dictionary**: key → value lookup table (`key → value`). In C++, `std::map` is sorted by key (tree-based); `std::unordered_map` is a hash table (`token_to_id_` in `CompactPosting` is an `unordered_map<string, uint32_t>`). In Python, `dict` is a hash map (`d["answer"]`).
- **Array vs Vector (`std::vector`)**: Array = fixed-size contiguous block of elements (`int arr[100]`); `std::vector` = dynamically resizable array that allocates larger backing memory as you push elements (`push_back`) — amortized $O(1)$ append! Note `vec` vs vector in **math/ML**: a vector in ML is just a 1-D list of numbers (embedding vector)!

### String vs `std::string` vs C `char*` vs Literal
- **String literal**: text typed in quotes directly in source code `"hello"`. Usually stored in read-only `.rdata` memory — trying to modify it causes access violation (`0xC0000005` write fault on `.rdata`!). Note C `char *s = "hello"` is deprecated/error in C++ because string literals are `const char[]`!
- **Escaping characters**: `\n` (newline, byte 10, NOT letters backslash+n inside string!), `\r` (carriage return, byte 13), `\t` (tab), `\\` (single backslash), `\"` (quote inside quote), `\0` (NUL terminator byte 0!). In Python raw strings `r"C:\new"` the `\n` is **two literal characters** not newline — very useful for Windows paths!

---

## 2. Object-Oriented Programming & C++ Keywords (Hilarious Casual Meanings!)

### Class vs Object vs Instance ("for instance" vs "instance of a class")
- **Class**: Casual = school classroom or class of 2027, or social class. Programming = a **blueprint / template** describing what data fields and functions objects of this type have (e.g. `class CompactPostingIndex { ... }`).
- **Object**: Casual = physical thing (ball, rock) — or "I object!" protesting in court! Programming = a **concrete value** built from a class blueprint, occupying memory. (`CompactPostingIndex idx;` makes `idx` an object.)
- **Instance**: Casual = "for instance" (meaning *for example*! In English sentences "for instance" is just an example phrase — nothing to do with objects!). Programming = an **individual object created from a class** ("an instance of `CxSess` is `g_cx`"); also in cloud computing an AWS "EC2 instance" = a rented virtual server VM; in databases a database instance = a running database process! Instantiating a class = calling its constructor to create a new instance.
- **Constructor & Destructor**: Constructor = special function `ClassName(...)` run when an object is born (initializes fields — allocates memory). Destructor = `~ClassName()` run when object dies/goes out of scope (frees memory/closes handles). Casual "constructor" = construction worker building a house!

### Member, Attribute, Property, Field
- **Member**: Casual = member of a club or gym membership card. Programming = variable or function **belonging to a class/struct** (`f->subj` is a member field accessed via pointer arrow `->`; `obj.subj` via dot `.` — dot on value/reference, arrow `->` on pointer!).
- **Field**: Casual = grassy field on a farm, or magnetic field, or field of study. Programming = struct/class data member variable; or one column in a database record (`struct` fields like `subj, rel, obj, kind`).
- **Attribute**: Casual = personal characteristic ("patience is a good attribute"). Programming = object property/data member (`xml` attribute like `<tag attr="val">`, HTML attributes, C++ `[[nodiscard]]` attribute for compiler hints, Python `obj.attr`!).
- **Property**: Casual = real estate property (land/house ownership)! Programming = getter/setter property exposing controlled read/write access to an underlying value (`obj.Length` in C# looks like a field but secretly calls `get_Length()` function code).

### Public, Private, Protected, Friend (Access Specifiers)
- **Public**: accessible from **anywhere** outside code can call it. Casual: public park open to everyone.
- **Private**: accessible **only** by member functions of that same class (and declared friends) — external callers get a **compile error `C2248: cannot access private member`**. Casual: private property, keep out.
- **Protected**: accessible by the class itself **and its derived subclasses** — **not** general outside callers (C++ rules; in C# `protected` also allows same assembly depending on variant). **Not** just "password protected"!
- **Friend** (`friend class Foo;` in C++): one of the most famous surprising C++ keywords — declaring `Foo` a `friend` of `Bar` grants `Foo` **direct access to `Bar`'s private and protected members**, breaking encapsulation intentionally! Programmers joke: *"C++ is the language where your friends can touch your private parts"* — it's purely about compiler-enforced access permissions, nothing to do with social friendship.
- **`static` in C++ — FOUR different meanings in one tiny word!**:
  1. **Inside a function** (`static int count = 0;`): variable is created once and keeps its value between function calls (survives across returns — stored in `.data`, not stack!).
  2. **On a global variable/function at file scope** (`static int g_counter;` or `static int helper(...)` in `.c`): **internal linkage** — visible **only within that `.c` file**, invisible to other `.c` files at link time! That's why almost every helper function in `gv3_context.c` and `gv3_ramf.c` starts with `static` — so two `.c` files can both have `static int now(void)` without causing `LNK2005` duplicate symbol linker errors!
  3. **On a class member** (`static int count;`): shared by **all instances** of the class together (one shared copy, not one per object).
  4. **`static_assert(cond, "msg")`**: compile-time assertion checked by the compiler, not runtime! Also `static_cast<T>(x)` = compile-time type conversion.

### `const`, `constexpr`, `volatile`, `mutable`
- **`const`**: pointer/value is read-only after initialization — compiler rejects writes (`error C3892` assignment of read-only variable, or `C2663` calling non-const method on const object!). `const char *p` = pointer to constant characters (cannot modify characters via `p`, CAN change `p` to point elsewhere). `char * const p` = constant pointer (cannot change `p`, CAN modify characters). `const char * const p` = neither. Reading left-to-right or right-to-left (`const` applies to the thing immediately to its left — or right if none) takes practice!
- **Const correctness (`this` pointer)**: Non-`const` member functions cannot be called on `const` objects — that exact MSVC error `C2663` appeared in the project's `copilot-instructions.md` table because calling `.replace()` on a `const QByteArray` fails (`.replace()` mutates, so it isn't a `const` method — you must make a mutable copy first!).
- **`constexpr`**: value can be computed at **compile time** (like a constant expression `constexpr int N = 4096;` usable for array sizes `char buf[N]`). `const` only promises you won't change it at runtime — `const int n = atoi(argv[1]);` is `const` but **not** `constexpr`!
- **`volatile`**: **not** "chemically explosive"! In C/C++ and embedded/kernel code, `volatile` tells the compiler *"this memory location can change outside this function's control (e.g. hardware register, DMA, another process writing shared memory) — do NOT cache it in a CPU register, re-read it from memory every time you access it!"* In our `gv3_context.c` and `gv3_ramf.c` code you saw `static volatile LONG64 g_freq;` (updated via `InterlockedCompareExchange64`). Note: `volatile` alone does **not** provide multi-thread synchronization — you still need mutexes/interlocked ops for compound updates!
- **`mutable`**: allows a specific member field of a `const` object to be modified anyway — e.g. `mutable QMutex m_mutex;` in our `copilot-instructions.md` so `applyPatch(...) const` can still lock the mutex while keeping all other data read-only!

### `auto` and `decltype` (Type Deduction)
- **Casual**: `auto` = automatic transmission car; `auto` in old C meant automatic local storage class (nobody used it because locals are automatic by default!). In modern C++11+ (`auto x = 5;`), `auto` tells the compiler **infer the type from the right-hand side** (`int x = 5`). Typing `auto` on an unknown library return type saves typing `std::unordered_map<std::string, std::vector<uint64_t>>::const_iterator` — just write `auto it = map.find(key);`!

### `extern`, `static` linkage, `inline` & Linker Visibility
- **`extern`**: Casual = external student (intern/extra student attending classes without being a full-time degree student!). Programming = declares a variable/function **defined in another `.c`/`.cpp`/`.asm` file** so the linker resolves its address at link time (`extern int g_counter;` or `EXTERNDEF` in MASM). `extern "C"` specifically asks the C++ compiler to use **C linkage rules (no C++ name mangling)** so C++ code can call C functions compiled by `/TC`.
- **`inline`**: Casual = standing in line inline ("in line at the bank"). Programming = hints to the compiler to insert the function's machine code directly at each call site (inlining — eliminates `CALL`/`RET` overhead on tiny hot functions). In C++ `inline` on functions/variables also permits multiple definitions across files without ODR link errors.

### `struct` vs `class` vs `union` vs `enum`
- **`struct`**: groups named fields into a contiguous record (`struct CxFact { u32 subj, rel, obj, ...; }`). In C++ default access is `public` for `struct`, `private` for `class` (otherwise identical!). In C there are no class methods (only function pointers).
- **`union`**: Casual = labor union, marriage union, European Union (EU)! Programming = C `union` where **all member fields share the exact same starting memory address** — its total size is `max(sizeof(each field))`, and writing to one field overwrites bytes of the other fields! Used to reinterpret bits (e.g. treating 4 bytes as either `uint32_t` integer or `float` or 4 `u8` bytes) or save memory when only one variant is active at a time. Overlapping storage ≠ combining fields!
- **`enum` (enumeration)**: Casual = listing/enumerating items out loud ("let me enumerate the reasons..."). Programming = type defining named integer constants (`enum { CXF_ATTR = 1, CXF_PLACE = 2, CXF_CODE = 3 };` — so `kind = CXF_PLACE` is really storing integer `2` in `f->kind`, and you switch on `kind` to branch on 1, 2, or 3!). Unscoped `enum` values implicitly convert to `int` (be careful — comparing `kind == 1` and `kind == CXF_ATTR` are the same thing!).
- **Typedef / `using`**: `typedef struct { ... } Name;` or `using u64 = unsigned long long;` creates an **alias** (second name) for a type — not a new distinct type! A classic MSVC warning `C4142: benign redefinition of type` occurs if two headers typedef the same type name slightly differently or twice in non-identical ways.

### Inheritance, Polymorphism, Virtual vs Override vs Overload
- **Inheritance**: Casual = inheriting grandma's house and money. Programming = class `Dog` inheriting from class `Animal` (`class Dog : public Animal`) automatically gets `Animal`'s fields/methods without rewriting them ("is-a" relationship — Dog *is an* Animal).
- **Encapsulation**: bundling data and functions operating on it inside one object and hiding internal fields (`private`) behind public methods so callers can't corrupt internal state (putting medicine inside a capsule — encapsulate!).
- **Polymorphism**: Greek for **"many shapes"** — calling a method through a base-class pointer `Animal* a = &dog; a->speak();` runs `Dog`'s override of `speak()` rather than `Animal`'s.
- **Virtual function** (`virtual void speak()`): enables **runtime dynamic dispatch** (polymorphism — decided at run time which version to call via hidden `vtable` pointer!). Without `virtual` on the base method, C++ calls the base version statically even if the derived class redefines it (**object slicing / static hiding** bug!).
- **Override** vs **Overload** — very similar words, completely different mechanisms:
  - **Override**: derived class replaces **same signature** virtual function of its base class (same name, same parameter list, different implementation chosen at runtime).
  - **Overload**: two functions with the **same name** in the same scope but **different parameter lists** (`int add(int a, int b)` vs `float add(float a, float b)`) — compiler picks which one to call at **compile time** based on argument types (`LNK2019` occurs when you declare an overload and forget to define that overload's body!).
- **`new` / `delete` vs `malloc` / `free`**: `new` allocates memory **and calls constructor**; `delete` calls destructor **and frees memory**. `malloc`/`free` (or `VirtualAlloc`/`VirtualFree`) only handle raw bytes with no constructors/destructors. Mixing `new` with `free` or `malloc` with `delete` corrupts heap metadata and crashes!

### Template vs Generic vs Macro
- **Template** (C++ `template<typename T> T max_of(T a, T b)`): Casual = fill-in-the-blank document template. Programming = code blueprint where the compiler **generates concrete specialized versions** for each type you use (`max_of<int>`, `max_of<double>`) at compile time (template instantiation — that's why heavy C++ template code compiles slowly and produces MSVC errors like `C2275` deep inside `<functional>` template headers!). In CMake, template context = code generator template.
- **Generic**: Casual = generic store-brand medicine ("generic aspirin" — not a brand name like Bayer!). Programming = code written to work for any type (`T`) without specifying concrete type in advance (Java generics, C# generics, C++ templates).
- **Macro** (`#define CX_WORD 80u`, `CHECK(cond, msg)`): **C preprocessor text substitution** before compilation! `#define MAX(a,b) ((a)>(b)?(a):(b))` literally pastes tokens into source text — macros have **no type checking** and famously double-evaluate arguments (`MAX(i++, j++)` increments `i` twice if `i` wins!). Also "macro" = recorded keyboard/mouse automation macro vs macroeconomics ("macro" big picture vs "micro" small detail — `microkernel` vs `monolithic macrokernel`!).

---

## 3. Memory & Allocation Words With Everyday Meanings

### Pool, Arena, Slab & Bucket (Memory Allocation Strategies)
- **Pool** (`memory pool`, `thread pool`): Casual = swimming pool or pool of water. Programming = pre-allocated reserve of ready-to-use resources kept warm for reuse so you don't pay allocate/initialize cost every time (`thread pool` = pool of worker threads waiting for tasks; `memory pool` = block allocator carving chunks out of one big buffer instead of calling `VirtualAlloc` per small struct!).
- **Arena** (`arena allocator`): Casual = sports stadium arena (Roman Colosseum!). Programming = one big block of memory where individual allocations just bump a pointer forward (`offset += size`), and **freeing happens all at once** for the entire arena at once (no individual `free` needed!). Very fast and impossible to leak individual items inside the arena if lifetime matches the arena (`gv3_ramf.c` transaction `s->arena` works this way — appends new data at `s->used` and resets `s->used = 0` on `Begin`!).
- **Slab** (`slab allocator`): Casual = thick flat slab of concrete or chocolate slab. Programming = OS kernel memory allocator (Linux SLUB/slab) pre-allocating caches of same-sized kernel objects so allocation is fast and compact.
- **Bucket**: Casual = metal pail for water. Programming = one slot/row in a hash table array holding a chain or group of collided entries ("hash bucket" — in `gv3_context.c` `b = chash(...) & (c->vocab_size - 1)` picks which hash bucket word goes into!).

### Chunk, Block, Segment, Sector & Page (Units of Size)
- **Chunk**: Casual = a chunk of cheese or wood. Programming = contiguous chunk of bytes of some variable/custom size (read a file in 64 KB chunks). Also **context chunk**.
- **Block**: Casual = toy building block or city street block. Programming = contiguous unit of storage (`block size` of file system typically 4 KB; fixed-size block of a cipher; `{ ... }` code block!). Also "blockchain" (chain of blocks).
- **Segment**: Casual = a segment of an orange or TV show segment. Programming = large contiguous memory region — in PE files sections are sometimes called segments, or memory segments (stack segment, data segment). In SIMD/network protocols a segment can be one network packet/fragment (TCP segment).
- **Sector**: Casual = private sector economy or military sector. Programming = physical disk read/write unit (classic HDD sector = **512 bytes**, modern 4K Advanced Format drives = **4,096 bytes**)! Contrast with **page** (RAM paging unit = 4,096 bytes on x64 Windows). A page on RAM is typically one or eight disk sectors.
- **Block (verb) vs Non-blocking**: Casual = blocking someone's path in football, or blocking someone on social media. Programming = a function call that **waits/pauses** (blocks the calling thread) until it can complete (like `ReadFile` on an empty pipe or `WaitForSingleObject` on a locked mutex) vs **non-blocking** call which returns immediately (possibly with "would block" error or 0 bytes read). A **blocking queue** lets threads wait efficiently when empty instead of busy-polling!

### `memcpy`, `memmove`, `memset` & `strncpy` (Memory Primitives)
- `memcpy(dst, src, n)`: copies `n` bytes from `src` to `dst` — **assumes `dst` and `src` do not overlap**! Overlapping copies with `memcpy` are undefined behavior (corrupted results).
- `memmove(dst, src, n)`: safe **overlapping** byte copy (handles `dst < src` forward copy vs backward copy correctly — uses `DF` direction flag on x86 `rep movsb`!).
- `memset(dst, value, n)`: fills `n` bytes starting at `dst` with byte `value` (e.g. `memset(buf, 0, sizeof buf)` zeroes a buffer — in our code `gv_zero(buf, n)` does this).
- **`strlen` vs `sizeof`** on C strings: `char s[] = "hi";` → `sizeof(s)` is **3 bytes** (includes `'\0'` terminator!) while `strlen(s)` is **2** (excludes `'\0'`). `sizeof` on a `char *p` pointer is **8 bytes** (pointer size on x64) regardless of string length — a classic C beginner trap!

### Endianness, Bit Packing & Masks (RE Math Helper)
- **Bitwise NOT (`~`) vs Logical NOT (`!`)**: `~x` flips every bit (0→1, 1→0). `!x` converts any nonzero `x` to `0` and `0` to `1` (boolean logic). `~0` = `-1` (all bits 1 in two's complement!), `!0` = `1`.
- **Two's complement (negative numbers in binary)**: to compute `-5` in 8 bits: take binary `5` = `00000101`, invert all bits `~5` = `11111010`, add 1 = `11111011` = `0xFB`. That's why `0xFF` as `signed char` = `-1` (`255` unsigned = `-1` signed), and why `3221225477` unsigned 32-bit equals `-1073741819` signed (`0xC0000005` has high bit set so sign bit = negative!). Casting between unsigned and signed never changes the bits — it only changes how instructions interpret them (`JL` vs `JB`, `DIV` vs `IDIV` — signed division `idiv` by `0` still traps with divide-by-zero exception `0xC0000094`!).
