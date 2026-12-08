# RECOVERY — NP-05A thread-local concurrency fix (UNCOMMITTED, disk-full)

Branch: residency/np05-06 @ 2d5f8871ae (worktree F:\rawrxd\.worktrees\residency)
Status: thread-local fix applied to working tree, /Zs 3/3 PASS, NOT committed (F: out of disk).
Reapply these exact edits after storage recovery, then commit+push.

## 1. include/vulkan_compute.h
Replace the inline accessors:
    void SetQuantModelId(uint64_t id) { quant_model_id_ = id; }
    uint64_t QuantModelId() const { return quant_model_id_; }
with declarations:
    void SetQuantModelId(uint64_t id);
    uint64_t QuantModelId() const;
And REMOVE the per-instance member line:
    uint64_t quant_model_id_ = 0;   // (and its NP-05A comment)

## 2. src/vulkan_compute.cpp
Add before EnsureQuantWeight definition:
    namespace { thread_local uint64_t g_quant_model_id = 0; }
    void VulkanCompute::SetQuantModelId(uint64_t id) { g_quant_model_id = id; }
    uint64_t VulkanCompute::QuantModelId() const { return g_quant_model_id; }
In EnsureQuantWeight hit check use g_quant_model_id (not quant_model_id_):
    if (e.bytes == bytes && e.kind == kind && e.fingerprint == fp &&
        e.model_id == g_quant_model_id) {
In new-entry stamp:
    e.model_id = g_quant_model_id;   // NP-05A: stamp the active model identity

## 3. evidence/NATIVE_GDN_DIAG_20261127/NP05A_MODEL_ID.txt
Add the CONCURRENCY FIX section (thread-local; intentional same-model rebind) — already in file.

## Verification after reapply
cl /std:c++20 /Zs (include set incl. Vulkan SDK) src/vulkan_compute.cpp,
src/deep2/quant_dot_dispatch.cpp, src/deep2/runtime_graph_executor.cpp -> expect EXIT 0.
Then: git add include/vulkan_compute.h src/vulkan_compute.cpp evidence/.../NP05A_MODEL_ID.txt
git commit -m "fix(deep2): NP-05A model id thread-local (concurrent-executor isolation)"
git push

## Blocker
F: free ~0.4MB -> git index.lock write fails (out of diskspace). D: backup denied by
project external_directory permission. Free F: (relocate inactive build/worktrees) before commit.