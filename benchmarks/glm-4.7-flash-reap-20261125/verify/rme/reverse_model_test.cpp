#include "ReverseModel.hpp"
#include "ReverseModelVerify.hpp"
#include "ReverseModelKV.hpp"
#include "ReverseModelAdaptive.hpp"
#include "ReverseModelDraft.hpp"

#include <cassert>
#include <cstdio>

using namespace Deep2::ReverseModel;

int main() {
    ReverseTree tree;

    assert(tree.insert({{10, 20, 30}, 0.9}));
    assert(tree.insert({{10, 20, 40}, 0.8}));
    assert(tree.insert({{10, 50, 60}, 0.7}));

    // Shared prefixes are deduplicated.
    assert(tree.nodes().size() == 7);

    auto plan = buildPlan(tree, 4096, 16);

    assert(plan.valid);
    assert(plan.width == 6);

    uint32_t a = tree.find(0, 10);
    uint32_t b = tree.find(a, 20);
    uint32_t c = tree.find(b, 30);
    uint32_t d = tree.find(b, 40);

    assert(tree.isAncestor(a, c));
    assert(!tree.isAncestor(c, d));

    std::vector<TargetResult> target = {
        {a, 20, true},
        {b, 30, true},
        {c, 99, true},
        {d, 77, true}
    };

    auto result = verifyGreedy(
        tree, plan, 10, target, 999
    );

    assert(result.valid);
    assert(result.accepted.size() == 3);
    assert(result.hasCorrection);
    assert(result.correction == 99);

    TransactionalKV kv;

    assert(kv.begin());

    assert(kv.stage({a, {1}, {2}}));
    assert(kv.stage({b, {3}, {4}}));
    assert(kv.stage({c, {5}, {6}}));
    assert(kv.stage({d, {7}, {8}}));

    assert(kv.commit(tree, result));

    assert(kv.committedCount() == 3);
    assert(kv.pendingCount() == 0);

    AdaptiveController controller;

    Measurement m{};
    m.width = 8;
    m.proposed = 8;
    m.accepted = 6;
    m.committed = 7;
    m.draftSeconds = 0.001;
    m.verifySeconds = 0.004;
    m.commitSeconds = 0.001;
    m.parity = true;
    m.residency = true;

    assert(controller.observe(m));

    Sequence context = {
        1, 2, 3, 4, 5,
        1, 2
    };

    auto drafts = draftFromContext(context);

    assert(!drafts.empty());
    assert(drafts[0].tokens[0] == 3);

    std::printf(
        "REVERSE_MODEL_ACCEPTANCE PASS\n"
    );

    return 0;
}