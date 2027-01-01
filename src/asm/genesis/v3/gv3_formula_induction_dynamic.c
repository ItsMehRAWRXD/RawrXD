/* Genesis / Anagenesis extensible formula induction foundation.
 * Kernel32 allocation, no CRT calls. Operator and numeric backends
 * are supplied through interfaces. Checked I64 backend is implemented.
 */
#include "gv3_formula_induction.h"

typedef u64 GF_U64;
typedef i64 GF_I64;
typedef u32 GF_U32;
typedef u8 GF_U8;
typedef void *GF_PTR;

#define GF_IDX_NONE ((GF_U64)-1)
#define GF_U64_MAX  ((GF_U64)-1)

enum GF_Status {
    GF_ERROR = -1,
    GF_PENDING = 0,
    GF_DISCOVERED = 1,
    GF_AMBIGUOUS = 2,
    GF_COUNTEREXAMPLE = 3,
    GF_CANCELLED = 4,
    GF_RESOURCE_EXHAUSTED = 5,
    GF_INVALID = 6
};

enum GF_Kind {
    GF_VARIABLE,
    GF_CONSTANT,
    GF_APPLICATION
};

enum GF_OperatorFlags {
    GF_COMMUTATIVE = 1
};

typedef struct {
    GF_PTR context;
    GF_PTR (*clone)(GF_PTR context, const void *value);
    void (*destroy)(GF_PTR context, GF_PTR value);
    int (*equal)(GF_PTR context, const void *a, const void *b);
} GF_Numeric;

typedef int (*GF_Apply)(GF_PTR context, const GF_Numeric *numeric, const void *const *arguments, GF_U64 count, GF_PTR *result);

typedef struct {
    GF_U64 identity;
    GF_U64 arity;
    GF_U64 cost;
    GF_U32 flags;
    GF_PTR context;
    GF_Apply apply;
} GF_Operator;

typedef struct {
    GF_U64 kind;
    GF_U64 identity;
    GF_U64 cost;
    GF_U64 arity;
    GF_U64 *children;
    GF_PTR *signature;
} GF_Node;

typedef struct {
    GF_PTR *inputs;
    GF_PTR expected;
} GF_Observation;

typedef struct {
    GF_U64 count;
    GF_U64 capacity;
    GF_U64 element_size;
    GF_PTR data;
} GF_Vector;

typedef struct {
    GF_Numeric numeric;
    GF_U64 variables;
    GF_Vector operators;
    GF_Vector constants;
    GF_Vector training;
    GF_Vector nodes;
    GF_Vector matches;
    GF_U64 current_cost;
    GF_U64 selected;
    GF_U64 selected_cost;
    GF_U64 candidates_tested;
    GF_U64 candidates_rejected;
    GF_U64 candidates_retained;
    GF_U64 validation_count;
    GF_U64 validation_passed;
    GF_U64 search_cost_completed;
    int initialized;
    int seeded;
    int frozen;
    int verified;
    int cancelled;
    int exhausted;
    int ambiguous;
} GF_Engine;

typedef struct {
    GF_U64 kind;
    GF_U64 identity;
    GF_U64 arity;
    GF_U64 *children;
    GF_PTR constant;
} GF_Instruction;

typedef struct {
    GF_Numeric numeric;
    GF_U64 variables;
    GF_U64 root;
    GF_U64 count;
    GF_Instruction *instructions;
} GF_Formula;

static void gf_zero(void *p, GF_U64 n)
{
    gv_zero(p, n);
}

static void gf_copy(void *destination, const void *source, GF_U64 n)
{
    gv_copy(destination, source, n);
}

static int gf_add_size(GF_U64 a, GF_U64 b, GF_U64 *out)
{
    if (a > GF_U64_MAX - b)
        return 0;
    *out = a + b;
    return 1;
}

static int gf_mul_size(GF_U64 a, GF_U64 b, GF_U64 *out)
{
    if (b && a > GF_U64_MAX / b)
        return 0;
    *out = a * b;
    return 1;
}

static GF_PTR gf_alloc(GF_U64 count, GF_U64 size)
{
    GF_U64 bytes;
    if (!gf_mul_size(count, size, &bytes))
        return 0;
    if (!bytes)
        bytes = 1;
    return HeapAlloc(GetProcessHeap(), 8, (SIZE_T)bytes);
}

static void gf_free(GF_PTR p)
{
    if (p)
        HeapFree(GetProcessHeap(), 0, p);
}

static void gf_vector_init(GF_Vector *v, GF_U64 element_size)
{
    gf_zero(v, sizeof(*v));
    v->element_size = element_size;
}

static void *gf_at(const GF_Vector *v, GF_U64 index)
{
    if (index >= v->count)
        return 0;
    return (GF_U8 *)v->data + index * v->element_size;
}

static int gf_reserve(GF_Vector *v, GF_U64 required)
{
    GF_U64 capacity, bytes;
    GF_PTR p;

    if (required <= v->capacity)
        return 1;
    capacity = v->capacity ? v->capacity : 16;
    while (capacity < required) {
        if (capacity > GF_U64_MAX / 2) {
            capacity = required;
            break;
        }
        capacity *= 2;
    }
    if (!gf_mul_size(capacity, v->element_size, &bytes))
        return 0;
    if (v->data)
        p = HeapReAlloc(GetProcessHeap(), 8, v->data, (SIZE_T)bytes);
    else
        p = HeapAlloc(GetProcessHeap(), 8, (SIZE_T)bytes);
    if (!p)
        return 0;
    v->data = p;
    v->capacity = capacity;
    return 1;
}

static int gf_push(GF_Vector *v, const void *element)
{
    GF_U64 next;
    if (!gf_add_size(v->count, 1, &next))
        return 0;
    if (!gf_reserve(v, next))
        return 0;
    gf_copy((GF_U8 *)v->data + v->count * v->element_size, element, v->element_size);
    v->count = next;
    return 1;
}

static void gf_vector_destroy(GF_Vector *v)
{
    gf_free(v->data);
    gf_zero(v, sizeof(*v));
}

static void gf_destroy_value(const GF_Numeric *n, GF_PTR value)
{
    if (value)
        n->destroy(n->context, value);
}

static void gf_destroy_values(const GF_Numeric *n, GF_PTR *values, GF_U64 count)
{
    GF_U64 i;
    if (!values)
        return;
    for (i = 0; i < count; ++i)
        gf_destroy_value(n, values[i]);
    gf_free(values);
}

static int gf_numeric_valid(const GF_Numeric *n)
{
    return n && n->clone && n->destroy && n->equal;
}

int gf_engine_init(GF_Engine *e, const GF_Numeric *numeric, GF_U64 variables)
{
    if (!e || !variables || !gf_numeric_valid(numeric))
        return GF_INVALID;
    gf_zero(e, sizeof(*e));
    e->numeric = *numeric;
    e->variables = variables;
    e->selected = GF_IDX_NONE;
    e->current_cost = 1;
    gf_vector_init(&e->operators, sizeof(GF_Operator));
    gf_vector_init(&e->constants, sizeof(GF_PTR));
    gf_vector_init(&e->training, sizeof(GF_Observation));
    gf_vector_init(&e->nodes, sizeof(GF_Node));
    gf_vector_init(&e->matches, sizeof(GF_U64));
    e->initialized = 1;
    return GF_PENDING;
}

static const GF_Operator *gf_find_operator(const GF_Engine *e, GF_U64 identity)
{
    GF_U64 i;
    const GF_Operator *op;
    for (i = 0; i < e->operators.count; ++i) {
        op = (const GF_Operator *)gf_at(&e->operators, i);
        if (op->identity == identity)
            return op;
    }
    return 0;
}

int gf_register_operator(GF_Engine *e, const GF_Operator *op)
{
    if (!e || !e->initialized || e->seeded || !op || !op->arity || !op->cost || !op->apply)
        return GF_INVALID;
    if (gf_find_operator(e, op->identity))
        return GF_INVALID;
    if (!gf_push(&e->operators, op))
        return GF_RESOURCE_EXHAUSTED;
    return GF_PENDING;
}

int gf_register_constant(GF_Engine *e, const void *value)
{
    GF_U64 i;
    GF_PTR existing, copy;
    if (!e || !e->initialized || e->seeded || !value)
        return GF_INVALID;
    for (i = 0; i < e->constants.count; ++i) {
        existing = *(GF_PTR *)gf_at(&e->constants, i);
        if (e->numeric.equal(e->numeric.context, existing, value))
            return GF_PENDING;
    }
    copy = e->numeric.clone(e->numeric.context, value);
    if (!copy)
        return GF_RESOURCE_EXHAUSTED;
    if (!gf_push(&e->constants, &copy)) {
        gf_destroy_value(&e->numeric, copy);
        return GF_RESOURCE_EXHAUSTED;
    }
    return GF_PENDING;
}

int gf_observe(GF_Engine *e, const void *const *inputs, const void *expected)
{
    GF_Observation observation;
    const GF_Observation *existing;
    GF_U64 i, j;
    int same;

    if (!e || !e->initialized || e->seeded || !inputs || !expected)
        return GF_INVALID;
    for (j = 0; j < e->variables; ++j)
        if (!inputs[j])
            return GF_INVALID;
    for (i = 0; i < e->training.count; ++i) {
        existing = (const GF_Observation *)gf_at(&e->training, i);
        same = 1;
        for (j = 0; j < e->variables; ++j) {
            if (!e->numeric.equal(e->numeric.context, existing->inputs[j], inputs[j])) {
                same = 0;
                break;
            }
        }
        if (same) {
            if (e->numeric.equal(e->numeric.context, existing->expected, expected))
                return GF_PENDING;
            return GF_COUNTEREXAMPLE;
        }
    }
    gf_zero(&observation, sizeof(observation));
    observation.inputs = (GF_PTR *)gf_alloc(e->variables, sizeof(GF_PTR));
    if (!observation.inputs)
        return GF_RESOURCE_EXHAUSTED;
    for (j = 0; j < e->variables; ++j) {
        observation.inputs[j] = e->numeric.clone(e->numeric.context, inputs[j]);
        if (!observation.inputs[j])
            goto fail;
    }
    observation.expected = e->numeric.clone(e->numeric.context, expected);
    if (!observation.expected)
        goto fail;
    if (!gf_push(&e->training, &observation))
        goto fail;
    return GF_PENDING;
fail:
    gf_destroy_values(&e->numeric, observation.inputs, e->variables);
    gf_destroy_value(&e->numeric, observation.expected);
    return GF_RESOURCE_EXHAUSTED;
}

static void gf_node_destroy(GF_Engine *e, GF_Node *node)
{
    gf_destroy_values(&e->numeric, node->signature, e->training.count);
    gf_free(node->children);
    gf_zero(node, sizeof(*node));
}

static int gf_training_match(const GF_Engine *e, const GF_Node *node)
{
    GF_U64 i;
    const GF_Observation *observation;
    for (i = 0; i < e->training.count; ++i) {
        observation = (const GF_Observation *)gf_at(&e->training, i);
        if (!e->numeric.equal(e->numeric.context, node->signature[i], observation->expected))
            return 0;
    }
    return 1;
}

static int gf_insert_node(GF_Engine *e, GF_U64 kind, GF_U64 identity, GF_U64 cost, const GF_U64 *children, GF_U64 arity)
{
    GF_Node node;
    GF_PTR *arguments = 0;
    const GF_Observation *observation;
    const GF_Operator *op = 0;
    const GF_Node *child;
    GF_U64 i, j, id;
    const void *value;

    if (e->cancelled)
        return GF_CANCELLED;
    if (e->candidates_tested != GF_U64_MAX)
        ++e->candidates_tested;
    gf_zero(&node, sizeof(node));
    node.kind = kind;
    node.identity = identity;
    node.cost = cost;
    node.arity = arity;
    node.signature = (GF_PTR *)gf_alloc(e->training.count, sizeof(GF_PTR));
    if (!node.signature)
        goto exhausted;
    if (arity) {
        node.children = (GF_U64 *)gf_alloc(arity, sizeof(GF_U64));
        arguments = (GF_PTR *)gf_alloc(arity, sizeof(GF_PTR));
        if (!node.children || !arguments)
            goto exhausted;
        for (j = 0; j < arity; ++j) {
            if (children[j] >= e->nodes.count)
                goto invalid;
            node.children[j] = children[j];
        }
    }
    if (kind == GF_APPLICATION) {
        op = gf_find_operator(e, identity);
        if (!op || op->arity != arity)
            goto invalid;
    }
    for (i = 0; i < e->training.count; ++i) {
        observation = (const GF_Observation *)gf_at(&e->training, i);
        if (kind == GF_VARIABLE) {
            if (identity >= e->variables)
                goto invalid;
            value = observation->inputs[identity];
            node.signature[i] = e->numeric.clone(e->numeric.context, value);
        } else if (kind == GF_CONSTANT) {
            if (identity >= e->constants.count)
                goto invalid;
            value = *(GF_PTR *)gf_at(&e->constants, identity);
            node.signature[i] = e->numeric.clone(e->numeric.context, value);
        } else if (kind == GF_APPLICATION) {
            for (j = 0; j < arity; ++j) {
                child = (const GF_Node *)gf_at(&e->nodes, children[j]);
                arguments[j] = child->signature[i];
            }
            if (!op->apply(op->context, &e->numeric, (const void *const *)arguments, arity, &node.signature[i]))
                goto rejected;
        } else {
            goto invalid;
        }
        if (!node.signature[i])
            goto exhausted;
    }
    id = e->nodes.count;
    if (!gf_push(&e->nodes, &node))
        goto exhausted;
    if (e->candidates_retained != GF_U64_MAX)
        ++e->candidates_retained;
    gf_free(arguments);
    if (gf_training_match(e, &node)) {
        if (!gf_push(&e->matches, &id))
            return GF_RESOURCE_EXHAUSTED;
    }
    return GF_PENDING;
rejected:
    if (e->candidates_rejected != GF_U64_MAX)
        ++e->candidates_rejected;
    gf_free(arguments);
    gf_node_destroy(e, &node);
    return GF_PENDING;
invalid:
    gf_free(arguments);
    gf_node_destroy(e, &node);
    return GF_INVALID;
exhausted:
    gf_free(arguments);
    gf_node_destroy(e, &node);
    return GF_RESOURCE_EXHAUSTED;
}

static int gf_seed(GF_Engine *e)
{
    GF_U64 i;
    int status;
    e->matches.count = 0;
    for (i = 0; i < e->variables; ++i) {
        status = gf_insert_node(e, GF_VARIABLE, i, 1, 0, 0);
        if (status != GF_PENDING)
            return status;
    }
    for (i = 0; i < e->constants.count; ++i) {
        status = gf_insert_node(e, GF_CONSTANT, i, 1, 0, 0);
        if (status != GF_PENDING)
            return status;
    }
    e->seeded = 1;
    return GF_PENDING;
}

static int gf_expand_operator(GF_Engine *e, const GF_Operator *op, GF_U64 target_cost, GF_U64 previous_nodes)
{
    GF_U64 *indices;
    GF_U64 *costs;
    GF_U64 i, position, sum, required;
    const GF_Node *node;
    int valid, status = GF_PENDING;

    if (!previous_nodes || target_cost <= op->cost)
        return GF_PENDING;
    required = target_cost - op->cost;
    if (op->arity > required)
        return GF_PENDING;
    indices = (GF_U64 *)gf_alloc(op->arity, sizeof(GF_U64));
    costs = (GF_U64 *)gf_alloc(op->arity, sizeof(GF_U64));
    if (!indices || !costs) {
        gf_free(indices);
        gf_free(costs);
        return GF_RESOURCE_EXHAUSTED;
    }
    for (i = 0; i < op->arity; ++i) {
        indices[i] = 0;
        costs[i] = 0;
    }
    position = 0;
    sum = 0;
    for (;;) {
        if (e->cancelled) {
            status = GF_CANCELLED;
            break;
        }
        if (indices[position] >= previous_nodes) {
            indices[position] = 0;
            if (!position) {
                status = GF_PENDING;
                break;
            }
            --position;
            sum -= costs[position];
            ++indices[position];
            continue;
        }
        node = (const GF_Node *)gf_at(&e->nodes, indices[position]);
        valid = node->cost <= required - sum;
        if (valid && (op->flags & GF_COMMUTATIVE) && position && indices[position] < indices[position - 1])
            valid = 0;
        if (valid) {
            costs[position] = node->cost;
            if (position + 1 == op->arity) {
                if (node->cost == required - sum) {
                    status = gf_insert_node(e, GF_APPLICATION, op->identity, target_cost, indices, op->arity);
                    if (status != GF_PENDING)
                        break;
                }
            } else {
                i = op->arity - position - 1;
                if (i <= required - sum - node->cost) {
                    sum += node->cost;
                    ++position;
                    indices[position] = 0;
                    continue;
                }
            }
        }
        ++indices[position];
    }
    gf_free(indices);
    gf_free(costs);
    return status;
}

static int gf_finish_level(GF_Engine *e)
{
    e->search_cost_completed = e->current_cost;
    if (!e->matches.count)
        return GF_PENDING;
    e->frozen = 1;
    if (e->matches.count != 1) {
        e->ambiguous = 1;
        return GF_AMBIGUOUS;
    }
    e->selected = *(GF_U64 *)gf_at(&e->matches, 0);
    e->selected_cost = e->current_cost;
    return GF_PENDING;
}

int gf_search_step(GF_Engine *e)
{
    GF_U64 i, previous_nodes;
    const GF_Operator *op;
    int status;

    if (!e || !e->initialized || !e->training.count)
        return GF_INVALID;
    if (e->cancelled)
        return GF_CANCELLED;
    if (e->exhausted)
        return GF_RESOURCE_EXHAUSTED;
    if (e->ambiguous)
        return GF_AMBIGUOUS;
    if (e->verified)
        return GF_DISCOVERED;
    if (e->frozen)
        return GF_PENDING;
    if (!e->seeded) {
        status = gf_seed(e);
        if (status != GF_PENDING)
            goto failure;
        return gf_finish_level(e);
    }
    if (e->current_cost == GF_U64_MAX) {
        e->exhausted = 1;
        return GF_RESOURCE_EXHAUSTED;
    }
    ++e->current_cost;
    e->matches.count = 0;
    previous_nodes = e->nodes.count;
    for (i = 0; i < e->operators.count; ++i) {
        op = (const GF_Operator *)gf_at(&e->operators, i);
        status = gf_expand_operator(e, op, e->current_cost, previous_nodes);
        if (status != GF_PENDING)
            goto failure;
    }
    return gf_finish_level(e);
failure:
    if (status == GF_CANCELLED)
        e->cancelled = 1;
    else
        e->exhausted = 1;
    return status;
}

void gf_cancel(GF_Engine *e)
{
    if (e)
        e->cancelled = 1;
}

static int gf_evaluate_selected(const GF_Engine *e, const void *const *inputs, GF_PTR *result)
{
    GF_PTR *values = 0;
    GF_U8 *required = 0;
    GF_PTR *arguments = 0;
    const GF_Node *node;
    const GF_Operator *op;
    GF_U64 count, i, j;
    const void *value;

    if (!result)
        return 0;
    *result = 0;
    if (!e || !inputs || e->selected == GF_IDX_NONE || e->selected >= e->nodes.count)
        return 0;
    count = e->selected + 1;
    values = (GF_PTR *)gf_alloc(count, sizeof(GF_PTR));
    required = (GF_U8 *)gf_alloc(count, sizeof(GF_U8));
    if (!values || !required)
        goto fail;
    required[e->selected] = 1;
    for (i = count; i; --i) {
        if (!required[i - 1])
            continue;
        node = (const GF_Node *)gf_at(&e->nodes, i - 1);
        for (j = 0; j < node->arity; ++j) {
            if (node->children[j] >= i - 1)
                goto fail;
            required[node->children[j]] = 1;
        }
    }
    for (i = 0; i < count; ++i) {
        if (!required[i])
            continue;
        node = (const GF_Node *)gf_at(&e->nodes, i);
        if (node->kind == GF_VARIABLE) {
            if (node->identity >= e->variables)
                goto fail;
            value = inputs[node->identity];
            if (!value)
                goto fail;
            values[i] = e->numeric.clone(e->numeric.context, value);
        } else if (node->kind == GF_CONSTANT) {
            if (node->identity >= e->constants.count)
                goto fail;
            value = *(GF_PTR *)gf_at(&e->constants, node->identity);
            values[i] = e->numeric.clone(e->numeric.context, value);
        } else if (node->kind == GF_APPLICATION) {
            op = gf_find_operator(e, node->identity);
            if (!op || op->arity != node->arity)
                goto fail;
            arguments = (GF_PTR *)gf_alloc(node->arity, sizeof(GF_PTR));
            if (!arguments)
                goto fail;
            for (j = 0; j < node->arity; ++j)
                arguments[j] = values[node->children[j]];
            if (!op->apply(op->context, &e->numeric, (const void *const *)arguments, node->arity, &values[i]))
                goto fail;
            gf_free(arguments);
            arguments = 0;
        } else {
            goto fail;
        }
        if (!values[i])
            goto fail;
    }
    *result = values[e->selected];
    values[e->selected] = 0;
    gf_destroy_values(&e->numeric, values, count);
    gf_free(required);
    return 1;
fail:
    gf_free(arguments);
    gf_destroy_values(&e->numeric, values, count);
    gf_free(required);
    return 0;
}

int gf_validate(GF_Engine *e, const void *const *inputs, const void *expected)
{
    GF_PTR result = 0;
    GF_U64 i, j;
    int same, correct;
    const GF_Observation *observation;

    if (!e || !e->frozen || e->ambiguous || e->exhausted || e->cancelled || e->selected == GF_IDX_NONE || !inputs || !expected)
        return GF_INVALID;
    for (i = 0; i < e->variables; ++i)
        if (!inputs[i])
            return GF_INVALID;
    for (i = 0; i < e->training.count; ++i) {
        observation = (const GF_Observation *)gf_at(&e->training, i);
        same = 1;
        for (j = 0; j < e->variables; ++j) {
            if (!e->numeric.equal(e->numeric.context, observation->inputs[j], inputs[j])) {
                same = 0;
                break;
            }
        }
        if (same)
            return GF_INVALID;
    }
    if (e->validation_count == GF_U64_MAX)
        return GF_RESOURCE_EXHAUSTED;
    ++e->validation_count;
    e->verified = 0;
    if (!gf_evaluate_selected(e, inputs, &result)) {
        e->selected = GF_IDX_NONE;
        return GF_COUNTEREXAMPLE;
    }
    correct = e->numeric.equal(e->numeric.context, result, expected);
    gf_destroy_value(&e->numeric, result);
    if (!correct) {
        e->selected = GF_IDX_NONE;
        return GF_COUNTEREXAMPLE;
    }
    ++e->validation_passed;
    return GF_PENDING;
}

int gf_accept_validation(GF_Engine *e, GF_U64 required_examples)
{
    if (!e || !e->frozen || !required_examples || e->ambiguous || e->exhausted || e->cancelled || e->selected == GF_IDX_NONE)
        return GF_INVALID;
    if (e->validation_count < required_examples || e->validation_count != e->validation_passed)
        return GF_PENDING;
    e->verified = 1;
    return GF_DISCOVERED;
}

int gf_predict(const GF_Engine *e, const void *const *inputs, GF_PTR *result)
{
    if (!e || !e->verified || e->cancelled || e->exhausted || e->ambiguous)
        return 0;
    return gf_evaluate_selected(e, inputs, result);
}

void gf_formula_destroy(GF_Formula *f)
{
    GF_U64 i;
    if (!f)
        return;
    if (f->instructions) {
        for (i = 0; i < f->count; ++i) {
            gf_free(f->instructions[i].children);
            gf_destroy_value(&f->numeric, f->instructions[i].constant);
        }
    }
    gf_free(f->instructions);
    gf_zero(f, sizeof(*f));
}

int gf_export(const GF_Engine *e, GF_Formula *f)
{
    GF_U8 *required = 0;
    GF_U64 *mapping = 0;
    GF_U64 count, i, j, used;
    const GF_Node *node;
    GF_Instruction *instruction;
    const void *constant;

    if (!e || !f || !e->verified || e->selected == GF_IDX_NONE || e->selected >= e->nodes.count)
        return 0;
    gf_zero(f, sizeof(*f));
    f->numeric = e->numeric;
    f->variables = e->variables;
    count = e->selected + 1;
    required = (GF_U8 *)gf_alloc(count, sizeof(GF_U8));
    mapping = (GF_U64 *)gf_alloc(count, sizeof(GF_U64));
    if (!required || !mapping)
        goto fail;
    required[e->selected] = 1;
    for (i = count; i; --i) {
        if (!required[i - 1])
            continue;
        node = (const GF_Node *)gf_at(&e->nodes, i - 1);
        for (j = 0; j < node->arity; ++j) {
            if (node->children[j] >= i - 1)
                goto fail;
            required[node->children[j]] = 1;
        }
    }
    used = 0;
    for (i = 0; i < count; ++i) {
        mapping[i] = GF_IDX_NONE;
        if (required[i])
            mapping[i] = used++;
    }
    f->instructions = (GF_Instruction *)gf_alloc(used, sizeof(GF_Instruction));
    if (!f->instructions)
        goto fail;
    f->count = used;
    f->root = mapping[e->selected];
    for (i = 0; i < count; ++i) {
        if (!required[i])
            continue;
        node = (const GF_Node *)gf_at(&e->nodes, i);
        instruction = &f->instructions[mapping[i]];
        gf_zero(instruction, sizeof(*instruction));
        instruction->kind = node->kind;
        instruction->identity = node->identity;
        instruction->arity = node->arity;
        if (node->arity) {
            instruction->children = (GF_U64 *)gf_alloc(node->arity, sizeof(GF_U64));
            if (!instruction->children)
                goto fail;
            for (j = 0; j < node->arity; ++j)
                instruction->children[j] = mapping[node->children[j]];
        }
        if (node->kind == GF_CONSTANT) {
            constant = *(GF_PTR *)gf_at(&e->constants, node->identity);
            instruction->constant = e->numeric.clone(e->numeric.context, constant);
            if (!instruction->constant)
                goto fail;
        }
    }
    gf_free(required);
    gf_free(mapping);
    return 1;
fail:
    gf_free(required);
    gf_free(mapping);
    gf_formula_destroy(f);
    return 0;
}

int gf_reconstruct(const GF_Formula *f, const GF_Operator *operators, GF_U64 operator_count, const void *const *inputs, GF_PTR *result)
{
    GF_PTR *values = 0;
    GF_PTR *arguments = 0;
    const GF_Instruction *instruction;
    const GF_Operator *op;
    GF_U64 i, j, k;

    if (!result)
        return 0;
    *result = 0;
    if (!f || !inputs || !gf_numeric_valid(&f->numeric) || !f->instructions || !f->count || f->root >= f->count ||
        (operator_count && !operators))
        return 0;
    values = (GF_PTR *)gf_alloc(f->count, sizeof(GF_PTR));
    if (!values)
        return 0;
    for (i = 0; i < f->count; ++i) {
        instruction = &f->instructions[i];
        if (instruction->kind == GF_VARIABLE) {
            if (instruction->arity || instruction->identity >= f->variables || !inputs[instruction->identity])
                goto fail;
            values[i] = f->numeric.clone(f->numeric.context, inputs[instruction->identity]);
        } else if (instruction->kind == GF_CONSTANT) {
            if (instruction->arity || !instruction->constant)
                goto fail;
            values[i] = f->numeric.clone(f->numeric.context, instruction->constant);
        } else if (instruction->kind == GF_APPLICATION) {
            op = 0;
            for (k = 0; k < operator_count; ++k) {
                if (operators[k].identity == instruction->identity) {
                    if (op)
                        goto fail;
                    op = &operators[k];
                }
            }
            if (!op || !op->apply || !instruction->arity || !instruction->children || op->arity != instruction->arity)
                goto fail;
            arguments = (GF_PTR *)gf_alloc(instruction->arity, sizeof(GF_PTR));
            if (!arguments)
                goto fail;
            for (j = 0; j < instruction->arity; ++j) {
                k = instruction->children[j];
                if (k >= i || !values[k])
                    goto fail;
                arguments[j] = values[k];
            }
            if (!op->apply(op->context, &f->numeric, (const void *const *)arguments, instruction->arity, &values[i]))
                goto fail;
            gf_free(arguments);
            arguments = 0;
        } else {
            goto fail;
        }
        if (!values[i])
            goto fail;
    }
    *result = values[f->root];
    values[f->root] = 0;
    gf_destroy_values(&f->numeric, values, f->count);
    return 1;
fail:
    gf_free(arguments);
    gf_destroy_values(&f->numeric, values, f->count);
    return 0;
}

void gf_engine_destroy(GF_Engine *e)
{
    GF_U64 i;
    GF_Node *node;
    GF_Observation *observation;
    if (!e || !e->initialized)
        return;
    for (i = 0; i < e->nodes.count; ++i) {
        node = (GF_Node *)gf_at(&e->nodes, i);
        gf_node_destroy(e, node);
    }
    for (i = 0; i < e->training.count; ++i) {
        observation = (GF_Observation *)gf_at(&e->training, i);
        gf_destroy_values(&e->numeric, observation->inputs, e->variables);
        gf_destroy_value(&e->numeric, observation->expected);
    }
    for (i = 0; i < e->constants.count; ++i)
        gf_destroy_value(&e->numeric, *(GF_PTR *)gf_at(&e->constants, i));
    gf_vector_destroy(&e->operators);
    gf_vector_destroy(&e->constants);
    gf_vector_destroy(&e->training);
    gf_vector_destroy(&e->nodes);
    gf_vector_destroy(&e->matches);
    gf_zero(e, sizeof(*e));
}

#define GF_I64_MAX ((GF_I64)0x7FFFFFFFFFFFFFFFui64)
#define GF_I64_MIN (-GF_I64_MAX - 1)

enum GF_IntegerOperator {
    GF_INT_ADD = 1,
    GF_INT_SUB,
    GF_INT_MUL,
    GF_INT_DIV,
    GF_INT_MOD,
    GF_INT_NEG,
    GF_INT_ABS,
    GF_INT_MIN,
    GF_INT_MAX,
    GF_INT_GCD,
    GF_INT_POW,
    GF_INT_EQ,
    GF_INT_LT,
    GF_INT_SELECT
};

static GF_PTR gf_integer_clone(GF_PTR context, const void *value)
{
    GF_I64 *p;
    (void)context;
    if (!value)
        return 0;
    p = (GF_I64 *)gf_alloc(1, sizeof(GF_I64));
    if (p)
        *p = *(const GF_I64 *)value;
    return p;
}

static void gf_integer_destroy(GF_PTR context, GF_PTR value)
{
    (void)context;
    gf_free(value);
}

static int gf_integer_equal(GF_PTR context, const void *a, const void *b)
{
    (void)context;
    return a && b && *(const GF_I64 *)a == *(const GF_I64 *)b;
}

static GF_U64 gf_integer_magnitude(GF_I64 n)
{
    if (n >= 0)
        return (GF_U64)n;
    return (GF_U64)(-(n + 1)) + 1;
}

static int gf_integer_add(GF_I64 a, GF_I64 b, GF_I64 *r)
{
    if (b > 0 && a > GF_I64_MAX - b)
        return 0;
    if (b < 0 && a < GF_I64_MIN - b)
        return 0;
    *r = a + b;
    return 1;
}

static int gf_integer_sub(GF_I64 a, GF_I64 b, GF_I64 *r)
{
    if (b > 0 && a < GF_I64_MIN + b)
        return 0;
    if (b < 0 && a > GF_I64_MAX + b)
        return 0;
    *r = a - b;
    return 1;
}

static int gf_integer_mul(GF_I64 a, GF_I64 b, GF_I64 *r)
{
    GF_U64 x, y, limit, product;
    int negative;
    if (!a || !b) {
        *r = 0;
        return 1;
    }
    x = gf_integer_magnitude(a);
    y = gf_integer_magnitude(b);
    negative = (a < 0) != (b < 0);
    limit = negative ? 0x8000000000000000ui64 : 0x7FFFFFFFFFFFFFFFui64;
    if (x > limit / y)
        return 0;
    product = x * y;
    if (!negative)
        *r = (GF_I64)product;
    else if (product == 0x8000000000000000ui64)
        *r = GF_I64_MIN;
    else
        *r = -(GF_I64)product;
    return 1;
}

static int gf_integer_pow(GF_I64 base, GF_I64 exponent, GF_I64 *r)
{
    GF_I64 value = 1;
    if (exponent < 0)
        return 0;
    if (!base && !exponent)
        return 0;
    while (exponent) {
        if (exponent & 1) {
            if (!gf_integer_mul(value, base, &value))
                return 0;
        }
        exponent >>= 1;
        if (exponent) {
            if (!gf_integer_mul(base, base, &base))
                return 0;
        }
    }
    *r = value;
    return 1;
}

static int gf_integer_apply(GF_PTR context, const GF_Numeric *numeric, const void *const *arguments, GF_U64 count, GF_PTR *result)
{
    GF_U64 op = (GF_U64)context;
    GF_I64 a, b = 0, c = 0, r = 0;
    GF_U64 x, y, t;

    if (!result)
        return 0;
    *result = 0;
    if (!arguments || !count || !arguments[0])
        return 0;
    if (op == GF_INT_NEG || op == GF_INT_ABS) {
        if (count != 1)
            return 0;
    } else if (op == GF_INT_SELECT) {
        if (count != 3)
            return 0;
    } else {
        if (count != 2)
            return 0;
    }
    a = *(const GF_I64 *)arguments[0];
    if (count >= 2) {
        if (!arguments[1])
            return 0;
        b = *(const GF_I64 *)arguments[1];
    }
    if (count == 3) {
        if (!arguments[2])
            return 0;
        c = *(const GF_I64 *)arguments[2];
    }
    switch (op) {
    case GF_INT_ADD:
        if (!gf_integer_add(a, b, &r))
            return 0;
        break;
    case GF_INT_SUB:
        if (!gf_integer_sub(a, b, &r))
            return 0;
        break;
    case GF_INT_MUL:
        if (!gf_integer_mul(a, b, &r))
            return 0;
        break;
    case GF_INT_DIV:
        if (!b || (a == GF_I64_MIN && b == -1))
            return 0;
        if (a % b)
            return 0;
        r = a / b;
        break;
    case GF_INT_MOD:
        if (!b || (a == GF_I64_MIN && b == -1))
            return 0;
        r = a % b;
        break;
    case GF_INT_NEG:
        if (a == GF_I64_MIN)
            return 0;
        r = -a;
        break;
    case GF_INT_ABS:
        if (a == GF_I64_MIN)
            return 0;
        r = a < 0 ? -a : a;
        break;
    case GF_INT_MIN:
        r = a < b ? a : b;
        break;
    case GF_INT_MAX:
        r = a > b ? a : b;
        break;
    case GF_INT_GCD:
        x = gf_integer_magnitude(a);
        y = gf_integer_magnitude(b);
        while (y) {
            t = x % y;
            x = y;
            y = t;
        }
        if (x > (GF_U64)GF_I64_MAX)
            return 0;
        r = (GF_I64)x;
        break;
    case GF_INT_POW:
        if (!gf_integer_pow(a, b, &r))
            return 0;
        break;
    case GF_INT_EQ:
        r = a == b;
        break;
    case GF_INT_LT:
        r = a < b;
        break;
    case GF_INT_SELECT:
        r = a ? b : c;
        break;
    default:
        return 0;
    }
    *result = numeric->clone(numeric->context, &r);
    return *result != 0;
}

void gf_integer_numeric(GF_Numeric *numeric)
{
    numeric->context = 0;
    numeric->clone = gf_integer_clone;
    numeric->destroy = gf_integer_destroy;
    numeric->equal = gf_integer_equal;
}

int gf_register_integer_operator(GF_Engine *e, GF_U64 identity, GF_U64 cost)
{
    GF_Operator op;
    if (identity < GF_INT_ADD || identity > GF_INT_SELECT)
        return GF_INVALID;
    gf_zero(&op, sizeof(op));
    op.identity = identity;
    op.cost = cost;
    op.context = (GF_PTR)identity;
    op.apply = gf_integer_apply;
    op.arity = 2;
    if (identity == GF_INT_NEG || identity == GF_INT_ABS)
        op.arity = 1;
    if (identity == GF_INT_SELECT)
        op.arity = 3;
    if (identity == GF_INT_ADD || identity == GF_INT_MUL || identity == GF_INT_MIN ||
        identity == GF_INT_MAX || identity == GF_INT_GCD || identity == GF_INT_EQ)
        op.flags = GF_COMMUTATIVE;
    return gf_register_operator(e, &op);
}

static void gf_put(char *out, GF_U32 cap, GF_U32 *n, const char *s)
{
    while (s && *s && *n + 1 < cap)
        out[(*n)++] = *s++;
    if (out && cap)
        out[*n] = 0;
}

static void gf_puti(char *out, GF_U32 cap, GF_U32 *n, GF_I64 v)
{
    char t[24];
    int i = 23;
    GF_U64 x;
    t[23] = 0;
    if (v < 0) {
        gf_put(out, cap, n, "-");
        x = (GF_U64)(-(v + 1)) + 1;
    } else {
        x = (GF_U64)v;
    }
    do {
        t[--i] = (char)('0' + x % 10);
        x /= 10;
    } while (x);
    gf_put(out, cap, n, t + i);
}

static int gf_emit_instruction(const GF_Formula *f, GF_U64 id, char *out, GF_U32 cap, GF_U32 *n)
{
    const GF_Instruction *ins;
    const char *op = 0;
    const char *fn = 0;

    if (!f || !f->instructions || id >= f->count)
        return 0;
    ins = &f->instructions[id];
    if (ins->kind == GF_VARIABLE) {
        if (f->variables == 1)
            gf_put(out, cap, n, "x");
        else {
            gf_put(out, cap, n, "x");
            gf_puti(out, cap, n, (GF_I64)ins->identity);
        }
        return 1;
    }
    if (ins->kind == GF_CONSTANT) {
        if (!ins->constant)
            return 0;
        gf_puti(out, cap, n, *(const GF_I64 *)ins->constant);
        return 1;
    }
    if (ins->kind != GF_APPLICATION || !ins->children)
        return 0;
    if (ins->identity == GF_INT_ADD) op = "+";
    else if (ins->identity == GF_INT_SUB) op = "-";
    else if (ins->identity == GF_INT_MUL) op = "*";
    else if (ins->identity == GF_INT_DIV) op = "/";
    else if (ins->identity == GF_INT_MOD) op = "%";
    else if (ins->identity == GF_INT_NEG) fn = 0;
    else if (ins->identity == GF_INT_ABS) fn = "abs";
    else if (ins->identity == GF_INT_MIN) fn = "min";
    else if (ins->identity == GF_INT_MAX) fn = "max";
    else if (ins->identity == GF_INT_GCD) fn = "gcd";
    else if (ins->identity == GF_INT_POW) fn = "pow";
    else
        return 0;

    if (ins->identity == GF_INT_NEG) {
        if (ins->arity != 1)
            return 0;
        gf_put(out, cap, n, "(-");
        if (!gf_emit_instruction(f, ins->children[0], out, cap, n))
            return 0;
        gf_put(out, cap, n, ")");
        return 1;
    }
    if (op) {
        if (ins->arity != 2)
            return 0;
        gf_put(out, cap, n, "(");
        if (!gf_emit_instruction(f, ins->children[0], out, cap, n))
            return 0;
        gf_put(out, cap, n, op);
        if (!gf_emit_instruction(f, ins->children[1], out, cap, n))
            return 0;
        gf_put(out, cap, n, ")");
        return 1;
    }
    if (!fn)
        return 0;
    gf_put(out, cap, n, fn);
    gf_put(out, cap, n, "(");
    if (!gf_emit_instruction(f, ins->children[0], out, cap, n))
        return 0;
    if (ins->arity == 2) {
        gf_put(out, cap, n, ",");
        if (!gf_emit_instruction(f, ins->children[1], out, cap, n))
            return 0;
    } else if (ins->arity != 1) {
        return 0;
    }
    gf_put(out, cap, n, ")");
    return 1;
}

static int gf_formula_emit(const GF_Formula *f, char *out, GF_U32 cap)
{
    GF_U32 n = 0;
    if (!f || !out || cap < 8)
        return 0;
    out[0] = 0;
    if (!gf_emit_instruction(f, f->root, out, cap, &n))
        return 0;
    return n != 0;
}

int gf_dynamic_induction_smoke(char *expr, GF_U32 expr_cap, GF_I64 *reconstructed)
{
    GF_Engine engine;
    GF_Numeric numeric;
    GF_Formula formula;
    GF_Operator retained_operators[3];
    GF_I64 training_x[] = { 2, 3, 5, 8 };
    GF_I64 training_y[] = { 4, 9, 25, 64 };
    GF_I64 validation_x[] = { 7, 11, 17 };
    GF_I64 validation_y[] = { 49, 121, 289 };
    GF_I64 constants[] = { 0, 1 };
    GF_I64 query = 13;
    const void *inputs[1];
    GF_PTR result = 0;
    GF_U64 i;
    int status;
    int success = 0;

    if (expr && expr_cap)
        expr[0] = 0;
    if (reconstructed)
        *reconstructed = 0;
    gf_zero(&engine, sizeof(engine));
    gf_zero(&formula, sizeof(formula));
    gf_integer_numeric(&numeric);
    if (gf_engine_init(&engine, &numeric, 1) != GF_PENDING)
        return 0;
    if (gf_register_integer_operator(&engine, GF_INT_ADD, 1) != GF_PENDING)
        goto done;
    if (gf_register_integer_operator(&engine, GF_INT_SUB, 1) != GF_PENDING)
        goto done;
    if (gf_register_integer_operator(&engine, GF_INT_MUL, 1) != GF_PENDING)
        goto done;
    for (i = 0; i < 2; ++i) {
        if (gf_register_constant(&engine, &constants[i]) != GF_PENDING)
            goto done;
    }
    for (i = 0; i < 4; ++i) {
        inputs[0] = &training_x[i];
        if (gf_observe(&engine, inputs, &training_y[i]) != GF_PENDING)
            goto done;
    }
    while (!engine.frozen && engine.current_cost <= 3) {
        status = gf_search_step(&engine);
        if (status != GF_PENDING)
            goto done;
    }
    if (!engine.frozen || engine.ambiguous || engine.selected == GF_IDX_NONE)
        goto done;
    for (i = 0; i < 3; ++i) {
        inputs[0] = &validation_x[i];
        if (gf_validate(&engine, inputs, &validation_y[i]) != GF_PENDING)
            goto done;
    }
    if (gf_accept_validation(&engine, 3) != GF_DISCOVERED)
        goto done;
    if (!gf_export(&engine, &formula))
        goto done;
    if (!gf_formula_emit(&formula, expr, expr_cap))
        goto done;
    for (i = 0; i < 3; ++i)
        retained_operators[i] = *(const GF_Operator *)gf_at(&engine.operators, i);
    gf_engine_destroy(&engine);
    inputs[0] = &query;
    if (!gf_reconstruct(&formula, retained_operators, 3, inputs, &result))
        goto done;
    if (reconstructed)
        *reconstructed = *(GF_I64 *)result;
    success = (*(GF_I64 *)result == 169) && expr && expr[0];
done:
    gf_destroy_value(&numeric, result);
    gf_formula_destroy(&formula);
    gf_engine_destroy(&engine);
    return success;
}

static int gf_dynamic_fail_closed(void)
{
    GF_Engine engine;
    GF_Numeric numeric;
    GF_I64 x2 = 2, y4 = 4, y5 = 5, x3 = 3, y9 = 9, x7 = 7, y0 = 0, c0 = 0, c1 = 1;
    const void *inputs[1];
    int status;
    int ok = 0;

    gf_zero(&engine, sizeof(engine));
    gf_integer_numeric(&numeric);
    if (gf_engine_init(&engine, &numeric, 1) != GF_PENDING)
        return 0;
    if (gf_register_integer_operator(&engine, GF_INT_ADD, 1) != GF_PENDING)
        goto done;
    if (gf_register_integer_operator(&engine, GF_INT_SUB, 1) != GF_PENDING)
        goto done;
    if (gf_register_integer_operator(&engine, GF_INT_MUL, 1) != GF_PENDING)
        goto done;
    if (gf_register_constant(&engine, &c0) != GF_PENDING)
        goto done;
    if (gf_register_constant(&engine, &c1) != GF_PENDING)
        goto done;
    inputs[0] = &x2;
    if (gf_observe(&engine, inputs, &y4) != GF_PENDING)
        goto done;
    if (gf_observe(&engine, inputs, &y5) != GF_COUNTEREXAMPLE)
        goto done;

    gf_engine_destroy(&engine);
    gf_zero(&engine, sizeof(engine));
    if (gf_engine_init(&engine, &numeric, 1) != GF_PENDING)
        return 0;
    if (gf_register_integer_operator(&engine, GF_INT_ADD, 1) != GF_PENDING)
        goto done;
    if (gf_register_integer_operator(&engine, GF_INT_SUB, 1) != GF_PENDING)
        goto done;
    if (gf_register_integer_operator(&engine, GF_INT_MUL, 1) != GF_PENDING)
        goto done;
    if (gf_register_constant(&engine, &c0) != GF_PENDING)
        goto done;
    if (gf_register_constant(&engine, &c1) != GF_PENDING)
        goto done;
    inputs[0] = &x2;
    if (gf_observe(&engine, inputs, &y4) != GF_PENDING)
        goto done;
    inputs[0] = &x3;
    if (gf_observe(&engine, inputs, &y9) != GF_PENDING)
        goto done;
    while (!engine.frozen && engine.current_cost <= 3) {
        status = gf_search_step(&engine);
        if (status != GF_PENDING)
            goto done;
    }
    if (!engine.frozen || engine.ambiguous || engine.selected == GF_IDX_NONE)
        goto done;
    inputs[0] = &x7;
    if (gf_validate(&engine, inputs, &y0) != GF_COUNTEREXAMPLE)
        goto done;
    if (gf_accept_validation(&engine, 1) == GF_DISCOVERED)
        goto done;
    ok = 1;
done:
    gf_engine_destroy(&engine);
    return ok;
}

int gv3_formula_dynamic_smoke(char *out, u32 cap)
{
    char expr[160];
    i64 got = 0;
    u32 n = 0;

    if (out && cap)
        out[0] = 0;
    expr[0] = 0;
    if (!gf_dynamic_fail_closed())
        return 0;
    if (!gf_dynamic_induction_smoke(expr, sizeof expr, &got))
        return 0;
    if (!gv3_formula_set_last_expr(expr))
        return 0;
    if (out && cap) {
        gf_put(out, cap, &n, "FORMULA_INDUCTION=DYNAMIC\n");
        gf_put(out, cap, &n, "TARGET_FORMULA_SUPPLIED=0\n");
        gf_put(out, cap, &n, "DISCOVERED_EXPR=");
        gf_put(out, cap, &n, expr);
        gf_put(out, cap, &n, "\nQUERY_INPUT=13\nRECONSTRUCTED=");
        gf_puti(out, cap, &n, got);
        gf_put(out, cap, &n, "\nWORKSPACE_DESTROYED=1\nHOLDOUT_VALIDATED=1\nCONTRADICTION_FAIL_CLOSED=1\nUNIVERSAL_FORMULA_DISCOVERY=UNPROVEN\n");
    }
    return 1;
}
