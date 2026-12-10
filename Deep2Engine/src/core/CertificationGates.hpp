// The certification gates.
//
// The gates are the evidence that the ROM execution path is correct, and
// they are the only thing that says so.
//
// They live in their own translation unit and not inside a tool, for one
// reason: the certification path must not depend on the build of the tool
// it certifies. A gate that is compiled with the thing it certifies stops
// running when that thing stops building, and a gate that stops running
// passes.
//
// The oracle tool and the certification harness therefore share one
// implementation of the gates, so that the two cannot drift apart.
//
// ---------------------------------------------------------------------------
// The reference
// ---------------------------------------------------------------------------
//
// The Llama reference is written from the model's own layout and shares no
// code with the executor beyond the tensor reader. The key and the value
// cache is held in the same half precision the executor's ring holds it in:
// a reference that kept them in f32 would differ from the executor for a
// reason that has nothing to do with whether the executor is right.
//
// The reference is in its own header because the oracle tool and the gates
// both need it, and two copies of a reference would drift apart, which is
// exactly what a parity gate exists to catch.

#pragma once
#include <iostream>


#include "core/LlamaReference.hpp"

#include <string>

namespace deep2 {
namespace cert {

// The Llama executor against the Llama reference.
//
// The argument order is:
//
//   llama-parity <model.gguf> "<prompt>" [cpu|gpu] [<steps> [<receipt.json>]]
//
// The step count was added after the receipt path, so an older caller
// passes the path where the count now goes. The two are told apart by
// whether the argument names a JSON file, so both orders keep working.
//
// It returns:
//   0   the executor and the reference agree, and the receipt was written
//   1   they do not agree, and the reason is in the output
//   3   the run threw, and the exception is in the output
//   77  there is no model, so the gate could not run
int RunLlamaParity(int argc, char** argv);

// The generation through the ROM path.
//
// The argument order is:
//
//   generate <model.gguf> "<prompt>" [tokens] [cpu|gpu] [receipt.json]
//
// It returns:
//   0   the run produced tokens and the receipt was written
//   1   the run produced nothing, or the receipt could not be written
//   3   the run threw, and the exception is in the output
//   77  there is no model, so the gate could not run
int RunGenerate(int argc, char** argv);

// The Llama family reference, run on its own.
//
// This is the independent answer for a llama-family model, and it is the
// same reference the parity gate compares against.
//
//   llama-oracle <model.gguf> "<prompt>" [topN]
//
// The prompt is tokenized with the model's own tokenizer, the beginning of
// sequence token is prepended, and the reference runs the whole sequence.
//
// It returns:
//   0   the reference produced logits
//   1   it could not
//   3   the run threw, and the exception is in the output
int RunLlamaOracle(int argc, char** argv);

// The model admission gate.
//
// Whether a model fits, what it needs, and the largest context that would
// fit under the room there is.
//
//   admit <model.gguf> [context]
//
// It returns:
//   0   the model is admitted
//   1   it is not, and the reason is in the output
//   3   the run threw, and the exception is in the output
//   77  there is no model, so the gate could not run
int RunAdmission(int argc, char** argv);

} // namespace cert
} // namespace deep2

