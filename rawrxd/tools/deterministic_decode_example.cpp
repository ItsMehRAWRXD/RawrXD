#include "deterministic_decode.hpp"
#include "deterministic_pipeline.hpp"

#include <iostream>
#include <vector>

// Replace ScalarDeterministicBackend with Deep2VulkanBackend / Deep2AvxBackend
// once those bodies exist. The call contract remains unchanged.
int main() {
    deep2::ScalarDeterministicBackend backend;
    deep2::DeterministicPipeline pipe(backend);

    const float weights[] = {
        1,2,3,
        4,5,6
    };
    const float input[] = {1,1,1};
    float output[2]{};

    pipe.project({weights,2,3,3}, input, output, 2);

    std::cout << backend.name() << "\n";
    std::cout << output[0] << " " << output[1] << "\n";
    return 0;
}
