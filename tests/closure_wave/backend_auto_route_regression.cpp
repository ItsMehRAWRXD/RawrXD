// Auto failover is valid only after secondary backend health is proven.
#include "agentic/BackendAutoRoute.hpp"
#include <cstdio>

int main() {
    using RawrXD::Agent::AutoRouteChoice;
    using RawrXD::Agent::ChooseAutoBackend;
    int failures=0;
    auto check=[&](bool ok,const char* label) {
        if (!ok) { std::fprintf(stderr,"FAIL %s\n",label); ++failures; }
    };
    check(ChooseAutoBackend(true,true)==AutoRouteChoice::Primary,
          "primary takes priority when both healthy");
    check(ChooseAutoBackend(true,false)==AutoRouteChoice::Primary,
          "primary available when fallback unhealthy");
    check(ChooseAutoBackend(false,true)==AutoRouteChoice::Fallback,
          "healthy backup selected on primary failure");
    check(ChooseAutoBackend(false,false)==AutoRouteChoice::Unavailable,
          "both unhealthy must not fabricate successful failover");
    static_assert(ChooseAutoBackend(false,false)==AutoRouteChoice::Unavailable,
                  "unhealthy fallback is not routable");
    std::printf("BACKEND_AUTO_ROUTE_FAILURES=%d\n",failures);
    return failures?1:0;
}
