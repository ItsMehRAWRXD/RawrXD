#include "esp_metrics.hpp"
int main(){ rawrxd::esp::Metrics m; auto s=m.snapshot(); (void)s; return 0; }
