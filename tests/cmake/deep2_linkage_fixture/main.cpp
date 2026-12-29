namespace Deep2 { int MoEPlaceLive(); int VulkanComputeProbe(); }
int main() {
    return (Deep2::MoEPlaceLive() == 7 &&
            Deep2::VulkanComputeProbe() == 7) ? 0 : 1;
}
