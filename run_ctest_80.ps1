ctest --test-dir E:\reap_build\entropy_cert_instrumented `
  -R "^reap_entropy_parity_dual_concurrent$" `
  --output-on-failure `
  --no-tests=error `
  --verbose -j 1 2>&1 |
  Tee-Object -FilePath E:\reap_build\entropy_cert_instrumented\B297_test80.log
if ($LASTEXITCODE -ne 0) {
    throw "B297 concurrent entropy certification failed"
}
