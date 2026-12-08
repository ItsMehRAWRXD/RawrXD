# BOT12-R07-C — actual compiled weight resolver SYMBOLIZED

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Exe: build-nc/bin-msvc/rawr-reap.exe (with /Zi + /DEBUG:FULL + /MAP)
  SHA256 BC17ED94E35C14BFA16DEA873B0E6476CAFB59FACE72BDC9274B27395618A644
PDB/MAP: present (debug identities match)

R07-C (symbolize RVA 0x15FD42) = SOLVED:
  CALLER_FUNCTION = Deep2::ElasticResidencyManager::AcquireRange(
                      const RangeRequest&, RangeHandle&)
  CALLER_SOURCE_FILE = src/deep2/ElasticResidencyManager.cpp
  CALLER_SOURCE_LINE = 262
  FIRST_READ off=47161440 n=880

=> The ACTUAL live weight resolver is ElasticResidencyManager::AcquireRange
   (NOT the orphaned Deep2TensorProvider). This is where host
   PackagePhysicalBackend::Read is invoked.

NEXT (R08-R13): in ElasticResidencyManager::AcquireRange (line 262), for GPU
  consumers with native device acquisition, route through
  IPhysicalBackend::ReadDeviceSpans (device leases) instead of host Read;
  propagate the lease into the native GEMV consumer; keep host Read for CPU.
