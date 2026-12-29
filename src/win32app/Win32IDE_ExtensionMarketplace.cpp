// Win32IDE_ExtensionMarketplace.cpp — Extension Marketplace (Batch 5 X01)
// Discover, install, update, disable extensions
#include "marketplace/extension_package_local.hpp"
#include "ProductExtensionRuntime.hpp"

namespace RawrXD::IDE {

bool InstallExtensionPackage(const char* packagePath) {
    if (!packagePath) return false;
    return Extensions::Local::InstallPackage(packagePath).success;
}

int ExtensionIdeCatalogCount() {
    size_t n = 0;
    Extensions::Local::IdeCatalog(n);
    return static_cast<int>(n);
}

}  // namespace RawrXD::IDE

extern "C" {

bool RawrXD_IDE_InstallVsix(const char* vsixPath) {
    return RawrXD::IDE::InstallExtensionPackage(vsixPath);
}

bool RawrXD_IDE_InstallExtensionPackage(const char* packagePath) {
    return RawrXD::IDE::InstallExtensionPackage(packagePath);
}

bool RawrXD_IDE_SetExtensionEnabled(const char* id, bool enabled) {
    if (!id || !*id) return false;
    const std::string result = ProductExtensionRuntime::Enable(id, enabled);
    return result.find("\"success\":true") != std::string::npos;
}

int RawrXD_IDE_ExtensionCount() {
    return static_cast<int>(ProductExtensionRuntime::ListRecords().size());
}

int RawrXD_IDE_TopIdeExtensionCatalogCount() {
    return RawrXD::IDE::ExtensionIdeCatalogCount();
}

}
