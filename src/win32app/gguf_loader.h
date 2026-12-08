#pragma once
// src/win32app/gguf_loader.h
//
// Forwarding header. IDE translation units that write #include "gguf_loader.h"
// find this file first (same directory). It resolves to the GGUF loader the
// native IDE actually compiles and links: RawrXD::GGUFLoader
// (src/GGUFLoader.h, src/GGUFLoader.cpp, both in RAWRXD_NATIVE_IDE_SOURCES).
// It previously held an inline placeholder ::GGUFLoader whose Load() always
// returned false, so the agent executor could never load a model.
#include "../GGUFLoader.h"
