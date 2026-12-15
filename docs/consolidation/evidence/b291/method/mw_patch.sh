#!/bin/bash
# analysis-only edits inside the /tmp/mw mirror (MSVC union members)
sed -i -E 's/sum\.m256_f32\[([0-9])\]/((const float*)\&sum)[\1]/g' /tmp/mw/src/deep2/Deep2Engine.cpp
