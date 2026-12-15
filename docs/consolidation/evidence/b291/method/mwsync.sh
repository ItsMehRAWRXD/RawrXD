#!/bin/bash
# mirror wt286 src/include/3rdparty into /tmp/mw for mingw analysis; convert UTF-16 sources to UTF-8
cd /workspace/rawrxd-consol/wt286
mkdir -p /tmp/mw
rm -rf /tmp/mw/src /tmp/mw/include /tmp/mw/3rdparty; cp -a src include 3rdparty /tmp/mw/
while read f; do iconv -f UTF-16 -t UTF-8 "$f" > "/tmp/mw/$f" || cp "$f" "/tmp/mw/$f"; done < /tmp/utf16.txt
