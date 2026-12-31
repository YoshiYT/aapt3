# aapt3

Autonomous C-based Android Asset Packaging Tool with built-in xmlL binary XML linker.

## Features
- Compiles AndroidManifest.xml into binary Android AXML (0x0003) with sorted attributes and ResourceMap.
- Compiles res/**/*.xml into both binary AXML and deduplicated xmlL pools (xmlL/<XML_NAME>/*.x + *.m + *.l).
- Generates a valid resources.arsc (0x0002) and R.java (R.xmlL.*).
- Built-in 4-byte aligned ZIP/APK packager (STORE mode + CRC32) with zero external dependencies.

## Build & Install
make
make install

## Usage
aapt3 package -M AndroidManifest.xml -S res -F out.apk -J build/gen -P com.example.app -D classes.dex -L lib
