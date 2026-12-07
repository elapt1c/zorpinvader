# Third-party components in this suite

This bundle redistributes unmodified binaries built from Alpine Linux 3.22
packages. They are included so a worker needs no package manager; the licences
below are the upstream ones.

| Component | Version | Licence | Upstream |
|-----------|---------|---------|----------|
| Tor | 0.4.9.18 | BSD-3-Clause | https://gitlab.torproject.org/tpo/core/tor |
| curl / libcurl | 8.14.1 | curl (MIT-like) | https://curl.se/docs/copyright.html |
| OpenSSL (libssl3, libcrypto3) | 3.5.10 | Apache-2.0 | https://www.openssl.org/source/license.html |
| musl libc | 1.2.5 | MIT | https://musl.libc.org/copyright.html |
| libevent | 2.1.13 | BSD-3-Clause | https://libevent.org/LICENSE.txt |
| zlib | 1.4 | zlib | https://zlib.net/zlib_license.html |
| xz / liblzma | 5.8.5 | 0BSD | https://tukaani.org/xz/ |
| zstd | 1.6.0 | BSD-3-Clause / GPL-2.0 | https://github.com/facebook/zstd |
| libseccomp | 2.6.1 | LGPL-2.1 | https://github.com/seccomp/libseccomp |
| libcap | 2.78 | BSD-3-Clause / GPL-2.0 | https://sites.google.com/site/fullycapable/ |
| c-ares, libidn2, libpsl, libunistring, brotli, nghttp2/3 | see Alpine | MIT / LGPL / BSD / MIT | https://pkgs.alpinelinux.org |

The Alpine package database (`https://pkgs.alpinelinux.org`) lists the exact
source package and licence for every `.apk` used. ZorpInvader itself is
AGPL-3.0; see `LICENSE`.

Nothing in this bundle is patched. The `bin/curl` and `tor/tor` entries are
three-line launchers that start the bundled musl loader so the binaries run on
hosts whose own libc is glibc, older, or missing.
