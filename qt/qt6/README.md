# wolfSSL TLS Backend Plugin for Qt 6

Qt 6 loads its TLS implementation at run time from a `QTlsBackend` plugin in
`plugins/tls`. This directory builds a `wolfssl` backend plugin outside Qt,
against an installed Qt 6.12. Qt itself is not patched or rebuilt when the
installed Qt already has the `ssl` feature (see "Which Qt").

The plugin is written against wolfSSL's native API. It does not use the
OpenSSL compatibility layer; wolfSSL is built without `--enable-opensslextra`
or `--enable-qt`.

It provides:

* `QSslSocket` and `QSslServer`, client and server, TLS 1.2 and TLS 1.3
* `QDtls` and `QDtlsClientVerifier`, DTLS 1.2 (Qt 6 has no DTLS 1.3
  protocol value)
* certificate verification with `QSslError` reporting,
  `QSslCertificate::verify()`, PKCS#12 import, encrypted private keys
  (PKCS#8 and PEM `DEK-Info`)
* ALPN, SNI, PSK (TLS 1.2 and TLS 1.3), session resumption and session
  tickets
* `QSslEllipticCurve`, `QSslDiffieHellmanParameters`
* system CA certificates on Linux, macOS and Windows (Windows is not tested
  yet)

Not supported: TLS 1.0/1.1, DTLS 1.0, DTLS 1.3, OCSP stapling, TLS 1.2
renegotiation (refused), `QSslKeyingMaterial`.

## Step by step (Linux)

The steps below build everything from source on Linux and were tested on
Ubuntu 24.04 (GCC 13) and Debian 13 (GCC 14). Paths are examples:

```bash
export WOLFSSL_PREFIX=$HOME/wolfssl-install   # wolfSSL install
export QT_PREFIX=$HOME/qt-6.12.1              # Qt install
export QT_SRC=$HOME/src/qtbase-6.12.1         # qtbase 6.12.1 source
```

Requirements: CMake 3.22 or later, Ninja, a C++17 compiler, autoconf,
automake, libtool and git. For Qt's own requirements see
https://doc.qt.io/qt-6/linux-building.html.

### 1. Build and install wolfSSL

```bash
git clone https://github.com/wolfssl/wolfssl.git
cd wolfssl
./autogen.sh
./configure --enable-alpn --enable-sni --enable-psk --enable-session-ticket \
    --enable-sessioncerts --enable-secure-renegotiation \
    --enable-des3 --enable-rc2 \
    --enable-dtls --enable-dtls-mtu --enable-dtls13 \
    --prefix=$WOLFSSL_PREFIX \
    CFLAGS="-DWOLFSSL_ALWAYS_VERIFY_CB -DHAVE_EXT_CACHE -DWOLFSSL_ASN_ALLOW_0_SERIAL"
make -j$(nproc)
make install
cd ..
```

The options are explained under "Building wolfSSL" below.

### 2. Get the qtbase 6.12.1 source

The plugin build needs the qtbase source of the Qt it runs with, in both
cases of step 3:

```bash
git clone https://code.qt.io/qt/qtbase.git --branch v6.12.1 $QT_SRC
```

The archive `qtbase-everywhere-src-6.12.1.tar.xz` from download.qt.io works
as well.

### 3. Get a Qt 6.12.1 with the `ssl` feature

Choose one.

**3a. A Qt with OpenSSL (no Qt change).** The Qt online installer and most
Linux distribution packages are built this way. To build it yourself,
install the OpenSSL headers (`libssl-dev` on Debian/Ubuntu) and run:

```bash
mkdir build-qt && cd build-qt
$QT_SRC/configure -release -opensource -confirm-license \
    -nomake examples -nomake tests -nomake doc-snippets -no-gui \
    -prefix $QT_PREFIX
cmake --build . --parallel
cmake --install .
cd ..
```

`-no-gui` builds only the non-GUI modules (Core, Network, ...), which is
enough for TLS and avoids the OpenGL and X11 development packages. Leave it
out (and `-nomake doc-snippets`) when the application needs Qt GUI or
Widgets, and install the packages listed on the Qt page above.

The configure summary must show "OpenSSL ... yes", "SSL ... yes" and
"DTLS ... yes". Qt's OpenSSL backend stays the default, so the
application selects wolfSSL (step 5).

**3b. A Qt without OpenSSL (with the Qt patch).** Without OpenSSL, Qt
6.12.1 turns the `ssl` feature off. Apply the patch from this directory to
the qtbase source, then configure with `-no-openssl -ssl -dtls`:

```bash
cd $QT_SRC
git apply /path/to/osp/qt/qt6/qt-patches/0001-Allow-the-ssl-and-dtls-features-without-a-built-in-T.patch
cd ..
mkdir build-qt && cd build-qt
$QT_SRC/configure -release -opensource -confirm-license \
    -nomake examples -nomake tests -nomake doc-snippets -no-gui \
    -prefix $QT_PREFIX \
    -no-openssl -ssl -dtls
cmake --build . --parallel
cmake --install .
cd ..
```

The configure summary must show "OpenSSL ... no", "SSL ... yes" and
"DTLS ... yes". This Qt has no TLS backend of its own, so wolfSSL becomes
the default backend.

### 4. Build the plugin and install it into Qt

```bash
cmake -S /path/to/osp/qt/qt6 -B build-plugin -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$QT_PREFIX;$WOLFSSL_PREFIX" \
    -DQT_WOLFSSL_QTBASE_SOURCE=$QT_SRC
cmake --build build-plugin
cmake --install build-plugin
ls $QT_PREFIX/plugins/tls     # libqwolfsslbackend.so is there
```

The CMake output must show "Qt: 6.12.1", "qtbase: 6.12.1", "DTLS: ON" and
"Installs: $QT_PREFIX/plugins/tls". wolfSSL master reports its version as
5.9.4.

Make `libwolfssl.so` loadable at run time, for example with
`export LD_LIBRARY_PATH=$WOLFSSL_PREFIX/lib` (or install wolfSSL into a
system library directory).

### 5. Use it from an application

Build the application against `$QT_PREFIX` as usual. With a Qt from 3a,
select wolfSSL before the first TLS object is created:

```cpp
QSslSocket::setActiveBackend(QStringLiteral("wolfssl"));
qDebug() << QSslSocket::activeBackend();   /* "wolfssl" */
```

With a Qt from 3b, wolfSSL is already the active backend and the call is
not needed (it does no harm).

## Layout

| Path | Contents |
|------|----------|
| `CMakeLists.txt` | Standalone CMake project (`find_package(Qt6)`, `qt_add_plugin`) |
| `cmake/FindWrapWolfSSL.cmake` | Finds wolfSSL (CMake package, else pkg-config) |
| `src/wolfssl/` | The plugin sources |
| `qt-patches/` | One optional Qt change, only for a Qt built without OpenSSL (see "Which Qt") |

The plugin also compiles a few files from `src/plugins/tls/shared` of the
qtbase source tree: Qt's generic X.509 and key parsing (`qx509_generic`,
`qtlskey_generic`, `qasn1element`), the DTLS base class (`qdtls_base`) and
the macOS keychain reader. Qt's own TLS plugins compile these files too, but
Qt does not install them, so **building the plugin needs the qtbase source
of the same Qt version** (see "Building the plugin").

## Private Qt API: one build per Qt minor version

`QTlsBackend` is private Qt API, and the plugin links `Qt6::NetworkPrivate`.
Private API has no compatibility promise between Qt minor versions, so build
the plugin against the Qt it will run with, and rebuild it for each new Qt
minor version (6.12 to 6.13). Patch releases (6.12.1 to 6.12.2) keep the
private API. CMake stops with an error when the Qt found is not 6.12
(override with `-DQT_WOLFSSL_IGNORE_QT_VERSION=ON`).

## Which Qt

The plugin needs a shared Qt build with the `ssl` feature (`QSslSocket`),
and the `dtls` feature for `QDtls`.

* **Qt built with OpenSSL headers available** (the Qt online installer,
  Linux distribution packages, or a source build where configure found
  OpenSSL): `ssl` and `dtls` are on. Use it as is. Its OpenSSL backend
  stays the default; applications select wolfSSL as shown under "Using it".
* **Qt built without OpenSSL** (`-no-openssl`, or no OpenSSL headers on the
  build machine): on Linux, `ssl` is off and `QSslSocket` does not exist.
  Qt 6.12.1 cannot turn `ssl` on without a built-in backend. Apply
  `qt-patches/0001-Allow-the-ssl-and-dtls-features-without-a-built-in-T.patch`
  to qtbase 6.12.1 and configure Qt with `-no-openssl -ssl -dtls`. Qt then
  has no TLS backend of its own, and wolfSSL is the default backend.

```bash
cd qtbase-6.12.1
git apply /path/to/osp/qt/qt6/qt-patches/0001-*.patch
```

## Building wolfSSL

```bash
git clone https://github.com/wolfssl/wolfssl.git
cd wolfssl
./autogen.sh
./configure --enable-alpn --enable-sni --enable-psk --enable-session-ticket \
    --enable-sessioncerts --enable-secure-renegotiation \
    --enable-des3 --enable-rc2 \
    --enable-dtls --enable-dtls-mtu --enable-dtls13 \
    --prefix=/path/to/wolfssl-install \
    CFLAGS="-DWOLFSSL_ALWAYS_VERIFY_CB -DHAVE_EXT_CACHE -DWOLFSSL_ASN_ALLOW_0_SERIAL"
make
make install
```

The plugin is tested with wolfSSL master. The plugin's CMake step rejects
wolfSSL older than 5.9.2 and checks for the required options below.

| Option | Why |
|--------|-----|
| `--enable-alpn` | `QSslConfiguration::setAllowedNextProtocols()` |
| `--enable-sni` | **required**: the client sends the host name |
| `--enable-psk` | `QSslPreSharedKeyAuthenticator` |
| `--enable-session-ticket` | session tickets, `QSsl::SslOptionDisableSessionTickets` |
| `--enable-sessioncerts` | **required**: the peer certificate chain (`QSslSocket::peerCertificateChain()`) |
| `--enable-secure-renegotiation` | the client sends the RFC 5746 indication. Renegotiation itself is refused |
| `--enable-des3`, `--enable-rc2` | optional: private keys and PKCS#12 files encrypted with DES, 3DES or RC2. No TLS cipher suites are added |
| `--enable-dtls`, `--enable-dtls-mtu` | optional: `QDtls` (see below) |
| `--enable-dtls13` | not used by the plugin; lets DTLS 1.3 be added later without new flags |
| `-DWOLFSSL_ALWAYS_VERIFY_CB` | **required**: the verify callback runs for every certificate, so Qt can collect all `QSslError`s |
| `-DHAVE_EXT_CACHE` | **required**: session serialization (`QSslConfiguration::sessionTicket()`) and the ticket lifetime hint |
| `-DWOLFSSL_ASN_ALLOW_0_SERIAL` | accepts certificates with serial number 0, as OpenSSL does. Qt's test data uses them |

**DTLS needs wolfSSL master.** The plugin calls `wolfSSL_disable_cookie()`,
which was added after 5.9.4. With an older wolfSSL, or one built without
DTLS, the CMake step reports `DTLS: OFF` and builds the TLS plugin only.

## Building the plugin

```bash
cmake -S /path/to/osp/qt/qt6 -B build-plugin -G Ninja \
    -DCMAKE_PREFIX_PATH="/path/to/Qt/6.12.1/gcc_64;/path/to/wolfssl-install" \
    -DQT_WOLFSSL_QTBASE_SOURCE=/path/to/qtbase-6.12.1 \
    -DCMAKE_BUILD_TYPE=Release
cmake --build build-plugin
cmake --install build-plugin
```

`QT_WOLFSSL_QTBASE_SOURCE` is the qtbase source tree of the Qt found
through `CMAKE_PREFIX_PATH`: a checkout of the `v6.12.1` tag, the
`qtbase-everywhere-src-6.12.1` archive from download.qt.io, or the source
tree Qt was built from. With the Qt online installer, select the "Sources"
component; the plugin then finds `Qt/6.12.1/Src/qtbase` without the option.
CMake warns when the source version differs from the Qt found.

`cmake --install` copies `libqwolfsslbackend.so` (`.dylib`, `.dll`) into
the Qt installation's `plugins/tls`, where every application using that Qt
finds it. To install elsewhere, set `-DCMAKE_INSTALL_PREFIX=/some/dir` and
let the application find `/some/dir/plugins` through `QT_PLUGIN_PATH` or
`QCoreApplication::addLibraryPath()`. When deploying an application, copy
the plugin into its `plugins/tls` (or `tls/` next to the executable on
Windows) like Qt's own TLS plugins.

The configure output shows what was found:

```
-- Qt:        6.12.1 (/path/to/Qt/6.12.1/gcc_64)
-- qtbase:    6.12.1 (/path/to/qtbase-6.12.1)
-- wolfSSL:   5.9.4
-- DTLS:      ON
-- Installs:  /path/to/Qt/6.12.1/gcc_64/plugins/tls
```

Options: `-DQT_WOLFSSL_DTLS=OFF` builds without DTLS.

`libwolfssl` must be found at run time (install it in a system library
directory, or set `LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` / `PATH`).

## Using it

```cpp
QSslSocket::availableBackends();             /* contains "wolfssl" */
QSslSocket::setActiveBackend(u"wolfssl"_s);  /* before any TLS object */
```

Qt's default backend order is openssl, schannel, securetransport, then any
other plugin. When the Qt installation has its OpenSSL plugin (or Schannel
or Secure Transport), the application must call `setActiveBackend()` before
the first `QSslSocket`, `QSslConfiguration`, `QSslCertificate` or `QDtls` is
used. Without a built-in backend (for example Qt configured with
`-no-openssl`, or the OpenSSL plugin removed from `plugins/tls`), wolfSSL is
the default and no call is needed. There is no environment variable to
choose the backend.

## Tests

Tested on Linux (Ubuntu 24.04 with GCC 13, Debian 13 on WSL2 with GCC 14)
with wolfSSL master, 2026-12-03:

* Qt 6.12.1 with OpenSSL (`-release`, unpatched), plugin installed into its
  `plugins/tls`: interoperability with `openssl s_server` / `s_client`
  passes for TLS 1.2/1.3, PSK, session resumption, ALPN, SNI, and DTLS 1.2
  with cookies and small MTUs (the test clients call
  `setActiveBackend("wolfssl")`).
* Qt 6.12.1 with `qt-patches/0001`, configured `-developer-build
  -no-openssl -ssl -dtls`, plugin installed into its `plugins/tls`: Qt's
  SSL and DTLS auto-tests, adjusted for the wolfSSL backend, pass
  (`tst_qsslsocket` 633 passed / 0 failed / 82 skipped; the skips are
  OpenSSL-only cases, MD5-signed certificates and 8192-bit RSA keys).

## Differences from the OpenSSL backend

* The server side of ALPN uses wolfSSL's built-in match. When no protocol
  matches, `QSslSocket::sslConfiguration().nextProtocolNegotiationStatus()`
  is `None` (OpenSSL: `Unsupported`).
* TLS 1.2 renegotiation is refused; the connection is closed.
* Certificate errors are collected during the handshake and reported after
  it, as `sslErrors()`. `QSslConfiguration::setHandshakeMustInterruptOnError()`
  and `setMissingCertificateIsFatal()` are not supported.
* `QSslSocket::alertSent()`/`alertReceived()`, `ephemeralServerKey()` and
  `QSslKeyingMaterial` are not implemented. `QSsl::MlDsa` keys are not
  supported.
* A certificate with `keyCertSign` but without basicConstraints `cA` is
  rejected with `InvalidPurpose` (RFC 5280). The Netscape Cert Type
  extension is ignored.
* MD5-signed certificates are rejected unless wolfSSL is built with
  `-DWOLFSSL_ALLOW_MD5_CERT_SIGS`. RSA keys larger than 4096 bits need
  `--with-max-rsa-bits=8192`.
* PKCS#12 files that use 2-key 3DES, RC2-128 or RC4 cannot be read
  (wolfCrypt does not provide these).
* Only elliptic curves with a TLS code point are listed.
* The TLS 1.3 external PSK client is opt-in with the environment variable
  `QT_USE_TLS_1_3_PSK`, as with the OpenSSL backend.
* DTLS cookies always use HMAC-SHA256; the hash in
  `QDtlsClientVerifier::GeneratorParameters` is ignored.
* System CA certificates are read once per context. Missing root CAs are
  not fetched from Windows Update, and CA directories are not loaded on
  demand. Each new connection loads all system CAs into wolfSSL, which
  takes about 50 ms on a typical PC.
* `QSslSocket::handle()` returns the `WOLFSSL *`.

## License

The plugin is licensed under the GNU General Public License version 3, like
wolfSSL. A commercial license is available from wolfSSL Inc.
(support@wolfssl.com).

* The files in `src/wolfssl/`, `CMakeLists.txt` and `cmake/` are
  GPL-3.0-or-later. Two of them, `qtls_wolfssl.cpp` and
  `qtlsbackend_wolfssl.cpp`, contain short parts that follow Qt's own TLS
  backends; they keep The Qt Company's copyright for those parts and are
  GPL-3.0-only.
* The plugin is built with files from Qt's `src/plugins/tls/shared` and
  links Qt (Qt Network, including its private API). Qt offers these under
  LGPL-3.0, GPL-2.0, GPL-3.0 or a commercial license; this plugin uses
  them under GPL-3.0.
* `qt-patches/` changes Qt itself and is under Qt's own license terms.

## Support

support@wolfssl.com
