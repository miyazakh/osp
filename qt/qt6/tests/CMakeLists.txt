# Copyright (C) 2026 wolfSSL Inc.
# SPDX-License-Identifier: GPL-3.0-or-later

# Checks for the wolfSSL TLS backend plugin (see ../README.md, "Tests"):
# backendcheck loads the backend, tlscheck and dtlscheck are a small TLS and
# DTLS client/server that tls-interop.sh and dtls-interop.sh run against
# openssl s_server / s_client.

cmake_minimum_required(VERSION 3.16)
project(QtWolfSSLBackendChecks LANGUAGES CXX)

find_package(Qt6 REQUIRED COMPONENTS Network)

add_executable(backendcheck backendcheck/main.cpp)
target_link_libraries(backendcheck PRIVATE Qt6::Network)

add_executable(tlscheck tlscheck/main.cpp)
target_link_libraries(tlscheck PRIVATE Qt6::Network)

if(TARGET Qt6::Network AND QT_FEATURE_dtls)
    add_executable(dtlscheck dtlscheck/main.cpp)
    target_link_libraries(dtlscheck PRIVATE Qt6::Network)
endif()
