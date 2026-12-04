/* main.cpp (dtlscheck)
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of the wolfSSL TLS backend plugin for Qt.
 *
 * This file is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This file is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Small DTLS client/server on QUdpSocket + QDtls for checking the wolfSSL
 * backend against OpenSSL's s_server/s_client (../dtls-interop.sh). */

#include <QtCore/QCommandLineParser>
#include <QtCore/QCoreApplication>
#include <QtCore/QFile>
#include <QtCore/QTimer>
#include <QtNetwork/QDtls>
#include <QtNetwork/QHostInfo>
#include <QtNetwork/QSslCipher>
#include <QtNetwork/QSslConfiguration>
#include <QtNetwork/QSslKey>
#include <QtNetwork/QSslPreSharedKeyAuthenticator>
#include <QtNetwork/QUdpSocket>

#include <memory>

static QTextStream out(stdout);

static void report(const QDtls &dtls)
{
    const QSslConfiguration c = dtls.dtlsConfiguration();
    out << "encrypted: protocol="
        << (dtls.sessionProtocol() == QSsl::DtlsV1_2 ? "DTLSv1.2" : "unknown")
        << " cipher=" << dtls.sessionCipher().name() << Qt::endl;
    const QSslCertificate peer = c.peerCertificate();
    out << "peer: "
        << (peer.isNull() ? QStringLiteral("(none)")
                          : peer.subjectDisplayName())
        << " chain=" << c.peerCertificateChain().size() << Qt::endl;
}

static QSslConfiguration configure(const QCommandLineParser &p, bool server)
{
    QSslConfiguration c = QSslConfiguration::defaultDtlsConfiguration();
    if (p.isSet("ca"))
        c.setCaCertificates(QSslCertificate::fromPath(p.value("ca")));
    if (p.isSet("cert")) {
        c.setLocalCertificateChain(QSslCertificate::fromPath(p.value("cert")));
        QFile f(p.value("key"));
        if (!f.open(QIODevice::ReadOnly))
            qFatal("cannot open key");
        const QByteArray pem = f.readAll();
        QSslKey key(pem, QSsl::Rsa, QSsl::Pem, QSsl::PrivateKey);
        if (key.isNull())
            key = QSslKey(pem, QSsl::Ec, QSsl::Pem, QSsl::PrivateKey);
        if (key.isNull())
            qFatal("cannot parse key");
        c.setPrivateKey(key);
    }
    if (p.isSet("verify-none"))
        c.setPeerVerifyMode(QSslSocket::VerifyNone);
    else if (server && p.isSet("ca"))
        c.setPeerVerifyMode(QSslSocket::VerifyPeer);
    if (p.isSet("ciphers")) {
        QList<QSslCipher> ciphers;
        for (const QString &name : p.value("ciphers").split(u':'))
            ciphers << QSslCipher(name);
        c.setCiphers(ciphers);
    }
    if (server)
        c.setDtlsCookieVerificationEnabled(p.isSet("cookie"));
    return c;
}

static void setupPsk(QDtls *dtls, const QCommandLineParser &p)
{
    if (!p.isSet("psk"))
        return;
    const QStringList parts = p.value("psk").split(':');
    QObject::connect(dtls, &QDtls::pskRequired, dtls,
                     [parts](QSslPreSharedKeyAuthenticator *a) {
                         out << "psk requested: hint=" << a->identityHint()
                             << " identity=" << a->identity() << Qt::endl;
                         a->setIdentity(parts.value(0).toLatin1());
                         a->setPreSharedKey(
                             QByteArray::fromHex(parts.value(1).toLatin1()));
                     });
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QCommandLineParser p;
    p.addHelpOption();
    p.addOptions({
        { "server", "Run a server on <port> (default: client)." },
        { "host", "Host to connect to.", "host", "localhost" },
        { "port", "Port.", "port", "11111" },
        { "ca", "CA certificates (PEM).", "file" },
        { "cert", "Local certificate chain (PEM).", "file" },
        { "key", "Private key (PEM).", "file" },
        { "ciphers", "Colon-separated cipher suites.", "list" },
        { "psk", "PSK as identity:hexkey.", "psk" },
        { "verify-none", "Do not verify the peer." },
        { "ignore-errors", "Ignore certificate errors." },
        { "cookie", "Server: verify the client with QDtlsClientVerifier." },
        { "mtu", "QDtls::setMtuHint().", "bytes" },
        { "drop", "Drop the first <n> datagrams received (retransmission).",
          "n", "0" },
        { "send", "Data to send after the handshake.", "text", "hello" },
        { "size", "Send this many extra bytes.", "bytes", "0" },
        { "connected", "Client: connect the UDP socket first." },
    });
    p.process(app);

    if (!QSslSocket::setActiveBackend(QStringLiteral("wolfssl")))
        qFatal("wolfssl backend not available: %s",
               qPrintable(QSslSocket::availableBackends().join(u',')));
    out << "backend: " << QSslSocket::activeBackend() << " "
        << QSslSocket::sslLibraryVersionString() << Qt::endl;

    int exitCode = 1;
    QTimer::singleShot(20000, &app, [&] {
        out << "timeout" << Qt::endl;
        app.exit(2);
    });

    const bool isServer = p.isSet("server");
    const QSslConfiguration config = configure(p, isServer);
    int toDrop = p.value("drop").toInt();
    QByteArray payload = p.value("send").toUtf8();
    payload += QByteArray(p.value("size").toLongLong(), 'x');

    QUdpSocket socket;
    std::unique_ptr<QDtls> dtls;
    QDtlsClientVerifier verifier;
    QHostAddress peerAddress;
    quint16 peerPort = 0;

    const auto newDtls = [&](QSslSocket::SslMode mode) {
        dtls = std::make_unique<QDtls>(mode);
        if (!dtls->setDtlsConfiguration(config))
            qFatal("setDtlsConfiguration: %s",
                   qPrintable(dtls->dtlsErrorString()));
        if (p.isSet("mtu"))
            dtls->setMtuHint(p.value("mtu").toUShort());
        setupPsk(dtls.get(), p);
        QObject::connect(dtls.get(), &QDtls::handshakeTimeout, &app, [&] {
            out << "handshake timeout, retransmitting" << Qt::endl;
            if (!dtls->handleTimeout(&socket))
                out << "handleTimeout: " << dtls->dtlsErrorString() << Qt::endl;
        });
    };

    const auto handshakeStep = [&](const QByteArray &dgram) {
        if (!dtls->doHandshake(&socket, dgram)) {
            if (dtls->handshakeState() == QDtls::PeerVerificationFailed) {
                for (const QSslError &e : dtls->peerVerificationErrors())
                    out << "sslError: " << e.errorString() << Qt::endl;
                if (p.isSet("ignore-errors")) {
                    dtls->ignoreVerificationErrors(
                        dtls->peerVerificationErrors());
                    dtls->resumeHandshake(&socket);
                } else {
                    dtls->abortHandshake(&socket);
                    out << "handshake aborted" << Qt::endl;
                    app.exit(1);
                    return;
                }
            } else {
                out << "handshake error: " << dtls->dtlsErrorString()
                    << Qt::endl;
                app.exit(1);
                return;
            }
        }
        if (dtls->isConnectionEncrypted()) {
            report(*dtls);
            if (!isServer) {
                const qint64 n = dtls->writeDatagramEncrypted(&socket, payload);
                out << "sent " << n << " bytes" << Qt::endl;
                if (n < 0) {
                    out << "write error: " << dtls->dtlsErrorString()
                        << Qt::endl;
                    app.exit(1);
                }
            }
        }
    };

    QObject::connect(&socket, &QUdpSocket::readyRead, &app, [&] {
        while (socket.hasPendingDatagrams()) {
            QByteArray dgram(socket.pendingDatagramSize(), Qt::Uninitialized);
            QHostAddress from;
            quint16 fromPort = 0;
            const qint64 n = socket.readDatagram(dgram.data(), dgram.size(),
                                                 &from, &fromPort);
            if (n <= 0)
                continue;
            dgram.resize(n);
            if (toDrop > 0) {
                --toDrop;
                out << "dropped a datagram of " << n << " bytes" << Qt::endl;
                continue;
            }

            if (isServer && !dtls) {
                if (p.isSet("cookie")
                    && !verifier.verifyClient(&socket, dgram, from, fromPort)) {
                    out << "client not verified yet" << Qt::endl;
                    continue;
                }
                peerAddress = from;
                peerPort = fromPort;
                newDtls(QSslSocket::SslServerMode);
                dtls->setPeer(from, fromPort);
            }
            if (isServer && (from != peerAddress || fromPort != peerPort))
                continue;

            if (!dtls->isConnectionEncrypted()) {
                handshakeStep(dgram);
                continue;
            }
            const QByteArray plain = dtls->decryptDatagram(&socket, dgram);
            if (dtls->dtlsError() == QDtlsError::RemoteClosedConnectionError) {
                out << "peer closed the connection" << Qt::endl;
                /* the client succeeds only once it has read the reply */
                if (isServer)
                    exitCode = 0;
                app.exit(exitCode);
                return;
            }
            if (plain.isEmpty())
                continue;
            out << (isServer ? "server read " : "read ") << plain.size()
                << " bytes: " << plain.left(60).trimmed() << Qt::endl;
            if (isServer) {
                dtls->writeDatagramEncrypted(&socket, "echo:" + plain);
            } else {
                exitCode = 0;
                dtls->shutdown(&socket);
                QTimer::singleShot(100, &app, [&] { app.exit(exitCode); });
            }
        }
    });

    if (isServer) {
        if (!socket.bind(QHostAddress::LocalHost, p.value("port").toUShort()))
            qFatal("bind failed");
        out << "listening" << Qt::endl;
        app.exec();
        return exitCode;
    }

    const QString host = p.value("host");
    const QHostInfo info = QHostInfo::fromName(host);
    QHostAddress address;
    for (const QHostAddress &a : info.addresses()) {
        if (a.protocol() == QAbstractSocket::IPv4Protocol) {
            address = a;
            break;
        }
    }
    if (address.isNull())
        qFatal("cannot resolve %s", qPrintable(host));
    const quint16 port = p.value("port").toUShort();
    if (p.isSet("connected"))
        socket.connectToHost(address, port);
    else
        socket.bind();

    newDtls(QSslSocket::SslClientMode);
    dtls->setPeer(address, port, host);
    if (!dtls->doHandshake(&socket))
        qFatal("doHandshake: %s", qPrintable(dtls->dtlsErrorString()));
    app.exec();
    return exitCode;
}
