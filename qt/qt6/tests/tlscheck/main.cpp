/* main.cpp (tlscheck)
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

/* Small TLS client/server on QSslSocket for checking the wolfSSL backend
 * against OpenSSL's s_server/s_client (../tls-interop.sh). */

#include <QtCore/QCommandLineParser>
#include <QtCore/QCoreApplication>
#include <QtCore/QFile>
#include <QtCore/QTimer>
#include <QtNetwork/QSslCipher>
#include <QtNetwork/QSslConfiguration>
#include <QtNetwork/QSslEllipticCurve>
#include <QtNetwork/QSslKey>
#include <QtNetwork/QSslPreSharedKeyAuthenticator>
#include <QtNetwork/QSslServer>
#include <QtNetwork/QSslSocket>

#include <cstdio>

static QTextStream out(stdout);

static void report(QSslSocket *socket)
{
    const QSslConfiguration c = socket->sslConfiguration();
    out << "encrypted: protocol="
        << (socket->sessionProtocol() == QSsl::TlsV1_3       ? "TLSv1.3"
                : socket->sessionProtocol() == QSsl::TlsV1_2 ? "TLSv1.2"
                                                             : "unknown")
        << " cipher=" << socket->sessionCipher().name() << " ("
        << socket->sessionCipher().encryptionMethod() << ")"
        << " alpn=" << c.nextNegotiatedProtocol()
        << " alpnStatus=" << int(c.nextProtocolNegotiationStatus()) << Qt::endl;
    const QSslCertificate peer = socket->peerCertificate();
    out << "peer: "
        << (peer.isNull() ? QStringLiteral("(none)")
                          : peer.subjectDisplayName())
        << " chain=" << socket->peerCertificateChain().size() << Qt::endl;
}

static QSslConfiguration configure(const QCommandLineParser &p)
{
    QSslConfiguration c = QSslConfiguration::defaultConfiguration();
    if (p.isSet("tls12"))
        c.setProtocol(QSsl::TlsV1_2);
    else if (p.isSet("tls13"))
        c.setProtocol(QSsl::TlsV1_3);
    if (p.isSet("ca"))
        c.setCaCertificates(QSslCertificate::fromPath(p.value("ca")));
    if (p.isSet("pkcs12")) {
        QFile f(p.value("pkcs12"));
        if (!f.open(QIODevice::ReadOnly))
            qFatal("cannot open PKCS#12 file");
        QSslKey key;
        QSslCertificate cert;
        QList<QSslCertificate> cas;
        if (!QSslCertificate::importPkcs12(&f, &key, &cert, &cas,
                                           p.value("key-pass").toUtf8()))
            qFatal("cannot import PKCS#12 file");
        c.setLocalCertificateChain(QList<QSslCertificate> { cert } + cas);
        c.setPrivateKey(key);
    } else if (p.isSet("cert")) {
        c.setLocalCertificateChain(QSslCertificate::fromPath(p.value("cert")));
        QFile f(p.value("key"));
        if (!f.open(QIODevice::ReadOnly))
            qFatal("cannot open key");
        const QByteArray pem = f.readAll();
        const QByteArray pass = p.value("key-pass").toUtf8();
        QSslKey key(pem, QSsl::Rsa, QSsl::Pem, QSsl::PrivateKey, pass);
        if (key.isNull())
            key = QSslKey(pem, QSsl::Ec, QSsl::Pem, QSsl::PrivateKey, pass);
        if (key.isNull())
            qFatal("cannot parse key");
        c.setPrivateKey(key);
    }
    if (p.isSet("curves")) {
        QList<QSslEllipticCurve> curves;
        for (const QString &name : p.value("curves").split(u',')) {
            const QSslEllipticCurve curve
                = QSslEllipticCurve::fromShortName(name);
            if (!curve.isValid())
                qFatal("unknown curve %s", qPrintable(name));
            curves << curve;
        }
        c.setEllipticCurves(curves);
    }
    if (p.isSet("alpn"))
        c.setAllowedNextProtocols(p.value("alpn").toLatin1().split(','));
    if (p.isSet("verify-none"))
        c.setPeerVerifyMode(QSslSocket::VerifyNone);
    if (p.isSet("session")) {
        /* Session persistence is off by default. */
        c.setSslOption(QSsl::SslOptionDisableSessionPersistence, false);
        QFile f(p.value("session"));
        if (f.open(QIODevice::ReadOnly))
            c.setSessionTicket(f.readAll());
    }
    return c;
}

static void setupPsk(QSslSocket *socket, const QCommandLineParser &p)
{
    if (!p.isSet("psk"))
        return;
    const QStringList parts = p.value("psk").split(':');
    QObject::connect(socket, &QSslSocket::preSharedKeyAuthenticationRequired,
                     socket, [parts](QSslPreSharedKeyAuthenticator *a) {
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
        { "tls12", "TLS 1.2 only." },
        { "tls13", "TLS 1.3 only." },
        { "ca", "CA certificates (PEM).", "file" },
        { "cert", "Local certificate chain (PEM).", "file" },
        { "key", "Private key (PEM).", "file" },
        { "key-pass", "Pass phrase of the private key or the PKCS#12 file.",
          "pass" },
        { "pkcs12", "Local certificate, chain and key from a PKCS#12 file.",
          "file" },
        { "curves", "Comma-separated elliptic curves (short names).", "list" },
        { "alpn", "Comma-separated ALPN protocols.", "list" },
        { "psk", "PSK as identity:hexkey.", "psk" },
        { "verify-none", "Do not verify the peer." },
        { "ignore-errors", "Ignore certificate errors." },
        { "send", "Data to send after the handshake.", "text",
          "GET / HTTP/1.0\r\n\r\n" },
        { "session",
          "Session ticket file: loaded if present, saved when received.",
          "file" },
        { "size",
          "Send this many extra bytes (client) to test large transfers.",
          "bytes", "0" },
        { "readbuf", "Client: setReadBufferSize(<bytes>) and read slowly.",
          "bytes" },
        { "expect", "Client: wait until this many bytes are received.", "bytes",
          "5" },
    });
    p.process(app);

    if (!QSslSocket::setActiveBackend(QStringLiteral("wolfssl")))
        qFatal("wolfssl backend not available: %s",
               qPrintable(QSslSocket::availableBackends().join(u',')));
    out << "backend: " << QSslSocket::activeBackend() << " "
        << QSslSocket::sslLibraryVersionString() << Qt::endl;

    int exitCode = 1;
    QTimer::singleShot(15000, &app, [&] {
        out << "timeout" << Qt::endl;
        app.exit(2);
    });

    const QSslConfiguration config = configure(p);

    if (p.isSet("server")) {
        auto *server = new QSslServer(&app);
        server->setSslConfiguration(config);
        QObject::connect(server, &QSslServer::errorOccurred, &app,
                         [&](QSslSocket *, QAbstractSocket::SocketError e) {
                             out << "server error " << e << Qt::endl;
                             app.exit(1);
                         });
        QObject::connect(
            server, &QSslServer::preSharedKeyAuthenticationRequired, &app,
            [&](QSslSocket *, QSslPreSharedKeyAuthenticator *a) {
                const QStringList parts = p.value("psk").split(':');
                out << "psk requested: identity=" << a->identity() << Qt::endl;
                if (a->identity() == parts.value(0).toLatin1())
                    a->setPreSharedKey(
                        QByteArray::fromHex(parts.value(1).toLatin1()));
            });
        QObject::connect(
            server, &QSslServer::pendingConnectionAvailable, &app, [&] {
                auto *socket = static_cast<QSslSocket *>(
                    server->nextPendingConnection());
                report(socket);
                QObject::connect(socket, &QSslSocket::readyRead, socket,
                                 [socket] {
                                     const QByteArray data = socket->readAll();
                                     out << "server read " << data.size()
                                         << " bytes" << Qt::endl;
                                     socket->write("echo:" + data);
                                 });
                QObject::connect(socket, &QSslSocket::disconnected, &app, [&] {
                    out << "client disconnected" << Qt::endl;
                    exitCode = 0;
                    app.exit(0);
                });
            });
        if (!server->listen(QHostAddress::LocalHost,
                            p.value("port").toUShort()))
            qFatal("listen failed");
        out << "listening" << Qt::endl;
        app.exec();
        return exitCode;
    }

    auto *socket = new QSslSocket(&app);
    socket->setSslConfiguration(config);
    setupPsk(socket, p);
    qint64 received = 0;
    QObject::connect(socket, &QSslSocket::sslErrors, socket,
                     [&](const QList<QSslError> &errors) {
                         for (const auto &e : errors)
                             out << "sslError: " << e.errorString() << Qt::endl;
                         if (p.isSet("ignore-errors"))
                             socket->ignoreSslErrors();
                     });
    QObject::connect(socket, &QSslSocket::encrypted, socket, [&] {
        report(socket);
        QByteArray data = p.value("send").toUtf8().replace("\\n", "\n");
        data += QByteArray(p.value("size").toLongLong(), 'x');
        socket->write(data);
    });
    QObject::connect(
        socket, &QSslSocket::newSessionTicketReceived, socket, [&] {
            out << "new session ticket, "
                << socket->sslConfiguration().sessionTicket().size()
                << " bytes, lifetime hint "
                << socket->sslConfiguration().sessionTicketLifeTimeHint()
                << Qt::endl;
            if (p.isSet("session")) {
                QFile f(p.value("session"));
                if (f.open(QIODevice::WriteOnly))
                    f.write(socket->sslConfiguration().sessionTicket());
            }
        });
    const bool slowReader = p.isSet("readbuf");
    if (slowReader) {
        socket->setReadBufferSize(p.value("readbuf").toLongLong());
        /* Drain a little at a time, so that the read buffer limit kicks in. */
        auto *timer = new QTimer(socket);
        QObject::connect(timer, &QTimer::timeout, socket, [socket] {
            if (socket->bytesAvailable())
                emit socket->readyRead();
        });
        timer->start(5);
    }
    QObject::connect(socket, &QSslSocket::readyRead, socket, [&] {
        const QByteArray data
            = slowReader ? socket->read(1024) : socket->readAll();
        received += data.size();
        /* openssl s_server -www reports whether the session was resumed. */
        if (data.contains("Reused, "))
            out << "server says: session reused" << Qt::endl;
        else if (data.contains("New, "))
            out << "server says: new session" << Qt::endl;
        if (!slowReader) {
            out << "read " << data.size() << " bytes: "
                << data.left(60).replace('\n', ' ').replace('\r', ' ')
                << Qt::endl;
        }
        if (received >= p.value("expect").toLongLong() && exitCode != 0) {
            exitCode = 0;
            /* Give a TLS 1.3 server time to send its tickets, then close. */
            QTimer::singleShot(300, socket,
                               [socket] { socket->disconnectFromHost(); });
        }
    });
    QObject::connect(socket, &QSslSocket::errorOccurred, socket,
                     [&](QAbstractSocket::SocketError e) {
                         out << "socket error " << e << ": "
                             << socket->errorString() << Qt::endl;
                     });
    QObject::connect(socket, &QSslSocket::disconnected, &app, [&] {
        out << "disconnected, received " << received << " bytes" << Qt::endl;
        /* TLS 1.2 sessions are stored when the handshake completes, without
         * newSessionTicketReceived(). */
        if (p.isSet("session")
            && !socket->sslConfiguration().sessionTicket().isEmpty()) {
            QFile f(p.value("session"));
            if (f.open(QIODevice::WriteOnly))
                f.write(socket->sslConfiguration().sessionTicket());
        }
        app.exit(exitCode);
    });
    QTimer::singleShot(14900, socket, [&] {
        out << "received so far " << received << ", buffered "
            << socket->bytesAvailable() << Qt::endl;
    });
    socket->connectToHostEncrypted(p.value("host"), p.value("port").toUShort());
    app.exec();
    return exitCode;
}
