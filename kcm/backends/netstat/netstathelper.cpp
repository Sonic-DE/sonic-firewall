// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
// SPDX-FileCopyrightText: 2018 Alexis Lopes Zubeta <contact@azubieta.net>
// SPDX-FileCopyrightText: 2020 Tomaz Canabrava <tcanabrava@kde.org>

#include "netstathelper.h"

#include <KLocalizedString>

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>
#include <QStringList>
#include <QTimer>

#include <Sonic/Logging/Log>

void NetstatHelper::query()
{
    if (m_executableProcess) {
        // If we get queried again before the process finished, we'll forcefully terminate the process and start from scratch
        // without host name resolution to hopefully speed things up.
        stopProcess();
    }

    m_executableProcess = new QProcess(this);

    /* parameters passed to ss
     *  -r, --resolve       resolve host names
     *  -a, --all           display all sockets
     *  -p, --processes     show process using socket
     *  -u, --udp           display only UDP sockets
     *  -t, --tcp           display only TCP sockets
     */

#ifdef Q_OS_FREEBSD
    // sockstat never resolves names. FreeBSD before 15 has no --libxo there, so plain text is the fallback.
    const QStringList sockstatArgs{QStringLiteral("-46"), QStringLiteral("-s"), QStringLiteral("-q"), QStringLiteral("-P"), QStringLiteral("tcp,udp")};
    const QStringList netstatArgs = m_sockstatText ? sockstatArgs : QStringList{QStringLiteral("--libxo"), QStringLiteral("json")} + sockstatArgs;
    const QString executable = QStringLiteral("sockstat");
#else
    const QStringList netstatArgs(m_hasTimeoutError ? QStringList({"-tuap"}) : QStringList({"-tuapr"}));
    const QString executable = QStringLiteral("ss");
#endif

    connect(m_executableProcess, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this, &NetstatHelper::stepExecuteFinished);
    m_executableProcess->start(executable, netstatArgs, QIODevice::ReadOnly);

    sonicDebug() << "Running process";
}

void NetstatHelper::stopProcess()
{
    sonicDebug() << "Timing out!";
    m_hasTimeoutError = true;

    m_executableProcess->disconnect();
    m_executableProcess->kill();
    m_executableProcess->deleteLater();
    m_executableProcess = nullptr;
}

void NetstatHelper::stepExecuteFinished(int exitCode)
{
    m_hasError = false;

#ifdef Q_OS_FREEBSD
    if (exitCode != 0 && !m_sockstatText) {
        m_sockstatText = true;
        m_executableProcess->deleteLater();
        m_executableProcess = nullptr;
        query();
        return;
    }
#endif

    if (0 != exitCode) {
        m_hasError = true;
        m_errorString = m_executableProcess->readAllStandardError();
    } else {
#ifdef Q_OS_FREEBSD
        const QByteArray output = m_executableProcess->readAllStandardOutput();
        QList<QStringList> result = m_sockstatText ? parseSockstatText(output) : parseSockstatJson(output);
#else
        QList<QStringList> result = parseSSOutput(m_executableProcess->readAllStandardOutput());
#endif
        Q_EMIT queryFinished(result);
    }

    m_executableProcess->deleteLater();
    m_executableProcess = nullptr;
}

bool NetstatHelper::hasError() const
{
    return m_hasError;
}

QString NetstatHelper::errorString() const
{
    return m_errorString;
}

QList<QStringList> NetstatHelper::parseSSOutput(const QByteArray &netstatOutput)
{
    QString rawOutput = netstatOutput;
    QStringList outputLines = rawOutput.split(QStringLiteral("\n"));

    QList<QStringList> connections;

    // discard lines.
    while (outputLines.size()) {
        if (outputLines.first().indexOf(QLatin1String("Recv-Q"))) {
            outputLines.removeFirst();
            break;
        }
        outputLines.removeFirst();
    }

    // can't easily parse because of the spaces in Local and Peer AddressPort.
    QStringList headerLines = {
        QStringLiteral("Netid"),
        QStringLiteral("State"),
        QStringLiteral("Recv-Q"),
        QStringLiteral("Send-Q"),
        QStringLiteral("Local Address:Port"),
        QStringLiteral("Peer Address:Port"),
        QStringLiteral("Process"),
    };

    // Extract Information
    for (const auto &line : std::as_const(outputLines)) {
        QStringList values = line.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (values.isEmpty()) {
            continue;
        }

        // Some lines lack one or two values.
        while (values.size() < headerLines.size()) {
            values.append(QString());
        }

        QString appName;
        QString pid;
        if (values[6].size()) {
            values[6].remove(0, QStringLiteral("users:((").size());
            values[6].chop(QStringLiteral("))").size());

            QStringList substrings = values[6].split(',');
            if (substrings.count() < 2) {
                sonicWarning() << "Failed to parse line" << values[6];
                continue;
            }
            appName = substrings[0].remove(QStringLiteral("\""));
            pid = substrings[1].split('=')[1];
        }

        /* Insertion order needs to match the Model Columns:
            ProtocolRole = Qt::UserRole + 1,
            LocalAddressRole,
            ForeignAddressRole,
            StatusRole,
            PidRole,
            ProgramRole
        */
        QStringList connection{
            values[0], // NetId
            values[4], // Local Address
            values[5], // Peer Address,
            values[1], // State
            pid,
            appName,
        };

        connections.append(connection);
    }

    return connections;
}

namespace
{
// Rows in the form parseSSOutput gives: protocol, local, peer, ss's state name, pid, program.
QStringList sockstatRow(QString proto, const QString &local, const QString &foreign, const QString &state, const QString &pid, const QString &command)
{
    proto.remove(QLatin1Char('4')).remove(QLatin1Char('6'));
    QString status = state;
    if (proto == QLatin1String("udp") || state.isEmpty() || state == QLatin1String("??")) {
        status = QStringLiteral("UNCONN");
    } else if (state == QLatin1String("ESTABLISHED")) {
        status = QStringLiteral("ESTAB");
    }
    return {proto, local, foreign, status, pid, command};
}

QString sockstatAddress(const QJsonObject &endpoint)
{
    const QString address = endpoint.value(QStringLiteral("address")).toString();
    const int port = endpoint.value(QStringLiteral("port")).toInt();
    const QString host = address.contains(QLatin1Char(':')) ? QLatin1Char('[') + address + QLatin1Char(']') : address;
    return host + QLatin1Char(':') + (port == 0 ? QStringLiteral("*") : QString::number(port));
}
}

QList<QStringList> NetstatHelper::parseSockstatJson(const QByteArray &output)
{
    QList<QStringList> connections;
    const QJsonArray sockets = QJsonDocument::fromJson(output).object().value(QStringLiteral("sockstat")).toObject().value(QStringLiteral("socket")).toArray();
    for (const QJsonValue &value : sockets) {
        const QJsonObject socket = value.toObject();
        const QJsonValue pid = socket.value(QStringLiteral("pid"));
        connections.append(sockstatRow(socket.value(QStringLiteral("proto")).toString(),
                                       sockstatAddress(socket.value(QStringLiteral("local")).toObject()),
                                       sockstatAddress(socket.value(QStringLiteral("foreign")).toObject()),
                                       socket.value(QStringLiteral("conn-state")).toString(),
                                       pid.isDouble() ? QString::number(pid.toInteger()) : QString(),
                                       socket.value(QStringLiteral("command")).toString()));
    }
    return connections;
}

QList<QStringList> NetstatHelper::parseSockstatText(const QByteArray &output)
{
    // USER COMMAND PID FD PROTO LOCAL FOREIGN [STATE]; COMMAND is cut to 10 characters.
    QList<QStringList> connections;
    const QStringList lines = QString::fromLocal8Bit(output).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        const QStringList values = line.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (values.size() < 7 || values.at(0) == QLatin1String("USER")) {
            continue;
        }
        connections.append(sockstatRow(values.at(4), values.at(5), values.at(6), values.value(7), values.at(2) == QLatin1String("?") ? QString() : values.at(2), values.at(1)));
    }
    return connections;
}

QString NetstatHelper::extractAndStrip(const QString &src, int index, int size)
{
    QString str = src.mid(index, size);
    str.remove(QLatin1String(" "));
    return str;
}

#include "moc_netstathelper.cpp"
