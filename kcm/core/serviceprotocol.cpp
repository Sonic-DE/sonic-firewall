// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Joseph Crowell <joseph.w.crowell@gmail.com>

#include "serviceprotocol.h"
#include "initsystem.h"

#include <QDataStream>
#include <QIODevice>

#include <KLocalizedString>

namespace ServiceProtocol
{
namespace
{
// KAuth::ActionReply::AuthorizationDeniedError, which main.qml ignores.
constexpr qint32 authorizationDenied = 4;
}

QString socketPath()
{
#ifdef Q_OS_FREEBSD
    // FreeBSD has no /run.
    return QStringLiteral("/var/run/sonic-firewall/service.sock");
#else
    return QStringLiteral("/run/sonic-firewall/service.sock");
#endif
}

QString actionId(const Call &call)
{
    if (std::holds_alternative<RulesRequest>(call)) {
        return QStringLiteral("org.sonicde.firewall.servicehelper.modify");
    }
    if (std::holds_alternative<LogsRequest>(call)) {
        return QStringLiteral("org.sonicde.firewall.servicehelper.viewlog");
    }
    return QStringLiteral("org.sonicde.firewall.servicehelper.manage");
}

std::optional<Reply> authorizationReply(bool authorized, bool challenge)
{
    if (authorized) {
        return std::nullopt;
    }
    if (challenge) {
        return Reply{InitSystem::NoAuthenticationAgent, i18n("No authentication agent is running, so you couldn't be asked for your password")};
    }
    return Reply{authorizationDenied, i18n("Not authorized to manage the firewall service")};
}

QByteArray encode(const Request &request)
{
    QByteArray payload;
    QDataStream stream(&payload, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_6_0);
    stream << request.service << request.enable << request.serviceOnly;
    return payload;
}

QByteArray encode(const RulesRequest &request)
{
    QByteArray payload;
    QDataStream stream(&payload, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_6_0);
    stream << request.backend << request.state;
    return payload;
}

QByteArray encode(const LogsRequest &request)
{
    QByteArray payload;
    QDataStream stream(&payload, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_6_0);
    stream << request.backend << request.lastLine;
    return payload;
}

QByteArray encode(const Reply &reply)
{
    QByteArray payload;
    QDataStream stream(&payload, QIODevice::WriteOnly);
    stream.setVersion(QDataStream::Qt_6_0);
    stream << reply.code << reply.message << reply.lines;
    return payload;
}

std::optional<Request> decodeRequest(const QByteArray &payload)
{
    QDataStream stream(payload);
    stream.setVersion(QDataStream::Qt_6_0);
    Request request;
    stream >> request.service >> request.enable >> request.serviceOnly;
    if (stream.status() != QDataStream::Ok || !stream.atEnd()) {
        return std::nullopt;
    }
    return request;
}

std::optional<RulesRequest> decodeRulesRequest(const QByteArray &payload)
{
    QDataStream stream(payload);
    stream.setVersion(QDataStream::Qt_6_0);
    RulesRequest request;
    stream >> request.backend >> request.state;
    if (stream.status() != QDataStream::Ok || !stream.atEnd()) {
        return std::nullopt;
    }
    return request;
}

std::optional<LogsRequest> decodeLogsRequest(const QByteArray &payload)
{
    QDataStream stream(payload);
    stream.setVersion(QDataStream::Qt_6_0);
    LogsRequest request;
    stream >> request.backend >> request.lastLine;
    if (stream.status() != QDataStream::Ok || !stream.atEnd()) {
        return std::nullopt;
    }
    return request;
}

std::optional<Reply> decodeReply(const QByteArray &payload)
{
    QDataStream stream(payload);
    stream.setVersion(QDataStream::Qt_6_0);
    Reply reply;
    stream >> reply.code >> reply.message >> reply.lines;
    if (stream.status() != QDataStream::Ok || !stream.atEnd()) {
        return std::nullopt;
    }
    return reply;
}
}
