// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Joseph Crowell <joseph.w.crowell@gmail.com>

#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <optional>
#include <variant>

// The wire format between the KCM and sonic-firewall-service: one request frame, one Result frame back.
namespace ServiceProtocol
{
constexpr quint16 version = 2;
// Rules and log lines need room; a request is still checked field by field.
constexpr qint64 maxPayload = 1024 * 1024;
enum Message : quint32 { Manage = 1, Result = 2, Rules = 3, Logs = 4 };
struct Request {
    QString service;
    bool enable = false;
    bool serviceOnly = false;
};
// The FreeBSD firewalls: SonicDE's rules for backend ("ipfw" or "pf") as BsdFirewall JSON, to apply.
struct RulesRequest {
    QString backend;
    QByteArray state;
};
// The FreeBSD firewalls' log lines after lastLine.
struct LogsRequest {
    QString backend;
    QString lastLine;
};
using Call = std::variant<Request, RulesRequest, LogsRequest>;
struct Reply {
    Reply() = default;
    Reply(qint32 code, QString message, QStringList lines = {})
        : code(code)
        , message(std::move(message))
        , lines(std::move(lines))
    {
    }
    qint32 code = 0; // 0 ok, InitSystem::Status, or 4 = authorization denied
    QString message;
    QStringList lines; // LogsRequest only
};
// AuthorizationUnavailable (-105) means polkit was never asked, so no prompt was shown; the KCM then uses KAuth.
QString socketPath(); // "/run/sonic-firewall/service.sock"; /var/run on FreeBSD
// The polkit action each call needs.
QString actionId(const Call &call);
// Maps polkit's (is authorized, is challenge) to what the daemon does: nullopt = authorised, go ahead;
// otherwise the Reply to send. Not authorised + challenge -> InitSystem::NoAuthenticationAgent (shown by the
// KCM); not authorised, no challenge -> 4 (denied or cancelled, which the KCM ignores).
std::optional<Reply> authorizationReply(bool authorized, bool challenge);
QByteArray encode(const Request &request);
QByteArray encode(const RulesRequest &request);
QByteArray encode(const LogsRequest &request);
QByteArray encode(const Reply &reply);
std::optional<Request> decodeRequest(const QByteArray &payload);
std::optional<RulesRequest> decodeRulesRequest(const QByteArray &payload);
std::optional<LogsRequest> decodeLogsRequest(const QByteArray &payload);
std::optional<Reply> decodeReply(const QByteArray &payload);
}
