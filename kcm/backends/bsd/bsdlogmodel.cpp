// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#include "bsdlogmodel.h"

#include <QRegularExpression>

namespace
{
// "1.2.3.4:22" or "[2001:db8::1]:22" (ipfw); the port is empty when there is none.
std::pair<QString, QString> ipfwEndpoint(const QString &text)
{
    if (text.startsWith(u'[')) {
        const qsizetype close = text.indexOf(u']');
        if (close > 0) {
            return {text.mid(1, close - 1), text.mid(close + 2)};
        }
    }
    const qsizetype colon = text.lastIndexOf(u':');
    if (colon > 0 && text.count(u':') == 1) {
        return {text.left(colon), text.mid(colon + 1)};
    }
    return {text, QString()};
}

// "1.2.3.4.22" or "2001:db8::1.22" (tcpdump); the last dot separates a port, if numbers follow it.
std::pair<QString, QString> tcpdumpEndpoint(QString text, bool hasPort)
{
    if (text.endsWith(u':')) {
        text.chop(1);
    }
    if (!hasPort) {
        return {text, QString()};
    }
    const qsizetype dot = text.lastIndexOf(u'.');
    return dot > 0 ? std::make_pair(text.left(dot), text.mid(dot + 1)) : std::make_pair(text, QString());
}
}

BsdLogModel::BsdLogModel(BsdFirewall::Kind kind, QObject *parent)
    : LogListModel(parent)
    , m_kind(kind)
{
}

std::optional<LogData> BsdLogModel::parseIpfw(const QString &line)
{
    // Nov 20 10:00:00 host kernel: ipfw: 60000 Deny TCP 192.168.122.1:5555 192.168.122.231:22 in via vtnet0
    const QStringList tokens = line.split(u' ', Qt::SkipEmptyParts);
    const qsizetype marker = tokens.indexOf(QStringLiteral("ipfw:"));
    if (marker < 0 || tokens.size() < marker + 6) {
        return std::nullopt;
    }
    LogData data;
    static const QRegularExpression rfc3339(QStringLiteral("^(\\d{4}-\\d{2}-\\d{2})T(\\d{2}:\\d{2}:\\d{2})"));
    const QRegularExpressionMatch match = rfc3339.match(tokens.first());
    if (match.hasMatch()) {
        data.date = match.captured(1);
        data.time = match.captured(2);
    } else if (marker >= 3) {
        data.date = tokens.at(0) + u' ' + tokens.at(1);
        data.time = tokens.at(2);
    }
    qsizetype i = marker + 2; // after the rule number
    data.action = tokens.at(i++);
    if (data.action == QLatin1String("Unreach") || data.action == QLatin1String("Unreach6")) {
        ++i; // the code
    }
    if (i + 2 >= tokens.size()) {
        return std::nullopt;
    }
    data.protocol = tokens.at(i++).section(u':', 0, 0);
    std::tie(data.sourceAddress, data.sourcePort) = ipfwEndpoint(tokens.at(i++));
    std::tie(data.destinationAddress, data.destinationPort) = ipfwEndpoint(tokens.at(i++));
    const qsizetype via = tokens.indexOf(QStringLiteral("via"), i);
    if (via >= 0 && via + 1 < tokens.size()) {
        data.interface = tokens.at(via + 1);
    }
    return data;
}

std::optional<LogData> BsdLogModel::parsePf(const QString &line)
{
    // 2026-11-20 10:00:00.123456 rule 3.sonicde.5/0(match): block in on vtnet0: 192.168.122.1.5555 > 192.168.122.231.22: Flags [S], ...
    const QStringList tokens = line.split(u' ', Qt::SkipEmptyParts);
    qsizetype match = -1;
    for (qsizetype i = 0; i < tokens.size(); ++i) {
        if (tokens.at(i).endsWith(QLatin1String("(match):"))) {
            match = i;
            break;
        }
    }
    if (match < 2 || tokens.size() < match + 8) {
        return std::nullopt;
    }
    LogData data;
    data.date = tokens.at(0);
    data.time = tokens.at(1).section(u'.', 0, 0);
    data.action = tokens.at(match + 1);
    data.interface = tokens.at(match + 4);
    data.interface.chop(data.interface.endsWith(u':') ? 1 : 0);
    const qsizetype arrow = tokens.indexOf(QStringLiteral(">"), match + 5);
    if (arrow < 1 || arrow + 1 >= tokens.size()) {
        return std::nullopt;
    }
    const QString after = arrow + 2 < tokens.size() ? tokens.at(arrow + 2) : QString();
    if (after == QLatin1String("Flags") || after == QLatin1String("tcp")) {
        data.protocol = QStringLiteral("TCP");
    } else if (after.startsWith(QLatin1String("UDP"), Qt::CaseInsensitive)) {
        data.protocol = QStringLiteral("UDP");
    } else {
        data.protocol = after.section(u',', 0, 0);
    }
    const bool hasPort = data.protocol == QLatin1String("TCP") || data.protocol == QLatin1String("UDP");
    std::tie(data.sourceAddress, data.sourcePort) = tcpdumpEndpoint(tokens.at(arrow - 1), hasPort);
    std::tie(data.destinationAddress, data.destinationPort) = tcpdumpEndpoint(tokens.at(arrow + 1), hasPort);
    return data;
}

void BsdLogModel::addRawLogs(const QStringList &rawLogsList)
{
    QList<LogData> newLogs;
    newLogs.reserve(rawLogsList.size());
    for (const QString &line : rawLogsList) {
        const std::optional<LogData> data = m_kind == BsdFirewall::Kind::Ipfw ? parseIpfw(line) : parsePf(line);
        if (data) {
            newLogs.append(*data);
        }
    }
    appendLogData(newLogs);
}

#include "moc_bsdlogmodel.cpp"
