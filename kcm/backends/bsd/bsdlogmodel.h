// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#pragma once

#include "bsdfirewall.h"

#include <loglistmodel.h>

#include <optional>

// Log lines of the FreeBSD firewalls: ipfw's from /var/log/security, pf's as tcpdump prints /var/log/pflog.
class BsdLogModel : public LogListModel
{
    Q_OBJECT
public:
    BsdLogModel(BsdFirewall::Kind kind, QObject *parent = nullptr);
    void addRawLogs(const QStringList &rawLogsList) override;

    // One line, or nullopt for lines that aren't firewall entries.
    static std::optional<LogData> parseIpfw(const QString &line);
    static std::optional<LogData> parsePf(const QString &line);

private:
    const BsdFirewall::Kind m_kind;
};
