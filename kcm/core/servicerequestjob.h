// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#pragma once

#include "serviceprotocol.h"

#include <KJob>
#include <QPointer>
#include <QStringList>

#include <kcm_firewall_core_export.h>

class QTimer;
namespace Sonic::Ipc
{
class Client;
class Connection;
}

// Sends one Rules or Logs request to sonic-firewall-service and finishes with its reply. Unlike ServiceJob it has
// no KAuth fallback: these requests exist only in the daemon.
class KCM_FIREWALL_CORE_EXPORT ServiceRequestJob : public KJob
{
    Q_OBJECT
public:
    ServiceRequestJob(ServiceProtocol::Message type, const QByteArray &payload, QObject *parent = nullptr);
    ~ServiceRequestJob() override;

    void start() override;
    QStringList lines() const; // a Logs request's lines, once finished

private:
    void doStart();
    void finish(int code, const QString &text);
    const ServiceProtocol::Message m_type;
    const QByteArray m_payload;
    Sonic::Ipc::Client *m_client = nullptr; // child of this
    QPointer<Sonic::Ipc::Connection> m_connection; // owned by m_client
    QTimer *m_replyTimer = nullptr; // child of this
    QStringList m_lines;
    bool m_finished = false;
};
