// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#include "servicerequestjob.h"
#include "initsystem.h"

#include <KLocalizedString>
#include <QTimer>

#include <Sonic/Ipc/Client>
#include <Sonic/Ipc/Connection>
#include <Sonic/Logging/Log>

namespace
{
// As ServiceJob: a polkit prompt of up to 300 s plus the commands.
constexpr int replyTimeoutMs = 600000;
}

ServiceRequestJob::ServiceRequestJob(ServiceProtocol::Message type, const QByteArray &payload, QObject *parent)
    : KJob(parent)
    , m_type(type)
    , m_payload(payload)
{
}

ServiceRequestJob::~ServiceRequestJob() = default;

void ServiceRequestJob::start()
{
    QTimer::singleShot(0, this, &ServiceRequestJob::doStart);
}

QStringList ServiceRequestJob::lines() const
{
    return m_lines;
}

void ServiceRequestJob::doStart()
{
    m_client = new Sonic::Ipc::Client(ServiceProtocol::version, ServiceProtocol::maxPayload, this);
    m_replyTimer = new QTimer(this);
    m_replyTimer->setSingleShot(true);
    m_replyTimer->setInterval(replyTimeoutMs);
    connect(m_replyTimer, &QTimer::timeout, this, [this] {
        finish(KJob::UserDefinedError, i18n("The firewall service did not answer in time"));
    });

    // connectToServer() can emit synchronously, so everything is connected first.
    connect(m_client, &Sonic::Ipc::Client::connected, this, [this](Sonic::Ipc::Connection *connection) {
        m_connection = connection;
        connect(connection, &Sonic::Ipc::Connection::frameReceived, this, [this](quint32 type, const QByteArray &payload) {
            if (type != ServiceProtocol::Result) {
                return;
            }
            const std::optional<ServiceProtocol::Reply> reply = ServiceProtocol::decodeReply(payload);
            if (!reply) {
                finish(KJob::UserDefinedError, i18n("The firewall service sent an invalid reply"));
                return;
            }
            m_lines = reply->lines;
            finish(reply->code, reply->message);
        });
        connect(connection, &Sonic::Ipc::Connection::disconnected, this, [this] {
            finish(KJob::UserDefinedError, i18n("The firewall service closed the connection"));
        });
        connection->send(m_type, m_payload);
        m_replyTimer->start();
    });
    connect(m_client, &Sonic::Ipc::Client::connectionFailed, this, [this](const QString &reason) {
        sonicWarning() << "cannot reach the firewall service:" << reason;
        finish(KJob::UserDefinedError,
               i18n("The firewall service isn't running. As root, turn it on with \"sysrc sonic_firewall_service_enable=YES\" and start it with "
                    "\"service sonic_firewall_service start\"."));
    });
    connect(m_client, &Sonic::Ipc::Client::versionRejected, this, [this](quint16 version) {
        finish(KJob::UserDefinedError, i18n("The firewall service is a different version (%1); restart it after updating", version));
    });
    m_client->connectToServer(ServiceProtocol::socketPath());
}

void ServiceRequestJob::finish(int code, const QString &text)
{
    if (m_finished) {
        return;
    }
    m_finished = true;
    if (m_replyTimer) {
        m_replyTimer->stop();
    }
    if (code != 0) {
        setError(code);
        setErrorText(text);
        sonicWarning() << "firewall service request" << m_type << "failed:" << code << text;
    }
    emitResult();
}

#include "moc_servicerequestjob.cpp"
