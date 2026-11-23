// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#include "bsdfirewallclient.h"
#include "bsdlogmodel.h"

#include <rule.h>
#include <rulelistmodel.h>
#include <servicerequestjob.h>
#include <types.h>

#include <KLocalizedString>

#include <QFile>
#include <QSysInfo>

#include <Sonic/Logging/Log>

namespace
{
// "1.2.3.4:22", "[::1]:631", "*:22" or "*:*" as sockstat rows give them; "*" becomes empty.
std::pair<QString, QString> endpoint(const QString &text)
{
    QString address;
    QString port;
    if (text.startsWith(u'[')) {
        const qsizetype close = text.indexOf(u']');
        address = text.mid(1, close - 1);
        port = text.mid(close + 2);
    } else {
        const qsizetype colon = text.lastIndexOf(u':');
        address = colon < 0 ? text : text.left(colon);
        port = colon < 0 ? QString() : text.mid(colon + 1);
    }
    const auto clean = [](const QString &value) {
        return value == QLatin1String("*") || value == QLatin1String("0.0.0.0") || value == QLatin1String("::") ? QString() : value;
    };
    return {clean(address), clean(port)};
}

int protocolIndex(const QString &protocol)
{
    if (protocol.compare(QLatin1String("tcp"), Qt::CaseInsensitive) == 0) {
        return 1;
    }
    if (protocol.compare(QLatin1String("udp"), Qt::CaseInsensitive) == 0) {
        return 2;
    }
    return 0;
}
}

BsdFirewallClient::BsdFirewallClient(BsdFirewall::Kind kind, QObject *parent, const QVariantList &args)
    : IFirewallClientBackend(parent, args)
    , m_kind(kind)
    , m_rulesModel(new RuleListModel(this))
    , m_logsAutoRefresh(true)
{
    queryExecutable(kind == BsdFirewall::Kind::Ipfw ? QStringLiteral("ipfw") : QStringLiteral("pfctl"));
    refreshProfiles();
}

QString BsdFirewallClient::name() const
{
    return BsdFirewall::kindName(m_kind);
}

void BsdFirewallClient::refresh()
{
    queryStatus(FirewallClient::DefaultDataBehavior::ReadDefaults, FirewallClient::ProfilesBehavior::ListenProfiles);
}

RuleListModel *BsdFirewallClient::rules() const
{
    return m_rulesModel;
}

bool BsdFirewallClient::isTcpAndUdp(int protocolIdx)
{
    return protocolIdx == 0;
}

Rule *BsdFirewallClient::ruleAt(int index)
{
    const QList<Rule *> rules = m_profile.rules();
    return index >= 0 && index < rules.size() ? rules.at(index) : nullptr;
}

QList<BsdFirewall::RuleData> BsdFirewallClient::toRuleData(const Rule *rule)
{
    BsdFirewall::RuleData base;
    base.policy = Types::toString(rule->action());
    base.incoming = rule->incoming();
    base.protocol = rule->protocol() == 1 ? QStringLiteral("tcp") : rule->protocol() == 2 ? QStringLiteral("udp") : QString();
    base.sourceAddress = rule->sourceAddress();
    base.sourcePort = rule->sourcePort();
    base.destinationAddress = rule->destinationAddress();
    base.destinationPort = rule->destinationPort();
    base.interface = !rule->interfaceStr().isEmpty() ? rule->interfaceStr() : rule->incoming() ? rule->interfaceIn() : rule->interfaceOut();
    base.logging = Types::toString(rule->logging());

    if (rule->sourceApplication().isEmpty()) {
        return {base};
    }
    // An application's ports, such as "135,139,445/tcp 137,138/udp", are the ports connections go to.
    QList<BsdFirewall::RuleData> result;
    const QStringList parts = profileByName(rule->sourceApplication()).ports.split(u' ', Qt::SkipEmptyParts);
    for (const QString &part : parts) {
        BsdFirewall::RuleData data = base;
        const qsizetype slash = part.indexOf(u'/');
        data.sourcePort.clear();
        data.protocol = slash < 0 ? QString() : part.mid(slash + 1);
        data.destinationPort = slash < 0 ? part : part.left(slash);
        result.append(data);
    }
    return result;
}

KJob *BsdFirewallClient::send(const BsdFirewall::State &state)
{
    auto *job = new ServiceRequestJob(ServiceProtocol::Rules, ServiceProtocol::encode(ServiceProtocol::RulesRequest{name(), BsdFirewall::toJson(state)}), this);
    connect(job, &KJob::result, this, [this, job] {
        if (job->error() == KJob::NoError) {
            refresh();
        }
    });
    job->start();
    return job;
}

KJob *BsdFirewallClient::addRule(Rule *rule)
{
    if (!rule) {
        return nullptr;
    }
    BsdFirewall::State state = m_state;
    const QList<BsdFirewall::RuleData> added = toRuleData(rule);
    const qsizetype at = rule->position() > 0 ? std::min<qsizetype>(rule->position() - 1, state.rules.size()) : state.rules.size();
    for (qsizetype i = 0; i < added.size(); ++i) {
        state.rules.insert(at + i, added.at(i));
    }
    return send(state);
}

KJob *BsdFirewallClient::removeRule(int index)
{
    if (index < 0 || index >= m_state.rules.size()) {
        sonicWarning() << "invalid rule index" << index;
        return nullptr;
    }
    BsdFirewall::State state = m_state;
    state.rules.removeAt(index);
    return send(state);
}

KJob *BsdFirewallClient::updateRule(Rule *rule)
{
    const qsizetype index = m_profile.rules().indexOf(rule);
    if (!rule || index < 0 || index >= m_state.rules.size()) {
        return nullptr;
    }
    BsdFirewall::State state = m_state;
    state.rules.removeAt(index);
    const QList<BsdFirewall::RuleData> updated = toRuleData(rule);
    for (qsizetype i = 0; i < updated.size(); ++i) {
        state.rules.insert(index + i, updated.at(i));
    }
    return send(state);
}

KJob *BsdFirewallClient::moveRule(int from, int to)
{
    if (from < 0 || from >= m_state.rules.size() || to < 0 || to >= m_state.rules.size()) {
        sonicWarning() << "invalid rule move" << from << to;
        return nullptr;
    }
    BsdFirewall::State state = m_state;
    state.rules.move(from, to);
    return send(state);
}

KJob *BsdFirewallClient::setEnabled(bool value)
{
    if (enabled() == value) {
        return nullptr;
    }
    BsdFirewall::State state = m_state;
    state.enabled = value;
    return send(state);
}

KJob *BsdFirewallClient::queryStatus(FirewallClient::DefaultDataBehavior defaultsBehavior, FirewallClient::ProfilesBehavior profilesBehavior)
{
    Q_UNUSED(defaultsBehavior)
    Q_UNUSED(profilesBehavior)

    BsdFirewall::State state;
    QFile file(BsdFirewall::statePath());
    std::optional<BsdFirewall::State> stored;
    if (file.open(QIODevice::ReadOnly)) {
        stored = BsdFirewall::fromJson(file.readAll());
        if (!stored) {
            sonicWarning() << "cannot read" << file.fileName();
        }
    }

    bool active = false;
    if (m_kind == BsdFirewall::Kind::Ipfw) {
        const bool running = BsdFirewall::rcEnabled(QStringLiteral("firewall_enable"));
        const bool ours = BsdFirewall::rcValue(QStringLiteral("firewall_script")) == BsdFirewall::ipfwScriptPath();
        if (stored) {
            state = *stored;
        } else if (BsdFirewall::rcValue(QStringLiteral("firewall_type")).compare(QLatin1String("workstation"), Qt::CaseInsensitive) == 0) {
            // Turning the firewall on here takes over from the workstation setup, keeping its open ports.
            state.rules = BsdFirewall::workstationRules(BsdFirewall::rcValue(QStringLiteral("firewall_myservices")),
                                                        BsdFirewall::rcValue(QStringLiteral("firewall_allowservices")));
        }
        active = state.enabled && running && ours;
        if (running && !ours) {
            Q_EMIT showNotice(i18n("ipfw is running with this system's own rules. Turning the firewall on here replaces them with the rules shown."));
        }
    } else {
        if (stored) {
            state = *stored;
        }
        active = state.enabled && BsdFirewall::rcEnabled(QStringLiteral("pf_enable"));
    }

    showState(state, active);
    return nullptr;
}

void BsdFirewallClient::showState(const BsdFirewall::State &state, bool active)
{
    const bool wasEnabled = enabled();
    const QString oldIncoming = defaultIncomingPolicy();
    const QString oldOutgoing = defaultOutgoingPolicy();
    const QList<Rule *> oldRules = m_profile.rules();

    m_state = state;
    m_active = active;

    const QStringList interfaces = FirewallClient::knownInterfaces();
    QList<Rule *> rules;
    for (qsizetype i = 0; i < state.rules.size(); ++i) {
        const BsdFirewall::RuleData &data = state.rules.at(i);
        const bool ipv6 = data.sourceAddress.contains(u':') || data.destinationAddress.contains(u':');
        auto *rule = new Rule(Types::toPolicy(data.policy),
                              data.incoming,
                              Types::toLogging(data.logging),
                              protocolIndex(data.protocol),
                              data.sourceAddress,
                              data.sourcePort,
                              data.destinationAddress,
                              data.destinationPort,
                              data.incoming ? data.interface : QString(),
                              data.incoming ? QString() : data.interface,
                              QString(),
                              QString(),
                              int(i) + 1,
                              ipv6,
                              false);
        rule->setParent(this);
        const qsizetype interface = interfaces.indexOf(data.interface);
        if (!data.interface.isEmpty() && interface > 0) {
            rule->setInterface(int(interface));
        }
        rules.append(rule);
    }

    Profile profile(rules, {});
    profile.setEnabled(active);
    profile.setDefaultIncomingPolicy(state.defaultIncoming);
    profile.setDefaultOutgoingPolicy(state.defaultOutgoing);
    m_profile = profile;
    m_rulesModel->setProfile(m_profile);
    // The page may still hold the old rules until it reads the model again.
    for (Rule *rule : oldRules) {
        rule->deleteLater();
    }

    if (enabled() != wasEnabled) {
        Q_EMIT enabledChanged(enabled());
    }
    if (defaultIncomingPolicy() != oldIncoming) {
        Q_EMIT defaultIncomingPolicyChanged(defaultIncomingPolicy());
    }
    if (defaultOutgoingPolicy() != oldOutgoing) {
        Q_EMIT defaultOutgoingPolicyChanged(defaultOutgoingPolicy());
    }
}

KJob *BsdFirewallClient::setDefaultIncomingPolicy(QString policy)
{
    if (policy == defaultIncomingPolicy()) {
        return nullptr;
    }
    BsdFirewall::State state = m_state;
    state.defaultIncoming = policy;
    return send(state);
}

KJob *BsdFirewallClient::setDefaultOutgoingPolicy(QString policy)
{
    if (policy == defaultOutgoingPolicy()) {
        return nullptr;
    }
    BsdFirewall::State state = m_state;
    state.defaultOutgoing = policy;
    return send(state);
}

bool BsdFirewallClient::supportsRuleUpdate() const
{
    return true;
}

QString BsdFirewallClient::version() const
{
    return QStringLiteral("%1 (%2 %3)").arg(name(), QSysInfo::productType(), QSysInfo::kernelVersion());
}

void BsdFirewallClient::setLogsAutoRefresh(bool logsAutoRefresh)
{
    if (m_logsAutoRefresh == logsAutoRefresh) {
        return;
    }
    if (logsAutoRefresh) {
        connect(&m_logsRefreshTimer, &QTimer::timeout, this, &BsdFirewallClient::refreshLogs);
        m_logsRefreshTimer.setInterval(3000);
        m_logsRefreshTimer.start();
    } else {
        disconnect(&m_logsRefreshTimer, &QTimer::timeout, this, &BsdFirewallClient::refreshLogs);
        m_logsRefreshTimer.stop();
    }
    m_logsAutoRefresh = logsAutoRefresh;
    Q_EMIT logsAutoRefreshChanged(m_logsAutoRefresh);
}

void BsdFirewallClient::refreshLogs()
{
    if (!m_logs || m_logsBusy) {
        return;
    }
    m_logsBusy = true;
    m_logs->setBusy(true);
    auto *job = new ServiceRequestJob(ServiceProtocol::Logs, ServiceProtocol::encode(ServiceProtocol::LogsRequest{name(), m_lastLogLine}), this);
    connect(job, &KJob::result, this, [this, job] {
        m_logsBusy = false;
        m_logs->setBusy(false);
        if (job->error() != KJob::NoError) {
            Q_EMIT m_logs->showErrorMessage(i18n("Error fetching firewall logs: %1", job->errorText()));
            return;
        }
        const QStringList lines = job->lines();
        if (!lines.isEmpty()) {
            m_lastLogLine = lines.last();
        }
        m_logs->addRawLogs(lines);
    });
    job->start();
}

Rule *BsdFirewallClient::createRuleFromConnection(const QString &protocol, const QString &localAddress, const QString &foreignAddres, const QString &status)
{
    const auto [localHost, localPort] = endpoint(localAddress);
    const auto [foreignHost, foreignPort] = endpoint(foreignAddres);
    const bool listening = status == QLatin1String("LISTEN") || status == i18n("Listening");

    auto *rule = new Rule();
    rule->setIncoming(listening);
    rule->setPolicy(QStringLiteral("deny"));
    if (listening) {
        rule->setSourceAddress(foreignHost);
        rule->setSourcePort(foreignPort);
        rule->setDestinationAddress(localHost);
        rule->setDestinationPort(localPort);
    } else {
        rule->setSourceAddress(localHost);
        rule->setSourcePort(localPort);
        rule->setDestinationAddress(foreignHost);
        rule->setDestinationPort(foreignPort);
    }
    rule->setProtocol(protocolIndex(protocol));
    return rule;
}

Rule *BsdFirewallClient::createRuleFromLog(const QString &protocol,
                                           const QString &sourceAddress,
                                           const QString &sourcePort,
                                           const QString &destinationAddress,
                                           const QString &destinationPort,
                                           const QString &inn)
{
    auto *rule = new Rule();
    rule->setIncoming(!inn.isEmpty());
    rule->setPolicy(QStringLiteral("deny"));
    rule->setSourceAddress(sourceAddress);
    rule->setSourcePort(sourcePort);
    rule->setDestinationAddress(destinationAddress);
    rule->setDestinationPort(destinationPort);
    rule->setIpv6(sourceAddress.contains(u':') && destinationAddress.contains(u':'));
    rule->setProtocol(protocolIndex(protocol));
    return rule;
}

bool BsdFirewallClient::enabled() const
{
    return m_profile.enabled();
}

QString BsdFirewallClient::defaultIncomingPolicy() const
{
    return Types::toString(m_profile.defaultIncomingPolicy());
}

QString BsdFirewallClient::defaultOutgoingPolicy() const
{
    return Types::toString(m_profile.defaultOutgoingPolicy());
}

LogListModel *BsdFirewallClient::logs()
{
    if (!m_logs) {
        m_logs = new BsdLogModel(m_kind, this);
        refreshLogs();
    }
    return m_logs;
}

bool BsdFirewallClient::logsAutoRefresh() const
{
    return m_logsAutoRefresh;
}

bool BsdFirewallClient::isCurrentlyLoaded() const
{
    return BsdFirewall::rcEnabled(m_kind == BsdFirewall::Kind::Ipfw ? QStringLiteral("firewall_enable") : QStringLiteral("pf_enable"));
}

void BsdFirewallClient::refreshProfiles()
{
    // FreeBSD has no ufw application profiles; the well-known services the page knows stand in for them.
    QList<Entry> profiles;
    for (int i = 0; i < Types::PP_COUNT; ++i) {
        const auto port = static_cast<Types::PredefinedPort>(i);
        profiles.append(Entry(Types::toString(port, true), Types::toString(port)));
    }
    setProfiles(profiles);
}

QStringList BsdFirewallClient::knownProtocols()
{
    return {i18n("Any"), QStringLiteral("TCP"), QStringLiteral("UDP")};
}

QStringList BsdFirewallClient::knownApplications()
{
    // The names refreshProfiles() gives, in the same order.
    QStringList names;
    for (int i = 0; i < Types::PP_COUNT; ++i) {
        names.append(Types::toString(static_cast<Types::PredefinedPort>(i), true));
    }
    return names;
}

#include "moc_bsdfirewallclient.cpp"
