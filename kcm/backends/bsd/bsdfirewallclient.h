// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#pragma once

#include "bsdfirewall.h"

#include <ifirewallclientbackend.h>
#include <profile.h>

#include <QTimer>

class BsdLogModel;
class RuleListModel;

// The firewall settings' backend for FreeBSD's ipfw and pf. SonicDE's rules are read from their file; every
// change goes to sonic-firewall-service, which applies it and writes the file.
class BsdFirewallClient : public IFirewallClientBackend
{
    Q_OBJECT
public:
    BsdFirewallClient(BsdFirewall::Kind kind, QObject *parent, const QVariantList &args);

    QString name() const override;
    void refresh() override;
    RuleListModel *rules() const override;
    bool isTcpAndUdp(int protocolIdx) override;
    Rule *ruleAt(int index) override;

    KJob *addRule(Rule *rule) override;
    KJob *removeRule(int index) override;
    KJob *updateRule(Rule *rule) override;
    KJob *moveRule(int from, int to) override;

    KJob *setEnabled(bool enabled) override;
    KJob *queryStatus(FirewallClient::DefaultDataBehavior defaultsBehavior, FirewallClient::ProfilesBehavior profilesBehavior) override;
    KJob *setDefaultIncomingPolicy(QString defaultIncomingPolicy) override;
    KJob *setDefaultOutgoingPolicy(QString defaultOutgoingPolicy) override;

    bool supportsRuleUpdate() const override;
    QString version() const override;
    void setLogsAutoRefresh(bool logsAutoRefresh) override;
    Rule *createRuleFromConnection(const QString &protocol, const QString &localAddress, const QString &foreignAddres, const QString &status) override;
    Rule *createRuleFromLog(const QString &protocol,
                            const QString &sourceAddress,
                            const QString &sourcePort,
                            const QString &destinationAddress,
                            const QString &destinationPort,
                            const QString &inn) override;

    bool enabled() const override;
    QString defaultIncomingPolicy() const override;
    QString defaultOutgoingPolicy() const override;
    LogListModel *logs() override;
    bool logsAutoRefresh() const override;
    bool isCurrentlyLoaded() const override;
    void refreshProfiles() override;
    QStringList knownProtocols() override;
    QStringList knownApplications() override;

    // The page's rule as SonicDE's; an application becomes one rule per protocol of its ports.
    QList<BsdFirewall::RuleData> toRuleData(const Rule *rule);

private:
    // Sends state to the service; the shown rules are read again when it is applied.
    KJob *send(const BsdFirewall::State &state);
    void showState(const BsdFirewall::State &state, bool active);
    void refreshLogs();

    const BsdFirewall::Kind m_kind;
    BsdFirewall::State m_state;
    bool m_active = false; // SonicDE's rules are what the firewall runs
    Profile m_profile;
    RuleListModel *m_rulesModel = nullptr;
    BsdLogModel *m_logs = nullptr;
    QTimer m_logsRefreshTimer;
    bool m_logsAutoRefresh = false;
    bool m_logsBusy = false;
    QString m_lastLogLine;
};
