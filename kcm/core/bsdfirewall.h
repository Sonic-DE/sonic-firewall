// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

#include <optional>

// The FreeBSD firewalls (ipfw, pf): SonicDE's rules, how they are stored, checked and turned into each
// firewall's syntax. Built everywhere so its tests run on Linux too; only FreeBSD applies it.
namespace BsdFirewall
{
enum class Kind { Ipfw, Pf };
QString kindName(Kind kind); // "ipfw" or "pf"
std::optional<Kind> kindFromName(const QString &name);

struct RuleData {
    QString policy = QStringLiteral("deny"); // allow, deny, reject, limit
    bool incoming = true;
    QString protocol; // empty (any), tcp, udp
    QString sourceAddress; // empty for any; an address or address/prefix
    QString sourcePort; // empty, or ports and ranges as the page writes them: 22,80,8000:8080
    QString destinationAddress;
    QString destinationPort;
    QString interface; // empty for any
    QString logging; // empty, "log" (new connections) or "log-all", as Types::toString(Logging)
    bool operator==(const RuleData &) const = default;
};

struct State {
    bool enabled = false;
    QString defaultIncoming = QStringLiteral("deny"); // allow, deny, reject
    QString defaultOutgoing = QStringLiteral("allow");
    QList<RuleData> rules;
    bool operator==(const State &) const = default;
};

QByteArray toJson(const State &state);
std::optional<State> fromJson(const QByteArray &json);
// Every value that reaches a rule file is checked here; returns the first problem (translated), or empty.
QString validate(const State &state);

// Rules for `ipfw -q <file>`, first match wins. Rule numbers: 100-900 basics, 1000-1999 left to other SonicDE
// parts (the hotspot's NAT), 2000 check-state, 2100-2200 DHCP and ICMP, 10000 on the page's rules, 60000 on
// the default policies.
QString ipfwRules(const State &state);
// The firewall_script: flushes, loads rulesFile, then every *.rules file in extraDirectory.
QString ipfwScript(const QString &rulesFile, const QString &extraDirectory);
// The anchor "sonicde" for pf: the page's rules quick in order, then the default policies.
QString pfAnchor(const State &state);
// The rules GhostBSD's "workstation" ipfw setup has, from firewall_myservices and firewall_allowservices.
QList<RuleData> workstationRules(const QString &myservices, const QString &allowservices);

QString configDirectory(); // ${sysconfdir}/sonic-firewall
QString statePath(); // rules.json there, readable by everyone
QString ipfwRulesPath();
QString ipfwScriptPath();
QString pfAnchorPath();
QString runtimeIpfwDirectory(); // /var/run/sonic-firewall/ipfw.d, rule files of other SonicDE parts

// rc.conf values through `sysrc -n`; empty when unset.
QString rcValue(const QString &name);
bool rcEnabled(const QString &name); // YES, TRUE, ON or 1, as rc.subr's checkyesno

// Root side. Writes the files and rc.conf for kind, then loads the rules; returns an InitSystem::Status.
int apply(Kind kind, const State &state, QString *message);
// Log lines of kind after lastLine (all kept lines when it isn't found), at most 1000.
int logLines(Kind kind, const QString &lastLine, QStringList *lines, QString *message);
}
