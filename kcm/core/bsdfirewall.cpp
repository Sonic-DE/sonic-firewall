// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#include "bsdfirewall.h"
#include "initsystem.h"

#include <QDir>
#include <QFile>
#include <QFileDevice>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QSaveFile>

#include <KLocalizedString>

#include <Sonic/Logging/Log>

#include <algorithm>

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>

namespace BsdFirewall
{
namespace
{
const QString Sysrc = QStringLiteral("/usr/sbin/sysrc");
const QString Service = QStringLiteral("/usr/sbin/service");
const QString Ipfw = QStringLiteral("/sbin/ipfw");
const QString Pfctl = QStringLiteral("/sbin/pfctl");
const QString Sysctl = QStringLiteral("/sbin/sysctl");
const QString Tcpdump = QStringLiteral("/usr/sbin/tcpdump");
const QString Anchor = QStringLiteral("sonicde");
constexpr int MaxRules = 4000;
constexpr int MaxLogLines = 1000;

const QStringList Policies{QStringLiteral("allow"), QStringLiteral("deny"), QStringLiteral("reject"), QStringLiteral("limit")};
const QStringList DefaultPolicies{QStringLiteral("allow"), QStringLiteral("deny"), QStringLiteral("reject")};

struct Result {
    bool ok = false;
    QByteArray output;
    QString error;
};

Result run(const QString &program, const QStringList &arguments, int timeoutMs = 60000)
{
    QProcess process;
    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("PATH"), InitSystem::systemBinaryPaths().join(u':'));
    process.setProcessEnvironment(environment);
    process.start(program, arguments);
    Result result;
    if (!process.waitForStarted(10000)) {
        result.error = i18n("%1 could not be started", program);
        return result;
    }
    if (!process.waitForFinished(timeoutMs)) {
        process.kill();
        process.waitForFinished(1000);
        result.error = i18n("%1 timed out", program);
        return result;
    }
    result.output = process.readAllStandardOutput();
    result.ok = process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0;
    if (!result.ok) {
        QString output = QString::fromLocal8Bit(process.readAllStandardError()).trimmed();
        if (output.isEmpty()) {
            output = QString::fromLocal8Bit(result.output).trimmed();
        }
        result.error = i18n("Command '%1' failed: %2", (QStringList{program} + arguments).join(u' '), output);
    }
    return result;
}

// AF_INET or AF_INET6 for an address with an optional /prefix, 0 when it isn't one.
int addressFamily(const QString &text)
{
    const qsizetype slash = text.indexOf(u'/');
    const QByteArray address = (slash < 0 ? text : text.left(slash)).toLatin1();
    unsigned char buffer[16];
    int family = 0;
    if (inet_pton(AF_INET, address.constData(), buffer) == 1) {
        family = AF_INET;
    } else if (inet_pton(AF_INET6, address.constData(), buffer) == 1) {
        family = AF_INET6;
    } else {
        return 0;
    }
    if (slash >= 0) {
        bool ok = false;
        const int prefix = text.mid(slash + 1).toInt(&ok);
        if (!ok || prefix < 0 || prefix > (family == AF_INET ? 32 : 128)) {
            return 0;
        }
    }
    return family;
}

bool isAny(const QString &address)
{
    return address.isEmpty() || address.compare(QLatin1String("any"), Qt::CaseInsensitive) == 0;
}

// One port or range as numbers, or nullopt. Names come from /etc/services.
std::optional<std::pair<int, int>> portRange(const QString &text)
{
    const QStringList bounds = text.split(u':');
    if (bounds.size() > 2) {
        return std::nullopt;
    }
    int values[2] = {0, 0};
    for (qsizetype i = 0; i < bounds.size(); ++i) {
        bool ok = false;
        int value = bounds.at(i).toInt(&ok);
        if (!ok) {
            static const QRegularExpression name(QStringLiteral("^[A-Za-z][A-Za-z0-9_-]{0,31}$"));
            if (!name.match(bounds.at(i)).hasMatch()) {
                return std::nullopt;
            }
            const servent *entry = getservbyname(bounds.at(i).toLatin1().constData(), nullptr);
            if (!entry) {
                return std::nullopt;
            }
            value = ntohs(entry->s_port);
        }
        if (value < 1 || value > 65535) {
            return std::nullopt;
        }
        values[i] = value;
    }
    if (bounds.size() == 1) {
        values[1] = values[0];
    }
    if (values[0] > values[1]) {
        return std::nullopt;
    }
    return std::make_pair(values[0], values[1]);
}

std::optional<QList<std::pair<int, int>>> ports(const QString &text)
{
    QList<std::pair<int, int>> result;
    if (text.isEmpty()) {
        return result;
    }
    const QStringList parts = text.split(u',');
    if (parts.size() > 15) {
        return std::nullopt;
    }
    for (const QString &part : parts) {
        const auto range = portRange(part.trimmed());
        if (!range) {
            return std::nullopt;
        }
        result.append(*range);
    }
    return result;
}

QString ipfwPorts(const QString &text)
{
    QStringList parts;
    const QList<std::pair<int, int>> ranges = ports(text).value_or(QList<std::pair<int, int>>());
    for (const auto &[first, last] : ranges) {
        parts.append(first == last ? QString::number(first) : QStringLiteral("%1-%2").arg(first).arg(last));
    }
    return parts.join(u',');
}

QString pfPorts(const QString &text)
{
    QStringList parts;
    const QList<std::pair<int, int>> ranges = ports(text).value_or(QList<std::pair<int, int>>());
    for (const auto &[first, last] : ranges) {
        parts.append(first == last ? QString::number(first) : QStringLiteral("%1:%2").arg(first).arg(last));
    }
    return parts.size() == 1 ? parts.first() : QStringLiteral("{ %1 }").arg(parts.join(QStringLiteral(", ")));
}

int ruleFamily(const RuleData &rule)
{
    const int source = isAny(rule.sourceAddress) ? 0 : addressFamily(rule.sourceAddress);
    return source ? source : (isAny(rule.destinationAddress) ? 0 : addressFamily(rule.destinationAddress));
}

QStringList protocolsFor(const RuleData &rule)
{
    if (!rule.protocol.isEmpty()) {
        return {rule.protocol};
    }
    // Ports, or limiting connections, need a protocol that has them.
    if (!rule.sourcePort.isEmpty() || !rule.destinationPort.isEmpty()) {
        return {QStringLiteral("tcp"), QStringLiteral("udp")};
    }
    return {QString()};
}

bool writeFile(const QString &path, const QByteArray &contents, QFileDevice::Permissions permissions, QString *message)
{
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size() || !file.commit()) {
        *message = i18n("Could not write %1: %2", path, file.errorString());
        return false;
    }
    QFile::setPermissions(path, permissions);
    return true;
}

constexpr QFileDevice::Permissions Readable =
    QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup | QFileDevice::ReadOther;
constexpr QFileDevice::Permissions Executable = Readable | QFileDevice::ExeOwner | QFileDevice::ExeGroup | QFileDevice::ExeOther;

bool anyLogging(const State &state)
{
    return std::any_of(state.rules.cbegin(), state.rules.cend(), [](const RuleData &rule) {
        return !rule.logging.isEmpty();
    });
}

QString header()
{
    return QStringLiteral("# Written by SonicDE's firewall settings; changes made here are overwritten.\n");
}

// The ipfw lines for one default policy (direction "in" or "out") at number.
QStringList ipfwDefault(const QString &policy, const QString &direction, int number)
{
    if (policy == QLatin1String("allow")) {
        return {QStringLiteral("add %1 allow ip from any to any %2 keep-state").arg(number).arg(direction)};
    }
    if (policy == QLatin1String("reject")) {
        return {QStringLiteral("add %1 reset tcp from any to any %2").arg(number).arg(direction),
                QStringLiteral("add %1 unreach port ip4 from any to any %2").arg(number + 10).arg(direction),
                QStringLiteral("add %1 unreach6 port ip6 from any to any %2").arg(number + 20).arg(direction)};
    }
    return {QStringLiteral("add %1 deny ip from any to any %2").arg(number).arg(direction)};
}

QString pfDefault(const QString &policy, const QString &direction)
{
    if (policy == QLatin1String("allow")) {
        return QStringLiteral("pass %1 quick all keep state").arg(direction);
    }
    return QStringLiteral("block %1 %2 quick all").arg(policy == QLatin1String("reject") ? QStringLiteral("return") : QStringLiteral("drop"), direction);
}
}

QString kindName(Kind kind)
{
    return kind == Kind::Ipfw ? QStringLiteral("ipfw") : QStringLiteral("pf");
}

std::optional<Kind> kindFromName(const QString &name)
{
    if (name == QLatin1String("ipfw")) {
        return Kind::Ipfw;
    }
    if (name == QLatin1String("pf")) {
        return Kind::Pf;
    }
    return std::nullopt;
}

QByteArray toJson(const State &state)
{
    QJsonArray rules;
    for (const RuleData &rule : state.rules) {
        rules.append(QJsonObject{
            {QStringLiteral("policy"), rule.policy},
            {QStringLiteral("incoming"), rule.incoming},
            {QStringLiteral("protocol"), rule.protocol},
            {QStringLiteral("sourceAddress"), rule.sourceAddress},
            {QStringLiteral("sourcePort"), rule.sourcePort},
            {QStringLiteral("destinationAddress"), rule.destinationAddress},
            {QStringLiteral("destinationPort"), rule.destinationPort},
            {QStringLiteral("interface"), rule.interface},
            {QStringLiteral("logging"), rule.logging},
        });
    }
    const QJsonObject root{
        {QStringLiteral("version"), 1},
        {QStringLiteral("enabled"), state.enabled},
        {QStringLiteral("defaultIncoming"), state.defaultIncoming},
        {QStringLiteral("defaultOutgoing"), state.defaultOutgoing},
        {QStringLiteral("rules"), rules},
    };
    return QJsonDocument(root).toJson();
}

std::optional<State> fromJson(const QByteArray &json)
{
    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(json, &error);
    if (error.error != QJsonParseError::NoError || !document.isObject()) {
        return std::nullopt;
    }
    const QJsonObject root = document.object();
    if (root.value(QStringLiteral("version")).toInt() != 1) {
        return std::nullopt;
    }
    State state;
    state.enabled = root.value(QStringLiteral("enabled")).toBool();
    state.defaultIncoming = root.value(QStringLiteral("defaultIncoming")).toString();
    state.defaultOutgoing = root.value(QStringLiteral("defaultOutgoing")).toString();
    for (const QJsonValue &value : root.value(QStringLiteral("rules")).toArray()) {
        const QJsonObject object = value.toObject();
        RuleData rule;
        rule.policy = object.value(QStringLiteral("policy")).toString();
        rule.incoming = object.value(QStringLiteral("incoming")).toBool();
        rule.protocol = object.value(QStringLiteral("protocol")).toString();
        rule.sourceAddress = object.value(QStringLiteral("sourceAddress")).toString();
        rule.sourcePort = object.value(QStringLiteral("sourcePort")).toString();
        rule.destinationAddress = object.value(QStringLiteral("destinationAddress")).toString();
        rule.destinationPort = object.value(QStringLiteral("destinationPort")).toString();
        rule.interface = object.value(QStringLiteral("interface")).toString();
        rule.logging = object.value(QStringLiteral("logging")).toString();
        state.rules.append(rule);
    }
    return state;
}

QString validate(const State &state)
{
    if (!DefaultPolicies.contains(state.defaultIncoming) || !DefaultPolicies.contains(state.defaultOutgoing)) {
        return i18n("Unknown default policy");
    }
    if (state.rules.size() > MaxRules) {
        return i18n("Too many rules; at most %1 are supported", MaxRules);
    }
    static const QRegularExpression interfaceName(QStringLiteral("^[A-Za-z][A-Za-z0-9_.]{0,14}$"));
    for (qsizetype i = 0; i < state.rules.size(); ++i) {
        const RuleData &rule = state.rules.at(i);
        const int number = int(i) + 1;
        if (!Policies.contains(rule.policy)) {
            return i18n("Rule %1: unknown action", number);
        }
        if (!rule.protocol.isEmpty() && rule.protocol != QLatin1String("tcp") && rule.protocol != QLatin1String("udp")) {
            return i18n("Rule %1: unknown protocol", number);
        }
        if (!rule.logging.isEmpty() && rule.logging != QLatin1String("log") && rule.logging != QLatin1String("log-all")) {
            return i18n("Rule %1: unknown logging setting", number);
        }
        int families[2] = {0, 0};
        const QString *addresses[2] = {&rule.sourceAddress, &rule.destinationAddress};
        for (int a = 0; a < 2; ++a) {
            if (isAny(*addresses[a])) {
                continue;
            }
            families[a] = addressFamily(*addresses[a]);
            if (!families[a]) {
                return i18n("Rule %1: '%2' is not an IP address or network", number, *addresses[a]);
            }
        }
        if (families[0] && families[1] && families[0] != families[1]) {
            return i18n("Rule %1: one address is IPv4 and the other IPv6", number);
        }
        for (const QString *port : {&rule.sourcePort, &rule.destinationPort}) {
            if (!ports(*port)) {
                return i18n("Rule %1: '%2' is not a port, a range or a list of them", number, *port);
            }
        }
        if (!rule.interface.isEmpty() && !interfaceName.match(rule.interface).hasMatch()) {
            return i18n("Rule %1: '%2' is not an interface name", number, rule.interface);
        }
    }
    return {};
}

QString ipfwRules(const State &state)
{
    QStringList lines{header()};
    // As rc.firewall's setup_loopback and setup_ipv6_mandatory.
    lines << QStringLiteral("add 100 allow ip from any to any via lo0") << QStringLiteral("add 200 deny ip from any to 127.0.0.0/8")
          << QStringLiteral("add 300 deny ip from 127.0.0.0/8 to any") << QStringLiteral("add 400 deny ip from any to ::1")
          << QStringLiteral("add 500 deny ip from ::1 to any") << QStringLiteral("add 600 allow ipv6-icmp from :: to ff02::/16")
          << QStringLiteral("add 700 allow ipv6-icmp from fe80::/10 to fe80::/10") << QStringLiteral("add 800 allow ipv6-icmp from fe80::/10 to ff02::/16")
          << QStringLiteral("add 900 allow ipv6-icmp from any to any icmp6types 1,2,3,128,129,135,136");
    // Before check-state, so a hotspot's NAT translates replies before their state lets them in.
    lines << QStringLiteral("# 1000-1999: other SonicDE parts, from %1").arg(runtimeIpfwDirectory());
    lines << QStringLiteral("add 2000 check-state");
    // DHCP replies, ping and ICMP errors, as the workstation setup allows them.
    lines << QStringLiteral("add 2100 allow udp from any 67 to any 68 in") << QStringLiteral("add 2110 allow udp from fe80::/10 547 to any 546 in")
          << QStringLiteral("add 2200 allow icmp from any to any icmptypes 0,3,4,8,11");

    for (qsizetype i = 0; i < state.rules.size(); ++i) {
        const RuleData &rule = state.rules.at(i);
        int number = 10000 + int(i) * 10;
        const int family = ruleFamily(rule);
        const QString direction = rule.incoming ? QStringLiteral("in") : QStringLiteral("out");
        const QString interface =
            rule.interface.isEmpty() ? QString() : QStringLiteral(" %1 %2").arg(rule.incoming ? QStringLiteral("recv") : QStringLiteral("xmit"), rule.interface);
        const QString log = rule.logging.isEmpty() ? QString() : QStringLiteral(" log");
        for (const QString &protocol : protocolsFor(rule)) {
            const bool hasPorts = !protocol.isEmpty();
            const QString source = (isAny(rule.sourceAddress) ? QStringLiteral("any") : rule.sourceAddress)
                + (hasPorts && !rule.sourcePort.isEmpty() ? u' ' + ipfwPorts(rule.sourcePort) : QString());
            const QString destination = (isAny(rule.destinationAddress) ? QStringLiteral("any") : rule.destinationAddress)
                + (hasPorts && !rule.destinationPort.isEmpty() ? u' ' + ipfwPorts(rule.destinationPort) : QString());
            const QString body = QStringLiteral("from %1 to %2 %3%4").arg(source, destination, direction, interface);
            const QString ipProtocol = protocol.isEmpty() ? QStringLiteral("ip") : protocol;

            QStringList actions;
            if (rule.policy == QLatin1String("allow")) {
                actions << QStringLiteral("allow%1 %2 %3 keep-state").arg(log, ipProtocol, body);
            } else if (rule.policy == QLatin1String("limit")) {
                // ipfw can't limit a rate; it limits the connections one source has open at once.
                actions << QStringLiteral("allow%1 %2 %3 limit src-addr 6").arg(log, ipProtocol, body);
            } else if (rule.policy == QLatin1String("reject") && protocol == QLatin1String("tcp")) {
                actions << QStringLiteral("reset%1 tcp %2").arg(log, body);
            } else if (rule.policy == QLatin1String("reject")) {
                if (family != AF_INET6) {
                    actions << QStringLiteral("unreach port%1 %2 %3 ip4").arg(log, ipProtocol, body);
                }
                if (family != AF_INET) {
                    actions << QStringLiteral("unreach6 port%1 %2 %3 ip6").arg(log, ipProtocol, body);
                }
            } else {
                actions << QStringLiteral("deny%1 %2 %3").arg(log, ipProtocol, body);
            }
            for (const QString &action : std::as_const(actions)) {
                lines << QStringLiteral("add %1 %2").arg(number++).arg(action);
            }
        }
    }

    lines << ipfwDefault(state.defaultIncoming, QStringLiteral("in"), 60000) << ipfwDefault(state.defaultOutgoing, QStringLiteral("out"), 60100);
    return lines.join(u'\n') + u'\n';
}

QString ipfwScript(const QString &rulesFile, const QString &extraDirectory)
{
    return QStringLiteral(
               "#!/bin/sh\n"
               "# Written by SonicDE's firewall settings: rc.d/ipfw runs it as firewall_script.\n"
               "%1 -q -f flush\n"
               "%1 -q '%2'\n"
               "for f in '%3'/*.rules; do\n"
               "\t[ -r \"$f\" ] || continue\n"
               "\t# NAT in these files needs packets to go on through the rules after translation.\n"
               "\t%4 -q net.inet.ip.fw.one_pass=0 >/dev/null\n"
               "\t%1 -q \"$f\"\n"
               "done\n")
        .arg(Ipfw, rulesFile, extraDirectory, Sysctl);
}

QString pfAnchor(const State &state)
{
    QStringList lines{header()};
    lines << QStringLiteral("pass quick on lo0 all") << QStringLiteral("pass in quick inet proto udp from any port 67 to any port 68")
          << QStringLiteral("pass in quick inet6 proto udp from fe80::/10 port 547 to any port 546")
          << QStringLiteral("pass quick inet proto icmp all icmp-type { echorep, unreach, squench, echoreq, timex }")
          << QStringLiteral("pass quick inet6 proto icmp6 all icmp6-type { unreach, toobig, timex, paramprob, echoreq, echorep, neighbrsol, neighbradv, routersol, routeradv }");

    for (const RuleData &rule : state.rules) {
        const int family = ruleFamily(rule);
        const QString direction = rule.incoming ? QStringLiteral("in") : QStringLiteral("out");
        const QString log = rule.logging == QLatin1String("log-all") ? QStringLiteral(" log (all)") : rule.logging.isEmpty() ? QString() : QStringLiteral(" log");
        const QString interface = rule.interface.isEmpty() ? QString() : QStringLiteral(" on ") + rule.interface;
        const QString af = family == AF_INET ? QStringLiteral(" inet") : family == AF_INET6 ? QStringLiteral(" inet6") : QString();
        for (const QString &protocol : protocolsFor(rule)) {
            const bool hasPorts = !protocol.isEmpty();
            const QString source = (isAny(rule.sourceAddress) ? QStringLiteral("any") : rule.sourceAddress)
                + (hasPorts && !rule.sourcePort.isEmpty() ? QStringLiteral(" port ") + pfPorts(rule.sourcePort) : QString());
            const QString destination = (isAny(rule.destinationAddress) ? QStringLiteral("any") : rule.destinationAddress)
                + (hasPorts && !rule.destinationPort.isEmpty() ? QStringLiteral(" port ") + pfPorts(rule.destinationPort) : QString());
            const QString proto = protocol.isEmpty() ? QString() : QStringLiteral(" proto ") + protocol;

            QString action;
            QString state;
            if (rule.policy == QLatin1String("allow")) {
                action = QStringLiteral("pass");
                state = QStringLiteral(" keep state");
            } else if (rule.policy == QLatin1String("limit")) {
                action = QStringLiteral("pass");
                state = protocol == QLatin1String("tcp") ? QStringLiteral(" keep state (max-src-conn-rate 6/30)") : QStringLiteral(" keep state (max-src-states 6)");
            } else if (rule.policy == QLatin1String("reject")) {
                action = QStringLiteral("block return");
            } else {
                action = QStringLiteral("block drop");
            }
            lines << QStringLiteral("%1 %2%3 quick%4%5%6 from %7 to %8%9").arg(action, direction, log, interface, af, proto, source, destination, state);
        }
    }

    lines << pfDefault(state.defaultIncoming, QStringLiteral("in")) << pfDefault(state.defaultOutgoing, QStringLiteral("out"));
    return lines.join(u'\n') + u'\n';
}

QList<RuleData> workstationRules(const QString &myservices, const QString &allowservices)
{
    QList<RuleData> rules;
    const QStringList sources = allowservices.split(u' ', Qt::SkipEmptyParts);
    for (const QString &source : sources) {
        for (const QString &service : myservices.split(u' ', Qt::SkipEmptyParts)) {
            RuleData rule;
            rule.policy = QStringLiteral("allow");
            rule.incoming = true;
            rule.sourceAddress = isAny(source) ? QString() : source;
            const qsizetype slash = service.indexOf(u'/');
            const QString kind = slash < 0 ? QStringLiteral("tcp") : service.mid(slash + 1).toLower();
            if (kind != QLatin1String("tcp") && kind != QLatin1String("udp")) {
                // A whole protocol (esp/proto and the like): the page has no way to show it.
                sonicWarning() << "not carrying over" << service << "from firewall_myservices";
                continue;
            }
            rule.protocol = kind;
            rule.destinationPort = slash < 0 ? service : service.left(slash);
            rules.append(rule);
        }
    }
    return rules;
}

QString configDirectory()
{
    return QStringLiteral(SONIC_FIREWALL_CONFIG_DIR);
}

QString statePath()
{
    return configDirectory() + QStringLiteral("/rules.json");
}

QString ipfwRulesPath()
{
    return configDirectory() + QStringLiteral("/ipfw.rules");
}

QString ipfwScriptPath()
{
    return configDirectory() + QStringLiteral("/ipfw.sh");
}

QString pfAnchorPath()
{
    return configDirectory() + QStringLiteral("/pf.anchor");
}

QString runtimeIpfwDirectory()
{
    return QStringLiteral("/var/run/sonic-firewall/ipfw.d");
}

QString rcValue(const QString &name)
{
    const Result result = run(Sysrc, {QStringLiteral("-n"), name}, 5000);
    return result.ok ? QString::fromLocal8Bit(result.output).trimmed() : QString();
}

bool rcEnabled(const QString &name)
{
    static const QStringList yes{QStringLiteral("yes"), QStringLiteral("true"), QStringLiteral("on"), QStringLiteral("1")};
    return yes.contains(rcValue(name).toLower());
}

int apply(Kind kind, const State &state, QString *message)
{
    const QString problem = validate(state);
    if (!problem.isEmpty()) {
        *message = problem;
        return InitSystem::InvalidArguments;
    }
    if (!QDir().mkpath(configDirectory())) {
        *message = i18n("Could not create %1", configDirectory());
        return InitSystem::OperationFailed;
    }
    sonicInfo() << "applying" << kindName(kind) << "enabled:" << state.enabled << "rules:" << state.rules.size();

    QList<std::pair<QString, QStringList>> steps;
    if (kind == Kind::Ipfw) {
        if (!writeFile(ipfwRulesPath(), ipfwRules(state).toUtf8(), Readable, message)
            || !writeFile(ipfwScriptPath(), ipfwScript(ipfwRulesPath(), runtimeIpfwDirectory()).toUtf8(), Executable, message)) {
            return InitSystem::OperationFailed;
        }
        if (state.enabled) {
            QStringList variables{QStringLiteral("firewall_enable=YES"), QStringLiteral("firewall_script=") + ipfwScriptPath()};
            if (anyLogging(state)) {
                variables << QStringLiteral("firewall_logging=YES");
            }
            steps << std::make_pair(Sysrc, variables) << std::make_pair(Service, QStringList{QStringLiteral("ipfw"), QStringLiteral("restart")});
        } else if (rcValue(QStringLiteral("firewall_script")) == ipfwScriptPath()) {
            // Only SonicDE's own setup is turned off; rules saved while another one runs leave it alone.
            steps << std::make_pair(Sysrc, QStringList{QStringLiteral("firewall_enable=NO")});
            if (QString::fromLocal8Bit(run(Sysctl, {QStringLiteral("-n"), QStringLiteral("net.inet.ip.fw.enable")}, 5000).output).trimmed() == QLatin1String("1")) {
                steps << std::make_pair(Service, QStringList{QStringLiteral("ipfw"), QStringLiteral("onestop")});
            }
        }
    } else {
        // Written empty while off, so a pf.conf that loads the file at boot loads nothing.
        if (!writeFile(pfAnchorPath(), state.enabled ? pfAnchor(state).toUtf8() : header().toUtf8(), Readable, message)) {
            return InitSystem::OperationFailed;
        }
        const Result rules = run(Pfctl, {QStringLiteral("-s"), QStringLiteral("rules")}, 10000);
        if (!rules.output.contains(QByteArrayLiteral("anchor \"sonicde\""))) {
            *message = i18n("pf's rules have no place for SonicDE's. Add these lines at the end of /etc/pf.conf and reload pf:\nanchor \"sonicde\"\nload anchor \"sonicde\" from \"%1\"",
                            pfAnchorPath());
            return InitSystem::OperationFailed;
        }
        if (state.enabled) {
            steps << std::make_pair(Pfctl, QStringList{QStringLiteral("-a"), Anchor, QStringLiteral("-f"), pfAnchorPath()});
            if (anyLogging(state)) {
                steps << std::make_pair(Sysrc, QStringList{QStringLiteral("pflog_enable=YES")});
                if (!run(Service, {QStringLiteral("pflog"), QStringLiteral("status")}, 10000).ok) {
                    steps << std::make_pair(Service, QStringList{QStringLiteral("pflog"), QStringLiteral("start")});
                }
            }
        } else {
            steps << std::make_pair(Pfctl, QStringList{QStringLiteral("-a"), Anchor, QStringLiteral("-F"), QStringLiteral("rules")});
        }
    }

    for (const auto &[program, arguments] : std::as_const(steps)) {
        const Result result = run(program, arguments);
        if (!result.ok) {
            sonicWarning() << "failed:" << program << arguments << result.error;
            *message = result.error;
            return InitSystem::OperationFailed;
        }
        sonicInfo() << "done:" << program << arguments;
    }

    if (kind == Kind::Ipfw && state.enabled && !rcEnabled(QStringLiteral("firewall_enable"))) {
        *message = i18n("rc.conf still says firewall_enable=%1 after the change", rcValue(QStringLiteral("firewall_enable")));
        return InitSystem::OperationFailed;
    }
    // Last, so the settings never show rules that weren't applied.
    if (!writeFile(statePath(), toJson(state), Readable, message)) {
        return InitSystem::OperationFailed;
    }
    return InitSystem::Ok;
}

int logLines(Kind kind, const QString &lastLine, QStringList *lines, QString *message)
{
    QStringList all;
    if (kind == Kind::Ipfw) {
        QFile file(QStringLiteral("/var/log/security"));
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            *message = i18n("Could not read %1: %2", file.fileName(), file.errorString());
            return InitSystem::OperationFailed;
        }
        while (!file.atEnd()) {
            const QString line = QString::fromLocal8Bit(file.readLine()).trimmed();
            if (line.contains(QLatin1String(" ipfw: "))) {
                all.append(line);
            }
        }
    } else {
        if (!QFile::exists(QStringLiteral("/var/log/pflog"))) {
            lines->clear();
            return InitSystem::Ok;
        }
        // -q prints every packet the same short way, so application protocols don't change the columns.
        const Result result =
            run(Tcpdump, {QStringLiteral("-n"), QStringLiteral("-q"), QStringLiteral("-e"), QStringLiteral("-tttt"), QStringLiteral("-r"), QStringLiteral("/var/log/pflog")});
        if (!result.ok) {
            *message = result.error;
            return InitSystem::OperationFailed;
        }
        all = QString::fromLocal8Bit(result.output).split(u'\n', Qt::SkipEmptyParts);
    }

    const qsizetype last = lastLine.isEmpty() ? -1 : all.lastIndexOf(lastLine);
    QStringList result = last >= 0 ? all.mid(last + 1) : all;
    if (result.size() > MaxLogLines) {
        result = result.mid(result.size() - MaxLogLines);
    }
    *lines = result;
    return InitSystem::Ok;
}
}
