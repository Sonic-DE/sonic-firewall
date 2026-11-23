// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#include "bsdfirewallclient.h"

#include <KPluginFactory>

#include <Sonic/Logging/Logging>

SONIC_LOGGING_COMPONENT("org.sonicde.firewall.ipfw")
SONIC_LOGGING_AUTO_INSTALL()

class IpfwClient : public BsdFirewallClient
{
    Q_OBJECT
public:
    IpfwClient(QObject *parent, const QVariantList &args)
        : BsdFirewallClient(BsdFirewall::Kind::Ipfw, parent, args)
    {
    }
};

K_PLUGIN_CLASS_WITH_JSON(IpfwClient, "ipfwbackend.json")

#include "ipfwplugin.moc"
