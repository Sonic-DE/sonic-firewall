// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 SonicDE Contributors

#include "bsdfirewallclient.h"

#include <KPluginFactory>

#include <Sonic/Logging/Logging>

SONIC_LOGGING_COMPONENT("org.sonicde.firewall.pf")
SONIC_LOGGING_AUTO_INSTALL()

class PfClient : public BsdFirewallClient
{
    Q_OBJECT
public:
    PfClient(QObject *parent, const QVariantList &args)
        : BsdFirewallClient(BsdFirewall::Kind::Pf, parent, args)
    {
    }
};

K_PLUGIN_CLASS_WITH_JSON(PfClient, "pfbackend.json")

#include "pfplugin.moc"
