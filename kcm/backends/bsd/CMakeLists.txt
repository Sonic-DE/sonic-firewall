# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 SonicDE Contributors

# FreeBSD's ipfw and pf: one client, two plugins. Changes go through sonic-firewall-service.
add_library(bsdfirewallclient STATIC bsdfirewallclient.cpp bsdfirewallclient.h bsdlogmodel.cpp bsdlogmodel.h)
set_target_properties(bsdfirewallclient PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(bsdfirewallclient PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>")
target_link_libraries(bsdfirewallclient PUBLIC kcm_firewall_core kcm_firewall_initsystem KF6::I18n Sonic::Logging)

if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    kcoreaddons_add_plugin(ipfwbackend SOURCES ipfwplugin.cpp INSTALL_NAMESPACE "kf6/plasma_firewall")
    target_link_libraries(ipfwbackend bsdfirewallclient)

    kcoreaddons_add_plugin(pfbackend SOURCES pfplugin.cpp INSTALL_NAMESPACE "kf6/plasma_firewall")
    target_link_libraries(pfbackend bsdfirewallclient)
endif()
