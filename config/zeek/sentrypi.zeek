# SentryPi's Zeek site policy: Zeek records the traffic on the bridge, SentryPi reads
# the logs (decided 2026-12-20: Zeek records traffic, Suricata matches signatures).
#
# Load it after the default site policy, for example in zeekctl's local.zeek:
#     @load /opt/sentrypi/config/zeek/sentrypi.zeek
# or on the command line:
#     zeek -i br0 local /opt/sentrypi/config/zeek/sentrypi.zeek
#
# SentryPi reads conn.log, dns.log, http.log and ssl.log as network events (the SOC's
# "Network activity" and the evidence beside each alert) and notice.log as alerts.

# SentryPi parses JSON lines, not Zeek's tab-separated format.
@load policy/tuning/json-logs.zeek

# Notices that are worth an alert on a home network.
@load protocols/ssl/validate-certs
@load protocols/ssl/expiring-certs
@load protocols/ssl/weak-keys
@load protocols/ssl/heartbleed
@load misc/detect-traceroute

# Home networks: anything private is local, so conn.log marks direction.
redef Site::local_nets += { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, [fd00::]/8 };

# Keep a home bridge quiet: no per-packet weird noise from offloaded checksums.
redef ignore_checksums = T;
