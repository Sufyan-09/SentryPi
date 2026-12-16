---------------------------------------------------------------------------
-- SentryPi settings for Snort 3.
--
-- Snort 3 is configured in Lua. Keep the stock snort.lua that Snort installs and
-- load this file on top of it as a "tweak":
--
--   snort -c /usr/local/etc/snort/snort.lua --tweaks sentrypi ...
--
-- The stock snort.lua ends with `include(tweaks .. '.lua')`, so this file runs last
-- and its tables replace the stock ones. Install it next to snort.lua
-- (deploy/snort/README.md). Check the result with:
--
--   snort -c /usr/local/etc/snort/snort.lua --tweaks sentrypi -T
---------------------------------------------------------------------------

-- Home network. Override without editing this file through the environment, for
-- example Environment=SENTRYPI_HOME_NET=192.168.1.0/24 in a drop-in for snort.service.
SENTRYPI_HOME_NET = os.getenv('SENTRYPI_HOME_NET') or '[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8]'
default_variables.nets.HOME_NET = SENTRYPI_HOME_NET
for _, name in ipairs({ 'DNS_SERVERS', 'FTP_SERVERS', 'HTTP_SERVERS', 'SIP_SERVERS',
                        'SMTP_SERVERS', 'SQL_SERVERS', 'SSH_SERVERS', 'TELNET_SERVERS' }) do
    default_variables.nets[name] = SENTRYPI_HOME_NET
end

-- Rules. SentryPi's own rules always load; the Snort 3 community ruleset loads when
-- it has been downloaded (deploy/snort/README.md, "Rules").
SENTRYPI_RULE_DIR = os.getenv('SENTRYPI_RULE_DIR') or '/usr/local/etc/snort/rules'

local function readable(path)
    local f = io.open(path, 'r')
    if f then f:close() return true end
    return false
end

local rule_files = { SENTRYPI_RULE_DIR .. '/sentrypi.rules' }
local community = SENTRYPI_RULE_DIR .. '/snort3-community-rules/snort3-community.rules'
if readable(community) then
    table.insert(rule_files, community)
end

local includes = {}
for _, path in ipairs(rule_files) do
    table.insert(includes, 'include ' .. path)
end

ips =
{
    variables = default_variables,
    rules = table.concat(includes, '\n') .. '\n',  -- the parser needs the final newline
}

-- Alert output for SentryPi. SentryPi follows <logdir>/alert_json.txt (logdir is
-- Snort's -l option). The fields are what SentryPi's adapter reads: Snort's default
-- fields have no message, priority or classification, and no epoch time.
alert_json =
{
    file = true,
    limit = 16,  -- MB before Snort rolls the file over; SentryPi follows the new file
    fields = 'seconds timestamp action class dir dst_addr dst_ap dst_port gid iface ' ..
             'msg pkt_gen pkt_len priority proto rev rule service sid src_addr src_ap src_port',
}

-- Put the year in timestamps so they are unambiguous across New Year.
output = { show_year = true }
