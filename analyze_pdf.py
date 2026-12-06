import re
with open(r'C:\Users\User\Downloads\FYP Report SentriPi.pdf', 'rb') as f:
    data = f.read()

# Look for 38 pages mention
if b'38' in data:
    idx = data.find(b'38')
    context = data[idx-10:idx+30]
    print(f'Found 38 at context (raw bytes): {context}')
    # Try decoding with error handling
    try:
        print(f'Context decoded: {context.decode("latin-1")}')
    except Exception:
        print('Could not decode context with latin-1 either')

# Look for key terms - as bytes
terms = [b'FYP', b'SentriPi', b'SentryPi', b'objective', b'requirement', b'architecture',
         b'detection', b'IDS', b'Suricata', b'Snort', b'Nmap', b'vulnerability', b'anomaly',
         b'LLM', b'Qwen', b'dashboard', b'notifications', b'MITRE', b'backup', b'restore',
         b'encryption', b'retention', b'bridge', b'phase', b'objective', b'security',
         b'privacy', b'firewall', b'remediation', b'onboarding', b'OTA', b'OTA update',
         b'OTAU', b'GPG', b'SHA-256', b'deployment', b'hardware', b'Raspberry', b'Pi',
         b'LUKS', b'NVMe', b'nftables', b'dnsmasq', b'systemd', b'watchdog',
         b'recovery', b'rollback', b'audit', b'chain', b'encryption key',
         b'TOTP', b'MFA', b'ntfy', b'WhatsApp', b'SSE', b'Socket.IO',
         b'WebSocket', b'Layman', b'Pro', b' cold-start', b'cold start',
         b'contamination', b'cold start guard', b'cold start guard']

for term in terms:
    count = data.count(term)
    if count > 0:
        term_str = term.decode(errors='replace')
        print(f'Found "{term_str}": {count} times')

# Look for Phase numbers
phase_matches = re.findall(b'Phase [0-9]+', data)
print(f'Phase references: {phase_matches[:20]}')

# Look for section numbers / DEC references
section_matches = re.findall(b'section [0-9]+|DEC-[0-9]+', data, re.IGNORECASE)
print(f'Section/DEC references: {section_matches[:20]}')