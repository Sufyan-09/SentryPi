#!/usr/bin/env python3
with open('src/sentrypi/sim/scenarios.py', 'r') as f:
    content = f.read()
# Check current state
if 'bytes_out\": 40000' in content:
    print('bulb_exfil has old bytes_out: 40000')
else:
    print('bulb_exfil does not have old bytes_out: 40000')
    
if 'known\": True' in content[:2000]:
    print('arp_conflict has known: True')
else:
    print('arp_conflict does not have known: True')