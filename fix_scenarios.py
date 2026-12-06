#!/usr/bin/env python3
with open('src/sentrypi/sim/scenarios.py', 'r') as f:
    content = f.read()

# Fix 1: bulb_exfil - increase bytes_out and add clock_offset for SR-17
# Current (lines 244-258):
"""
            Scenario.from_dict(
                {
                    "name": "bulb_exfil",
                    "description": "The hallway bulb starts uploading 900 MB an hour (SR-01).",
                    "duration_s": 5400,
                    "devices": [
                        {
                            "key": "tv",
                            "mac": "B8:27:EB:11:22:33",
                            "ip": "192.168.50.11",
                            "hostname": "living-room-tv",
                            "vendor": "Samsung Electronics",
                            "device_class": "tv",
                            "known": True,
                            "phases": [{"bytes_out": 40000, "bytes_in": 2_500_000}],
                        },
                    ],
                },
            ),
"""

# Replace with fixed version - increase bytes_out and add clock_offset
content = content.replace(
    '''Scenario.from_dict(
                {
                    "name": "bulb_exfil",
                    "description": "The hallway bulb starts uploading 900 MB an hour (SR-01).",
                    "duration_s": 5400,
                    "devices": [
                        {
                            "key": "tv",
                            "mac": "B8:27:EB:11:22:33",
                            "ip": "192.168.50.11",
                            "hostname": "living-room-tv",
                            "vendor": "Samsung Electronics",
                            "device_class": "tv",
                            "known": True,
                            "phases": [{"bytes_out": 40000, "bytes_in": 2_500_000}],
                        },
                    ],
                ),
            ),
''',
    '''Scenario.from_dict(
                {
                    "name": "bulb_exfil",
                    "description": "The hallway bulb starts uploading 900 MB an hour (SR-01, SR-17).",
                    "duration_s": 5400,
                    "clock_offset_s": 3600,  # start at 1 AM so SR-17 (overnight bulk) can fire
                    "devices": [
                        {
                            "key": "tv",
                            "mac": "B8:27:EB:11:22:33",
                            "ip": "192.168.50.11",
                            "hostname": "living-room-tv",
                            "vendor": "Samsung Electronics",
                            "device_class": "tv",
                            "known": True,
                            "phases": [{"bytes_out": 200_000_000, "bytes_in": 2_500_000}],
                        },
                    ],
                },
            ),
'''
)

# Fix 2: arp_conflict - add clock_offset and ensure device_new event can fire
# Current (lines 376-384):
"""
            Scenario.from_dict(
                {
                    "name": "arp_conflict",
                    "description": "Two MACs claim one IP (SR-20).",
                    "duration_s": 600,
                    "extras": [
                        {"kind": "arp_conflict", "at_s": 120, "ip": "192.168.50.1",
                         "mac_a": "AA:BB:CC:DD:EE:01", "mac_b": "AA:BB:CC:DD:EE:02"}
                    ],
                    "devices": [
                        {
                            "key": "router",
                            "mac": "AA:BB:CC:DD:EE:01",
                            "ip": "192.168.50.1",
                            "hostname": "home-router",
                            "vendor": "Netgear",
                            "known": True,
                            "phases": [{"bytes_out": 10_000, "bytes_in": 10_000}],
                        }
                    ],
                },
            ),
"""

# Replace with fixed version - add clock_offset and ensure device_new can fire
content = content.replace(
    '''Scenario.from_dict(
                {
                    "name": "arp_conflict",
                    "description": "Two MACs claim one IP (SR-20).",
                    "duration_s": 600,
                    "extras": [
                        {"kind": "arp_conflict", "at_s": 120, "ip": "192.168.50.1",
                         "mac_a": "AA:BB:CC:DD:EE:01", "mac_b": "AA:BB:CC:DD:EE:02"}
                    ],
                    "devices": [
                        {
                            "key": "router",
                            "mac": "AA:BB:CC:DD:EE:01",
                            "ip": "192.168.50.1",
                            "hostname": "home-router",
                            "vendor": "Netgear",
                            "known": True,
                            "phases": [{"bytes_out": 10_000, "bytes_in": 10_000}],
                        }
                    ],
                },
            ),
''',
    '''Scenario.from_dict(
                {
                    "name": "arp_conflict",
                    "description": "Two MACs claim one IP (SR-05, SR-20, SR-21).",
                    "duration_s": 600,
                    "clock_offset_s": 0,  # start at midnight so SR-21 (new device overnight) can fire
                    "extras": [
                        {"kind": "arp_conflict", "at_s": 120, "ip": "192.168.50.1",
                         "mac_a": "AA:BB:CC:DD:EE:01", "mac_b": "AA:BB:CC:DD:EE:02"}
                    ],
                    "devices": [
                        {
                            "key": "router",
                            "mac": "AA:BB:CC:DD:EE:01",
                            "ip": "192.168.50.1",
                            "hostname": "home-router",
                            "vendor": "Netgear",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "phases": [{"bytes_out": 10_000, "bytes_in": 10_000}],
                        }
                    ],
                },
            ),
'''
)

with open('src/sentrypi/sim/scenarios.py', 'w') as f:
    f.write(content)
print('Scenario fixes applied')