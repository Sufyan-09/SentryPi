import sys
sys.path.insert(0, 'src')
from sentrypi.services.zeek.adapter import SnortAdapter

class FakeSettings:
    def __init__(self):
        self.snort_enabled = True
        self.snort_binary = 'snort'
        self.snort_config = '/etc/snort/snort.conf'
        self.snort_alert_log = '/tmp/test_alert.json'
        self.snort_interface = None
        self.snort_daq = 'afpacket'
        self.snort_daq_dir = None
        self.snort_cpu_quota = '50%'
        self.snort_memory_max = '512M'

settings = FakeSettings()
adapter = SnortAdapter(settings)

raw = {
    'ts': '2024-01-15T10:30:45.123456Z',
    'rule': '1:1000001:1',
    'msg': 'Test alert',
    'priority': 3,
    'class': 'attempted-recon',
    'action': 'allowed',
    'proto': 'tcp',
    'src_ap': '192.168.1.10:12345',
    'dst_ap': '192.168.1.20:80',
    'dir': 'C2S',
}

detection = adapter._normalize(raw, 'conn.log')
ev = detection.alert.evidence
print('evidence keys:', list(ev.keys()))
print('evidence[src_ip]:', ev.get('src_ip'))
print('full evidence:', ev)