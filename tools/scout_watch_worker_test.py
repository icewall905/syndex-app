"""Exercise the worker without connecting to a router, scanner, or database."""
import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'hub'))
from scout_watch_worker import ROUTER, scan_device, tick


def xml(port_xml):
    return f'''<nmaprun><host><status state="up"/><address addr="198.51.100.26" addrtype="ipv4"/>
      <ports>{port_xml}</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'''


def collect(args, timeout):
    assert args[-1] == '198.51.100.26' and timeout in (160, 130)
    if '-sU' in args:
        return '<nmaprun>'
    return xml('''<port protocol="tcp" portid="443"><state state="open"/>
      <service name="https" product="Example &amp; sons" ostype="Linux"/></port>''')


networks = (ipaddress.ip_network('198.51.100.0/24'),)
claim = {'id': 42, 'addr': '198.51.100.26', 'mode': 'full'}
result = scan_device(claim, 'T2', 20, networks, collect)
assert result['up'] and result['parts'] == ['tcp'] and result['part_errors'] == ['udp: incomplete scan']
assert result['ports'] == [{'proto': 'tcp', 'port': 443, 'state': 'open', 'service': 'https', 'product': 'Example & sons',
                           'extra': 'Linux'}]
assert result['os'] == 'Linux' and result['os_accuracy'] == 85
assert not scan_device({**claim, 'addr': '192.0.2.1'}, 'T2', 20, networks, collect)['up']
assert not scan_device(claim, 'T2', 20, networks, lambda *_: xml('').replace('<ports></ports>', ''))['up']
assert tick(lambda _: {'go': False}, None, None) == {'status': 'standby'}

requests = []


def action(payload):
    requests.append(payload)
    if payload['action'] == 'start':
        return {'go': True, 'router': ROUTER}
    if payload['action'] == 'ingest':
        assert len(payload['obs']['hosts']) == 1 and payload['router'] == ROUTER
        return {'seen': 1, 'scans': [claim], 'rate': 20, 'timing': 'T2'}
    assert payload['action'] == 'finish' and payload['scan_id'] == claim['id']
    assert payload['run_id'] == requests[1]['run_id'] and payload['obs'] == result
    return {'state': 'done'}


responses = iter(('==ARP\n(198.51.100.26) a:b:c:d:e:f\n==KEA\n==END\n', None))
report = tick(action, lambda _: next(responses), lambda *_: result)
assert [request['action'] for request in requests] == ['start', 'ingest', 'finish']
assert report['status'] == 'partial' and report['scan'] == 'done' and report['seen'] == 1
assert '198.51.100.26' not in str(report)
print('Scout Watch worker handles standby, scan ownership, incomplete evidence, and scan target bounds.')
