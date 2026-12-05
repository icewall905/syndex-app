#!/usr/bin/env python3
"""Run one native Scout Watch tick from the configured jumphost."""
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener
from xml.etree import ElementTree

from siteconf import get
from topology_refresh import LOCAL, ROUTER, run_ssh
from scout_watch import collect_router

SCAN_OUTPUT_LIMIT = 512 * 1024
DISCOVERY_SCRIPTS = 'nbstat,dns-service-discovery,upnp-info'


def scan_args(scan, timing, rate, networks):
    addr = ipaddress.IPv4Address(scan['addr'])
    if not any(addr in network and addr not in (network.network_address, network.broadcast_address)
               for network in networks):
        raise ValueError('scan target is outside configured networks')
    mode = scan['mode']
    if mode not in ('tcp', 'os', 'full') or timing not in ('T2', 'T3') or type(rate) is not int or not 5 <= rate <= 50:
        raise ValueError('invalid scan settings')
    tcp_mode = ['-sT'] if mode == 'tcp' else ['-sS', '-O', '--osscan-limit']
    common = ['-' + timing, '--max-retries', '1', '-Pn', '-oX', '-']
    yield 'tcp', ['/usr/bin/nmap', *tcp_mode, '-sV', '--version-light', '--top-ports', '200',
                  '--max-rate', str(rate), '--host-timeout', '150s', *common, str(addr)], 160
    if mode == 'full':
        yield 'udp', ['/usr/bin/nmap', '-sU', '-p', '53,67,123,137,161,1900,5353', '--script', DISCOVERY_SCRIPTS,
                      '--max-rate', str(min(rate, 10)), '--host-timeout', '120s', '-n', *common, str(addr)], 130


def scan_output(args, timeout):
    with tempfile.TemporaryFile() as output:
        subprocess.run(args, stdout=output, stderr=subprocess.DEVNULL, timeout=timeout, check=True)
        output.seek(0)
        raw = output.read(SCAN_OUTPUT_LIMIT + 1)
    if len(raw) > SCAN_OUTPUT_LIMIT:
        raise ValueError('scan output exceeds limit')
    return raw


def parse_scan_part(raw, addr):
    root = ElementTree.fromstring(raw)
    finished = root.find('runstats/finished')
    if root.tag != 'nmaprun' or finished is None or finished.get('exit') != 'success':
        raise ValueError('unfinished scan output')
    host = root.find('host')
    if host is None or not any(a.get('addr') == addr for a in host.findall('address')):
        raise ValueError('scan did not return the claimed host')
    state = host.find('status')
    if state is None or state.get('state') != 'up' or host.find('ports') is None or host.get('timedout') == 'true':
        raise ValueError('scan did not complete for this host')
    return host


def add_names(obs, host):
    for script in host.findall('hostscript/script') + host.findall('ports/port/script'):
        output = script.get('output', '')
        if script.get('id') == 'nbstat':
            match = re.search(r'NetBIOS name:\s*([^,\s]+)', output)
            if match and match[1] != '<unknown>':
                obs['names']['netbios'] = match[1]
        if script.get('id') == 'upnp-info':
            if match := re.search(r'\bName:\s*([^\n]+)', output):
                obs['names']['upnp'] = match[1].strip()[:120]
            model = re.findall(r'(?:Manufacturer|Model (?:Descr|Name)):\s*([^\n]+)', output)
            if model:
                obs['names']['upnp_model'] = ' '.join(text.strip() for text in model)[:160]
        if script.get('id') == 'dns-service-discovery':
            services = re.findall(r'^\s*(\d+/(?:tcp|udp))\s+([\w.-]+)', output, re.MULTILINE)
            obs['mdns_services'].extend(' '.join(fields) for fields in services)
            del obs['mdns_services'][20:]


def add_scan_part(obs, host, part):
    obs['parts'].append(part)
    obs['up'] = True
    for address in host.findall('address'):
        if address.get('addrtype') == 'mac' and address.get('addr'):
            obs['mac'] = address.get('addr').lower()
            if address.get('vendor'):
                obs['vendor'] = address.get('vendor')
    if not obs.get('hostname') and (hostname := host.find('hostnames/hostname')) is not None:
        obs['hostname'] = hostname.get('name')
    for port in host.findall('ports/port'):
        state = port.find('state')
        if port.get('protocol') != part or state is None or state.get('state') != 'open':
            continue
        row = {'proto': part, 'port': int(port.attrib['portid']), 'state': 'open'}
        service = port.find('service')
        if service is not None:
            for field, attr in (('service', 'name'), ('product', 'product'), ('version', 'version')):
                if service.get(attr):
                    row[field] = service.get(attr)
            extra = '; '.join(value for field in ('extrainfo', 'devicetype', 'ostype') if (value := service.get(field)))
            if extra:
                row['extra'] = extra
            if service.get('ostype') and not obs.get('ostype'):
                obs['ostype'] = service.get('ostype')
        obs['ports'].append(row)
    if not obs.get('os') and (os_match := host.find('os/osmatch')) is not None:
        obs.update(os=os_match.get('name'), os_accuracy=int(os_match.get('accuracy', '0')))
    add_names(obs, host)


def scan_device(scan, timing, rate, networks, collect=scan_output):
    obs = {'ports': [], 'names': {'mdns': []}, 'parts': [], 'up': False, 'mdns_services': []}
    errors = []
    try:
        commands = list(scan_args(scan, timing, rate, networks))
    except (KeyError, ValueError):
        return {'up': False, 'error': 'invalid Scout scan plan'}
    for part, args, timeout in commands:
        try:
            host = parse_scan_part(collect(args, timeout), scan['addr'])
            # Stage each part in isolation. Failed output must not mark known ports gone.
            partial = {'ports': [], 'names': {}, 'parts': [], 'mdns_services': []}
            add_scan_part(partial, host, part)
        except (OSError, KeyError, ValueError, subprocess.SubprocessError, ElementTree.ParseError):
            errors.append(part + ': incomplete scan')
            continue
        for key in ('mac', 'vendor', 'hostname', 'ostype', 'os', 'os_accuracy'):
            if key in partial and not obs.get(key):
                obs[key] = partial[key]
        obs['up'] = True
        obs['parts'].append(part)
        obs['ports'].extend(partial['ports'])
        obs['names'].update(partial['names'])
        obs['mdns_services'].extend(partial['mdns_services'])
    if not obs.get('os') and obs.get('ostype'):
        obs.update(os=obs['ostype'], os_accuracy=85)
    if not obs['up']:
        obs['error'] = ' | '.join(errors)
    elif errors:
        obs['part_errors'] = errors
    return obs


def tick(action, read, scan):
    start = action({'action': 'start'})
    if not start['go']:
        return {'status': 'standby'}
    if start['router'] != ROUTER:
        raise ValueError('Scout Watch router differs from the worker configuration')
    obs, sources = collect_router(read)
    if not any(source['status'] == 'ok' for source in sources.values()):
        raise ValueError('Scout Watch could not read either router source')
    run = {'run_id': 'native-watch:' + uuid.uuid4().hex}
    result = action({**run, 'action': 'ingest', 'router': ROUTER, 'obs': obs})
    if result.get('skipped'):
        return {'status': 'standby'}
    report = {'status': 'ok' if all(source['status'] == 'ok' for source in sources.values()) else 'partial',
              'seen': result['seen'], 'sources': sources, 'scan': 'none'}
    for claim in result['scans']:
        observation = scan(claim, result['timing'], result['rate'])
        finished = action({**run, 'action': 'finish', 'scan_id': claim['id'], 'obs': observation})
        report['scan'] = finished.get('state', 'skipped')
    return report


def main():
    hub = urlsplit('ssh://' + get('hub.ssh')).hostname
    host = '[' + hub + ']' if ':' in hub else hub
    url = f"http://{host}:{get('hub.port')}/internal/scout-watch"
    token = os.environ['LAB_TOKEN']
    networks = tuple(map(ipaddress.ip_network, get('site.networks')))
    opener = build_opener(ProxyHandler({}))

    def action(body):
        req = Request(url, json.dumps(body, ensure_ascii=False).encode(),
                      headers={'X-Lab-Token': token, 'Content-Type': 'application/json'})
        with opener.open(req, timeout=15) as response:
            result = json.load(response)
        if result.get('error') or result.get('ok') is False:
            raise ValueError('Scout Watch database action failed')
        return result

    def read(script):
        return run_ssh(LOCAL, ROUTER, 'root', 'sh -s', timeout=20, stdin=script)

    try:
        print(json.dumps(tick(action, read, lambda claim, timing, rate: scan_device(claim, timing, rate, networks))))
    except (OSError, ValueError, KeyError) as error:
        print(f'Scout Watch tick failed ({type(error).__name__})', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
