#!/usr/bin/env python3
"""Capture one nightly Scout evidence batch without writing inventory."""
import argparse
from ipaddress import IPv4Network, ip_network
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from scout_nightly_replay import ROUTER_READS, native_preview
from siteconf import get


def capture(networks, include_wireguard, sweep, read_router):
    """Collect at the existing sweep rate and timestamp once all sources return."""
    reads = ROUTER_READS if include_wireguard else ROUTER_READS[:1]
    sweeps = [sweep(f'nmap -sn -T3 --max-rate 50 {network} -oX -') for network in networks]
    router = {source: read_router(script) for source, _, script in reads}
    return {'timestamp': time.time(), 'networks': [str(network) for network in networks],
            'include_wireguard': include_wireguard, 'sweeps': sweeps, 'router': router}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lan', action='append', type=IPv4Network, default=[], metavar='CIDR', dest='lan_ranges',
                        help='LAN range from the nightly Scout plan, repeat for each range')
    parser.add_argument('--wireguard', action='store_true', help='include passive WireGuard evidence')
    parser.add_argument('--output', type=Path, required=True, help='new private capture file')
    args = parser.parse_args()
    if not (args.lan_ranges or args.wireguard):
        parser.error('Pass at least one --lan or --wireguard.')
    allowed = [net for value in get('site.networks', [])
               if (net := ip_network(value)).version == 4]
    if any(not any(net.subnet_of(scope) for scope in allowed) for net in args.lan_ranges):
        parser.error('Each LAN CIDR must be inside site.networks.')
    if len(set(args.lan_ranges)) != len(args.lan_ranges):
        parser.error('List each LAN CIDR only once.')

    from topology_refresh import JUMP, LOCAL, ROUTER

    if not JUMP or not ROUTER:
        parser.error('Configure the jumphost and router before capturing evidence.')

    def ssh(options, target, command, timeout, script=None):
        try:
            process = subprocess.run(
                ['ssh', *options, '--', target, command], input=script or '',
                text=True, errors='strict', capture_output=True, timeout=timeout,
            )
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            return {'code': 1, 'stdout': '', 'stderr': 'SSH evidence unavailable'}
        return {'code': process.returncode, 'stdout': process.stdout, 'stderr': process.stderr}

    def sweep(command):
        return ssh(['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
                    '-o', 'StrictHostKeyChecking=yes'], JUMP, command, 200)

    def read_router(script):
        result = ssh(LOCAL[1:] + ['-o', 'StrictHostKeyChecking=yes'],
                     f'root@{ROUTER}', 'sh -s', 20, script)
        return result['stdout'] if result['code'] == 0 and not result['stderr'] else ''

    try:
        # Reserve the file before contacting the lab. Exclusive creation also rejects symlinks.
        with os.fdopen(os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as stream:
            evidence = capture(args.lan_ranges, args.wireguard, sweep, read_router)
            json.dump(evidence, stream)
            stream.write('\n')
        report = native_preview(evidence)
    except (OSError, TypeError, ValueError):
        print('Nightly Scout capture could not be completed or validated.', file=sys.stderr)
        return 1
    print(json.dumps(report))
    return 0


if __name__ == '__main__':
    sys.exit(main())
