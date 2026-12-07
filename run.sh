#!/bin/bash
# ArpSieve quickstart: fresh-machine install, tests, and the poisoned-pcap demo.
set -e
cd "$(dirname "$0")"
python3 -m pip install -r requirements.txt -q
python3 -m pytest -q
python3 arp_sieve.py -f samples/poisoned.pcap
