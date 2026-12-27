# ReconX

A small Python TCP port scanner for learning network reconnaissance.

## Features

- Scans a selected TCP port range
- Finds open ports
- Attempts basic banner grabbing
- Uses Nmap service detection (`-sV`)
- Prints scan duration

## Requirements

- Python 3
- Nmap
- python-nmap

## Install

Fedora:

```bash
sudo dnf install nmap
python3 -m pip install -r requirements.txt
```

## Run

```bash
python3 reconx.py
```

Enter a target IP address or hostname and a port range when prompted.

## Scope

Use ReconX only on systems you own or have explicit permission to test.

## Limitations

This is a learning project. Banner grabbing may not work with every service, and service detection does not prove that a service is vulnerable.
