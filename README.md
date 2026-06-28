# nxmap

Network scanner — ports, subdomains, directories. Lightweight nmap + dirsearch alternative.

![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)

## Install

**Ubuntu / Debian / WSL**

```bash
sudo apt update && sudo apt install -y python3 && pip install dnspython && sudo curl -sSL https://raw.githubusercontent.com/nexxrt/nxmap/main/nxmap.py -o /usr/local/bin/nxmap && sudo chmod +x /usr/local/bin/nxmap
```

**Arch**

```bash
sudo pacman -S --noconfirm python && pip install dnspython && sudo curl -sSL https://raw.githubusercontent.com/nexxrt/nxmap/main/nxmap.py -o /usr/local/bin/nxmap && sudo chmod +x /usr/local/bin/nxmap
```

**macOS**

```bash
brew install python && pip install dnspython && sudo curl -sSL https://raw.githubusercontent.com/nexxrt/nxmap/main/nxmap.py -o /usr/local/bin/nxmap && sudo chmod +x /usr/local/bin/nxmap
```

## Usage

```bash
nxmap target.com                  full scan
nxmap target.com -p               top 158 ports
nxmap target.com -p 80,443        specific ports
nxmap target.com -p 1-1000        port range
nxmap target.com -s               subdomains
nxmap target.com -s -w list.txt   custom wordlist
nxmap target.com -d               directories (HTTPS + HTTP)
nxmap target.com -d --http        HTTP only
```

## Features

- TCP port scan with banner grabbing (SSH, HTTP, MySQL, etc.)
- Custom ports: single (`-p 80`), list (`-p 22,80,443`), range (`-p 1-1000`)
- Subdomain DNS bruteforce (94 built-in names, custom wordlists)
- Directory bruteforce over HTTP/HTTPS (77 built-in paths)
- Multi-threaded (configurable, default 50)
- Service version detection from banners

## Dependencies

- Python 3.8+
- `dnspython` (for subdomain scan — `pip install dnspython`)

No other deps — pure stdlib for everything else.

## Related

- [nxlookup](https://github.com/nexxrt/nxlookup) — domain & IP investigation
- [nxlookup-ui](https://github.com/nexxrt/nxlookup-ui) — desktop GUI
