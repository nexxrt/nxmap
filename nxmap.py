#!/root/nexxlookup/.venv/bin/python3
"""
nxmap — network scanner: ports, subdomains, directories.
Usage: nxmap target.com [--ports] [--subdomains] [--dirs] [--threads 50]
"""

import socket
import ssl
import sys
import re
import concurrent.futures
import argparse
import time
from urllib.parse import urlparse

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

# ═══ Colors ═══
C = {"R": "\033[0m", "B": "\033[1m", "D": "\033[2m",
     "r": "\033[31m", "g": "\033[32m", "y": "\033[33m",
     "b": "\033[34m", "c": "\033[36m", "m": "\033[35m"}
def clr(c, t): return f"{C.get(c,'')}{t}{C['R']}"

# ═══ Data ═══
TOP_PORTS = [
    21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,
    8443,8888,9090,5432,6379,27017,11211,25,587,465,1433,1521,2049,2121,8000,8008,
    8081,8443,8880,9000,9091,9200,9300,10000,27017,28017,5000,5001,6000,7000,8009,
    81,82,83,84,85,88,389,636,873,1080,1099,1433,1521,2049,2100,2222,2375,2376,
    3000,3128,3260,3306,3389,4000,4100,4242,4444,4567,4848,5000,5222,5269,5353,
    5357,5432,5555,5632,5672,5800,5900,5984,6000,6082,6379,6666,6881,7000,7077,
    7443,7474,7547,8000,8001,8008,8010,8042,8069,8080,8081,8083,8086,8087,8088,
    8089,8090,8123,8161,8181,8200,8333,8443,8500,8530,8531,8600,8649,8787,8834,
    8880,8888,8983,9000,9001,9043,9060,9080,9090,9091,9100,9160,9191,9200,9292,
    9443,9530,9600,9696,9800,9876,9999,10000,10001,10010,10050,10051,10100,10200,
]

COMMON_SUBDOMAINS = [
    "www","mail","ftp","localhost","webmail","smtp","pop","ns1","ns2","m","mobile",
    "blog","shop","api","dev","staging","test","admin","portal","cdn","remote","vpn",
    "dns","dns1","dns2","news","secure","wiki","images","img","static","media","files",
    "support","help","status","forum","community","store","pay","billing","docs","doc",
    "apps","app","login","auth","signin","signup","account","my","dashboard","panel",
    "cpanel","webdisk","whm","web","s1","s2","s3","server","gateway","gw","proxy",
    "ns3","ns4","beta","demo","old","new","backup","db","mysql","sql","monitor",
    "git","svn","jenkins","ci","jira","confluence","kibana","grafana","prometheus",
    "ntp","ldap","kerberos","sip","xmpp","irc","chat","calendar","video","stream",
]

COMMON_DIRS = [
    "admin","login","wp-admin","wp-login","administrator","panel","dashboard",
    ".git","config","backup","bak","old","test","dev","staging","api","v1","v2",
    "robots.txt","sitemap.xml","crossdomain.xml",".env","readme.html","install",
    "phpinfo.php","info.php","status","server-status","server-info","console",
    "upload","uploads","images","img","css","js","static","assets","files",
    "download","downloads","tmp","temp","logs","log","backups","db","database",
    ".git/config",".svn","WEB-INF","web.config",".htaccess",".htpasswd","wp-content",
    "wp-includes","wp-json","xmlrpc.php","cron.php","cron","shell","cmd","exec",
    "phpmyadmin","pma","mysql","sql","dbadmin","pgadmin","phppgadmin",
    "swagger","api-docs","graphql","actuator","health","metrics","env",
]

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB", 9200: "Elasticsearch",
}


# ═══ Port Scanner ═══

def banner_grab(host: str, port: int, timeout: float = 3.0) -> str:
    """Try to grab a banner from an open port."""
    probes = {
        80: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
        443: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
        21: None, 22: None, 25: None, 110: None, 143: None,
    }
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        if port in (80, 8080, 8000, 8888):
            s.sendall(probes.get(80, b"").replace(b"%s", host.encode()))
        elif port in (443, 8443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                s = ctx.wrap_socket(s, server_hostname=host)
                s.sendall(probes.get(443, b"").replace(b"%s", host.encode()))
            except Exception:
                s.close()
                return ""
        else:
            s.settimeout(timeout)
            try:
                banner = s.recv(1024)
                s.close()
                return banner.decode(errors="replace").strip()[:80]
            except Exception:
                s.close()
                return ""
        s.settimeout(timeout)
        try:
            resp = b""
            while True:
                chunk = s.recv(256)
                if not chunk: break
                resp += chunk
                if len(resp) > 500: break
            s.close()
            text = resp.decode(errors="replace")
            m = re.search(r'(?i)^Server:\s*(.+)', text, re.MULTILINE)
            if m: return m.group(1).strip()
            return text.split("\n")[0][:80]
        except Exception:
            s.close()
            return ""
    except Exception:
        return ""


def scan_port(args: tuple) -> dict:
    """Scan a single port. Returns result dict or None."""
    host, port, timeout, grab = args
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        service = SERVICES.get(port, "")
        banner = ""
        if grab and port in (21, 22, 25, 80, 110, 143, 443, 3306, 5432, 6379, 8080, 8443):
            banner = banner_grab(host, port, timeout)
        return {"port": port, "open": True, "service": service, "banner": banner}
    except Exception:
        return None


def scan_ports(host: str, ports: list, threads: int = 50, timeout: float = 2.0, grab: bool = True) -> list:
    """Scan multiple ports in parallel."""
    results = []
    total = len(ports)
    print(f"\n{clr('c', '── Port Scan')} — {total} ports, {threads} threads\n")
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(scan_port, (host, p, timeout, grab)): p for p in ports}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            done += 1
            r = future.result()
            if r:
                results.append(r)
                svc = f" [{r['service']}]" if r['service'] else ""
                banner = f" — {r['banner'][:60]}" if r.get('banner') else ""
                print(f"  {clr('g', str(r['port']) + '/tcp'):20s} {clr('g', 'open')}{svc}{banner}")
            if done % 50 == 0:
                print(f"  {clr('D', f'... {done}/{total}')}")
    results.sort(key=lambda x: x['port'])
    print(f"\n  {clr('g', str(len(results)))} open ports found\n")
    return results


# ═══ Subdomain Scanner ═══

def _dns_lookup(name: str) -> list:
    if not HAS_DNS: return []
    try:
        return [str(r) for r in dns.resolver.resolve(name, "A")]
    except Exception:
        return []


def scan_subdomains(domain: str, wordlist: list, threads: int = 30) -> list:
    """DNS bruteforce subdomains."""
    results = []
    total = len(wordlist)
    print(f"\n{clr('c', '── Subdomain Scan')} — {total} names, {threads} threads\n")
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {}
        for sub in wordlist:
            name = f"{sub}.{domain}"
            futures[pool.submit(_dns_lookup, name)] = sub
        done = 0
        for future in concurrent.futures.as_completed(futures):
            done += 1
            sub = futures[future]
            ips = future.result()
            if ips:
                results.append({"subdomain": f"{sub}.{domain}", "ips": ips})
                name = f"{sub}.{domain}"
                print(f"  {clr('g', name):60s} {', '.join(ips)}")
            if done % 20 == 0:
                print(f"  {clr('D', f'... {done}/{total}')}")
    results.sort(key=lambda x: x['subdomain'])
    print(f"\n  {clr('g', str(len(results)))} subdomains found\n")
    return results


# ═══ Directory Scanner ═══

def _check_dir(args: tuple) -> dict:
    host, port, ssl_enabled, path, timeout = args
    proto = "https" if ssl_enabled else "http"
    url = f"{proto}://{host}:{port}{path}"
    try:
        ctx = ssl.create_default_context() if ssl_enabled else None
        if ctx:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s = socket.create_connection((host, port), timeout=timeout)
        if ctx:
            s = ctx.wrap_socket(s, server_hostname=host)
        req = f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n"
        s.sendall(req.encode())
        resp = b""
        while True:
            chunk = s.recv(1024)
            if not chunk: break
            resp += chunk
            if b"\r\n\r\n" in resp: break
        s.close()
        status = int(resp.split(b"\r\n")[0].split()[1])
        size = len(resp)
        return {"path": path, "status": status, "size": size}
    except Exception:
        return {}


def scan_directories(host: str, port: int = 443, ssl_enabled: bool = True,
                     wordlist: list = None, threads: int = 30, timeout: float = 5.0) -> list:
    """HTTP directory bruteforce."""
    if wordlist is None:
        wordlist = COMMON_DIRS
    results = []
    total = len(wordlist)
    proto = "https" if ssl_enabled else "http"
    print(f"\n{clr('c', '── Directory Scan')} — {total} paths, {threads} threads, {proto}://{host}:{port}\n")
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(_check_dir, (host, port, ssl_enabled, p, timeout)): p for p in wordlist}
        done = 0
        for future in concurrent.futures.as_completed(futures):
            done += 1
            r = future.result()
            if r and r['status'] in (200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500, 502, 503):
                code = r['status']
                color = 'g' if code == 200 else 'y' if code in (301, 302, 403) else 'r' if code < 500 else 'r'
                results.append(r)
                size = r['size']
                print(f"  {clr(color, str(code)):8s} {r['path']:40s} {clr('D', f'{size}b')}")
            if done % 50 == 0:
                print(f"  {clr('D', f'... {done}/{total}')}")
    results.sort(key=lambda x: x['path'])
    print(f"\n  {clr('g', str(len(results)))} directories found\n")
    return results


# ═══ Main ═══

def main():
    parser = argparse.ArgumentParser(
        description="nxmap — network scanner (ports, subdomains, directories)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  nxmap example.com                       full scan
  nxmap example.com -p                    ports only
  nxmap example.com -p 80,443             specific ports
  nxmap example.com -p 1-1000             port range
  nxmap example.com -s                    subdomains only
  nxmap example.com -s -w subdomains.txt  custom wordlist
  nxmap example.com -d                    dirs (HTTPS + HTTP)
  nxmap example.com -d --http             dirs over HTTP only
  nxmap 192.168.1.1 -p 22,80,443         IP scan"""
    )
    parser.add_argument("target", help="target host or domain")
    parser.add_argument("-p", "--ports", nargs="?", const="default", help="port scan: -p (top 158), -p 80, -p 1-1000")
    parser.add_argument("-s", "--subdomains", action="store_true", help="subdomain bruteforce")
    parser.add_argument("-d", "--dirs", action="store_true", help="directory bruteforce")
    parser.add_argument("-w", "--wordlist", type=str, help="custom wordlist for -s or -d")
    parser.add_argument("-t", "--threads", type=int, default=50, help="threads (default: 50)")
    parser.add_argument("--timeout", type=float, default=3.0, help="timeout in seconds (default: 3)")
    parser.add_argument("--http", action="store_true", help="dir scan over HTTP only")
    parser.add_argument("--https", action="store_true", help="dir scan over HTTPS only")
    args = parser.parse_args()

    target = re.sub(r'^https?://', '', args.target).split('/')[0].split(':')[0]

    # Parse ports
    port_list = TOP_PORTS
    if args.ports and args.ports != "default":
        port_list = []
        for part in args.ports.split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = part.split("-", 1)
                port_list.extend(range(int(lo), int(hi) + 1))
            else:
                port_list.append(int(part))

    # Determine modules
    explicit = args.ports is not None or args.subdomains or args.dirs
    do_ports = args.ports is not None if explicit else True
    do_subs = args.subdomains if explicit else True
    do_dirs = args.dirs if explicit else True

    # Wordlists
    sub_wordlist = COMMON_SUBDOMAINS
    dir_wordlist = COMMON_DIRS
    if args.wordlist:
        try:
            with open(args.wordlist) as f:
                wl = [l.strip() for l in f if l.strip() and not l.startswith("#")]
            if do_subs: sub_wordlist = wl
            if do_dirs: dir_wordlist = wl
        except FileNotFoundError:
            print(clr('r', f"Wordlist not found: {args.wordlist}"))
            sys.exit(1)

    # Dir scan: HTTP, HTTPS, or both
    dir_protos = []
    if args.http: dir_protos.append(("http", 80))
    elif args.https: dir_protos.append(("https", 443))
    else: dir_protos = [("https", 443), ("http", 80)]

    print(f"\n{clr('c', '╔══════════════════════════════════╗')}")
    print(f"{clr('c', '║')}  {clr('B', 'nxmap')} — network scanner   {clr('c', '║')}")
    print(f"{clr('c', '╚══════════════════════════════════╝')}")
    print(f"\n  Target: {clr('g', target)}")
    parts = []
    if do_ports: parts.append(f"ports ({len(port_list)})")
    if do_subs: parts.append(f"subdomains ({len(sub_wordlist)})")
    if do_dirs: parts.append(f"directories ({len(dir_wordlist)})")
    print(f"  Modules: {', '.join(parts)}")
    print()

    t0 = time.time()

    if do_ports:
        scan_ports(target, port_list, args.threads, args.timeout)

    if do_subs:
        if not HAS_DNS:
            print(clr('r', "  pip install dnspython — skipping\n"))
        else:
            scan_subdomains(target, sub_wordlist, args.threads)

    if do_dirs:
        for proto, port in dir_protos:
            scan_directories(target, port, proto == "https", dir_wordlist, args.threads, args.timeout)

    print(f"{clr('D', f'Done in {time.time() - t0:.1f}s')}")


if __name__ == "__main__":
    main()
