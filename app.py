from flask import Flask, render_template, request, Response, jsonify
import threading
import queue
import sys
import io
import json
import time
import uuid
import os

# Fix Windows console encoding for Unicode characters
if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

app = Flask(__name__)

# Store active scans
scans = {}


class ScanCapture(io.StringIO):
    """Captures print output and puts it in a queue"""
    def __init__(self, q):
        super().__init__()
        self.q = q

    def write(self, msg):
        if msg.strip():
            # Strip ANSI color codes
            import re
            clean = re.sub(r'\x1b\[[0-9;]*m', '', msg)
            if clean.strip():
                # Safely encode for Windows
                safe_msg = clean.strip().encode('ascii', errors='replace').decode('ascii')
                self.q.put({"type": "log", "message": safe_msg})
        return len(msg)

    def flush(self):
        pass


def run_scan(scan_id, target, mode="1", custom_modules=None, is_guard=False, guard_run=0):
    """
    Main background task for scanning.
    Emits progress and results via SSE using queue.
    """
    q = scans[scan_id]["queue"]
    scans[scan_id]["status"] = "running"
    wordlist_dir = "wordlists"

    # Custom module selection — if mode is "3" (Custom) and modules specified
    enabled_modules = None
    if mode == "3" and custom_modules:
        enabled_modules = set(custom_modules)

    def mod_enabled(mod_name):
        """Check if a module should run (always True unless Custom mode with specific selection)"""
        if enabled_modules is None:
            return True
        return mod_name in enabled_modules

    def emit(msg_type, data):
        q.put({"type": msg_type, **data})

    old_stdout = sys.stdout
    sys.stdout = ScanCapture(q)

    try:
        from urllib.parse import urlparse
        import requests as req

        if not target.startswith("http"):
            target_url = "http://" + target
        else:
            target_url = target

        parsed = urlparse(target_url)
        domain = parsed.netloc

        # ═══ Init DB + Alerter ═══
        from core.results_db import ResultsDB
        from core.realtime_alerter import RealtimeAlerter

        db = ResultsDB(domain)
        alerter = RealtimeAlerter()

        if alerter.is_ready():
            emit("log", {"message": "🔔 Telegram alerts ENABLED — new items will be sent in real-time"})

        emit("progress", {"step": 1, "total": 35, "label": "Initializing target..."})

        # ─── Step 0: Target Profiling ───
        target_profile = {}
        try:
            emit("step", {"name": "Target Profiling", "icon": "profile"})
            from core.target_profiler import TargetProfiler
            profiler = TargetProfiler(domain, live_hosts=[target_url])
            target_profile = profiler.run()
            emit("result", {
                "key": "target_profile",
                "value": target_profile.get("framework", "Unknown"),
                "items": profiler.get_flat_results()
            })
        except Exception as e:
            emit("log", {"message": f"[!] Target profiling error: {e}"})
        emit("info", {"key": "domain", "value": domain})

        # ─── Step 1: Subdomain Enum (Multi-Source) ───
        subdomains = []
        if mod_enabled("subdomains"):
            emit("step", {"name": "DNS Enumeration", "icon": "dns"})
            sub_wordlist = os.path.join(wordlist_dir, "subdomains.txt")

            # Run DNS brute-force + Passive sources in parallel
            dns_results = []
            passive_results = []

            def _run_dns():
                nonlocal dns_results
                if os.path.exists(sub_wordlist):
                    from core.dns_enum import SubdomainEnumerator
                    dns_enum = SubdomainEnumerator(domain, sub_wordlist, threads=50)
                    dns_results = dns_enum.run()

            def _run_passive():
                nonlocal passive_results
                from core.passive_enum import PassiveSubdomainCollector
                collector = PassiveSubdomainCollector(domain)
                passive_results = collector.run()

            t_dns = threading.Thread(target=_run_dns, daemon=True)
            t_passive = threading.Thread(target=_run_passive, daemon=True)
            t_dns.start()
            t_passive.start()
            t_dns.join(timeout=60)
            t_passive.join(timeout=40)

            subdomains = list(set(dns_results + passive_results))

            if not subdomains:
                subdomains = [domain]

            # 🔥 DIFF: find new subdomains
            new_subs = db.diff({"subdomains": subdomains})["subdomains"]
            emit("result", {
                "key": "subdomains", "value": len(subdomains),
                "items": subdomains[:20],
                "new_items": new_subs[:20], "new_count": len(new_subs)
            })

            # 🔔 ALERT: new subdomains
            if new_subs:
                alerter.alert_new_items(domain, "subdomains", new_subs)
        else:
            subdomains = [domain]

        # ─── Step 1.5: TLS Intelligence ───
        tls_results = {}
        if mod_enabled("subdomains") or mod_enabled("vuln_intel") or mod_enabled("tls_intel"):
            emit("step", {"name": "TLS/SSL Intelligence", "icon": "tls"})
            emit("progress", {"step": 2, "total": 35, "label": "Analyzing TLS certificates..."})
            try:
                from core.tls_intelligence import TLSIntelligence
                tls_scanner = TLSIntelligence(subdomains[:30])
                tls_results = tls_scanner.run()

                # Merge new subdomains from SANs
                new_from_tls = tls_scanner.get_new_subdomains(subdomains)
                if new_from_tls:
                    subdomains = list(set(subdomains + new_from_tls))
                    emit("log", {"message": f"🔐 TLS SANs added {len(new_from_tls)} new subdomains"})

                emit("result", {
                    "key": "tls_intel",
                    "value": len(tls_results.get("sans", [])),
                    "items": tls_scanner.get_flat_results()[:20]
                })
            except Exception as e:
                emit("log", {"message": f"[!] TLS Intelligence error: {e}"})

        emit("progress", {"step": 3, "total": 35, "label": "Probing live hosts..."})

        # ─── Step 2: Live Hosts ───
        live_hosts = []
        if mod_enabled("subdomains") or mod_enabled("port_scan") or mod_enabled("crawl") or mod_enabled("vuln_intel") or mod_enabled("screenshots") or mod_enabled("cloud") or mod_enabled("api_discovery") or mod_enabled("osint") or mod_enabled("js_analysis"):
            emit("step", {"name": "HTTP Probing", "icon": "http"})
            from core.http_probe import LiveHostProbe
            probe = LiveHostProbe(subdomains, threads=50)
            live_hosts = probe.run()

            if not live_hosts:
                live_hosts = [target_url]

            # 🔥 DIFF
            new_hosts = db.diff({"live_hosts": live_hosts})["live_hosts"]
            emit("result", {
                "key": "live_hosts", "value": len(live_hosts),
                "items": live_hosts[:100],
                "new_items": new_hosts[:20], "new_count": len(new_hosts)
            })

            if new_hosts:
                alerter.alert_new_items(domain, "live_hosts", new_hosts)
        else:
            live_hosts = [target_url]

        # ─── Step 2.5: Port Scanning ───
        port_results = []
        if mod_enabled("port_scan"):
            emit("step", {"name": "Port Scanning", "icon": "port"})
            emit("progress", {"step": 3, "total": 23, "label": "Scanning ports..."})

            from core.port_scanner import PortScanner
            port_scanner = PortScanner(subdomains[:50])  # Limit for performance
            port_scan_raw = port_scanner.run()
            port_results = port_scanner.get_flat_results()

            # Add HTTP targets discovered from port scan
            extra_http = port_scanner.get_http_targets()
            if extra_http:
                for h in extra_http:
                    if h not in live_hosts:
                        live_hosts.append(h)
                emit("log", {"message": f"🔌 Port scan found {len(extra_http)} additional HTTP targets"})

            emit("result", {
                "key": "ports", "value": len(port_results),
                "items": port_results[:30]
            })

        emit("progress", {"step": 4, "total": 23, "label": "Crawling + collecting historical URLs..."})

        # ─── Run Multi-Source URLs + Crawling in PARALLEL ───
        urls = []
        js_files = []
        if mod_enabled("crawl") or mod_enabled("js_analysis") or mod_enabled("param_discovery") or mod_enabled("sourcemaps"):
            emit("step", {"name": "Web Crawling + URL Collection", "icon": "crawl"})

            depth = 2 if mode == "1" else 3
            pages = 100 if mode == "1" else 200

            historical_urls = []
            crawl_results = {}

            def _run_url_collector():
                nonlocal historical_urls
                from core.url_collector import MultiSourceURLCollector
                collector = MultiSourceURLCollector(domain)
                historical_urls = collector.run()

            def _run_crawler():
                nonlocal crawl_results
                from core.crawler import WebCrawler
                crawler = WebCrawler(live_hosts, max_depth=depth, max_pages=pages)
                crawl_results = crawler.crawl()

            t_urls = threading.Thread(target=_run_url_collector, daemon=True)
            t_crawler = threading.Thread(target=_run_crawler, daemon=True)
            t_urls.start()
            t_crawler.start()
            t_urls.join(timeout=90)
            t_crawler.join(timeout=90)

            urls = list(set(crawl_results.get("urls", []) + historical_urls))
            js_files = crawl_results.get("javascript", [])

            # 🔥 DIFF js_files
            new_js = db.diff({"js_files": js_files})["js_files"]

            if mod_enabled("crawl"):
                emit("result", {"key": "urls", "value": len(urls)})
            if mod_enabled("js_analysis") or mod_enabled("crawl"):
                emit("result", {
                    "key": "js_files", "value": len(js_files), 
                    "items": js_files[:10],
                    "new_items": new_js[:10], "new_count": len(new_js)
                })

            if new_js:
                alerter.alert_new_items(domain, "js_files", new_js)

        # ─── Step 4: Directory Bruteforce ───
        directories = []
        if mode != "1" and mod_enabled("crawl"):
            emit("step", {"name": "Directory Bruteforce", "icon": "dir"})
            emit("progress", {"step": 5, "total": 23, "label": "Bruteforcing directories..."})
            dir_wordlist = os.path.join(wordlist_dir, "dirs.txt")
            if os.path.exists(dir_wordlist):
                from core.dir_bruteforce import DirectoryBruteforcer
                brute = DirectoryBruteforcer(live_hosts, dir_wordlist, threads=50)
                directories = brute.run()

                # 🔥 DIFF
                new_dirs = db.diff({"directories": directories})["directories"]
                emit("result", {
                    "key": "directories", "value": len(directories),
                    "items": directories[:10],
                    "new_items": new_dirs[:10], "new_count": len(new_dirs)
                })
                if new_dirs:
                    alerter.alert_new_items(domain, "directories", new_dirs)

        # ─── Step 5: Endpoint Analysis ───
        url_endpoints = []
        parameters = {}
        if mod_enabled("crawl") or mod_enabled("vuln_intel") or mod_enabled("param_discovery"):
            emit("step", {"name": "Endpoint Analysis", "icon": "endpoint"})
            emit("progress", {"step": 6, "total": 23, "label": "Analyzing endpoints..."})

            from core.endpoint_analyzer import EndpointAnalyzer
            ep_analyzer = EndpointAnalyzer(urls)
            url_endpoints = ep_analyzer.analyze()
            parameters = ep_analyzer.parameters

        # ─── Step 6: JS Analysis ───
        endpoints = set([e["url"] for e in url_endpoints])
        secrets = []
        js_results = {}
        if mod_enabled("js_analysis"):
            emit("step", {"name": "JS Analysis", "icon": "js"})
            emit("progress", {"step": 7, "total": 23, "label": "Analyzing JavaScript files..."})

            from core.js_analyzer import JSAnalyzer
            js_analyzer = JSAnalyzer(js_files)
            js_results = js_analyzer.analyze()

            endpoints.update(js_results.get("endpoints", []))
            
            for jp, js_urls in js_results.get("params_map", {}).items():
                if jp not in parameters:
                    parameters[jp] = []
                # Filter: only keep URLs that belong to the target domain
                for js_url in js_urls:
                    if domain in str(js_url):
                        parameters[jp].append(js_url)
                    elif not str(js_url).startswith("http"):
                        # Relative paths — prepend target URL
                        parameters[jp].append(f"{target_url}{js_url}")
                
            secrets = js_results.get("secrets", [])

            # Secrets count emitted now, diff done after FP filter
            emit("result", {
                "key": "secrets", "value": len(secrets),
                "items": secrets[:10],
                "new_items": [], "new_count": 0
            })


        # ─── Step 7: AI Analysis ───
        flat_techs = []
        technologies = {}
        if mod_enabled("vuln_intel") or mod_enabled("js_analysis") or mod_enabled("crawl"):
            emit("step", {"name": "AI Endpoint Analysis", "icon": "ai"})
            emit("progress", {"step": 8, "total": 23, "label": "Running AI analysis..."})

            # Tech Detection Context
            from core.tech_detector import TechDetector
            tech_detector = TechDetector(live_hosts)
            technologies = tech_detector.run()
            
            flat_techs = list(set([t for l in technologies.values() for t in l]))
            emit("result", {"key": "techstack", "value": ", ".join(flat_techs) if flat_techs else "Unknown"})

            from core.ai_endpoint_analyzer import AIEndpointAnalyzer
            ai_engine = AIEndpointAnalyzer(list(endpoints), technologies)
            ai_results = ai_engine.analyze()

            emit("result", {
                "key": "ai_analysis",
                "value": len(ai_results.get("high", [])),
                "high": ai_results.get("high", [])[:10],
                "medium": ai_results.get("medium", [])[:10],
                "interesting": ai_results.get("interesting", [])[:10]
            })

        # ─── Step 8: Vuln Intelligence ───
        vuln_findings = []
        from core.vuln_intelligence import VulnerabilityIntelligence, clean_parameters
        cleaned_params = clean_parameters(list(parameters.keys()))
        
        if mod_enabled("vuln_intel"):
            emit("step", {"name": "Vulnerability Intelligence", "icon": "vuln"})
            emit("progress", {"step": 9, "total": 23, "label": "Running vulnerability analysis..."})

            vuln_engine = VulnerabilityIntelligence(parameters, domain=domain)
            vuln_findings = vuln_engine.analyze()

            # 🔥 DIFF vulns
            new_vulns = db.diff({"vuln_findings": vuln_findings})["vuln_findings"]
            emit("result", {
                "key": "vuln_findings", "value": len(vuln_findings),
                "items": vuln_findings[:20],
                "new_items": new_vulns[:10], "new_count": len(new_vulns)
            })

            if new_vulns:
                alerter.alert_new_items(domain, "vuln_findings", new_vulns)

        # ─── Step 9: Nuclei Active Scan ───
        nuclei_findings = []
        if mod_enabled("vuln_intel"):
            emit("step", {"name": "Nuclei Active Scan", "icon": "nuclei"})
            emit("progress", {"step": 10, "total": 23, "label": "Running Nuclei vulnerability scan..."})

            from core.nuclei_scanner import NucleiScanner
            nuclei = NucleiScanner(live_hosts, severity="medium,high,critical")
            nuclei_findings = nuclei.run()

            # 🔥 DIFF nuclei
            new_nuclei = db.diff({"nuclei_findings": nuclei_findings})["nuclei_findings"]
            emit("result", {
                "key": "nuclei_findings",
                "value": len(nuclei_findings),
                "items": nuclei_findings[:20],
                "new_items": new_nuclei[:10], "new_count": len(new_nuclei)
            })

            if new_nuclei:
                alerter.alert_new_items(domain, "nuclei_findings", new_nuclei)

        # ─── Step 10: Risk Score ───
        # ─── Step 10.5: Active Scanning (dalfox + sqlmap) ───
        active_findings = []
        if mod_enabled("vuln_intel"):
            emit("step", {"name": "Active Vulnerability Scan", "icon": "active"})
            emit("progress", {"step": 11, "total": 23, "label": "Running XSS/SQLi active scanners..."})

            from core.active_scanner import ActiveScanner
            active_scan = ActiveScanner(urls[:100], parameters)
            active_findings = active_scan.run()

            if active_findings:
                emit("result", {
                    "key": "active_findings", "value": len(active_findings),
                    "items": active_scan.get_flat_results()[:20]
                })

        # ─── Step 10.6: Security Headers + CORS ───
        headers_findings = []
        if mod_enabled("vuln_intel"):
            emit("step", {"name": "Security Headers Scan", "icon": "headers"})
            emit("progress", {"step": 12, "total": 23, "label": "Checking security headers & CORS..."})

            from core.security_headers import SecurityHeadersScanner
            headers_scanner = SecurityHeadersScanner(live_hosts[:20])
            headers_findings = headers_scanner.run()

            if headers_findings:
                emit("result", {
                    "key": "headers_findings", "value": len(headers_findings),
                    "items": headers_findings[:20]
                })

        # ─── Step 10.7: Deep Secrets Scan ───
        deep_secrets = []
        if mod_enabled("secrets"):
            emit("step", {"name": "Deep Secrets Scan", "icon": "secrets"})
            emit("progress", {"step": 13, "total": 23, "label": "Running deep secret detection..."})

            from core.secrets_scanner import SecretsScanner
            deep_scanner = SecretsScanner(targets=live_hosts[:30], js_files=js_files[:50])
            deep_secrets = deep_scanner.run()

            # Merge deep secrets with JS analyzer secrets
            if deep_secrets:
                existing_values = set(s.get("value", "") for s in secrets)
                for ds in deep_secrets:
                    if ds.get("value", "") not in existing_values:
                        secrets.append(ds)
                        existing_values.add(ds.get("value", ""))
                emit("result", {
                    "key": "deep_secrets", "value": len(deep_secrets),
                    "items": deep_secrets[:10]
                })

        # ─── Step 10.8: Screenshots ───
        screenshots = []
        if mod_enabled("screenshots"):
            emit("step", {"name": "Visual Recon", "icon": "screenshot"})
            emit("progress", {"step": 14, "total": 23, "label": "Capturing screenshots..."})

            from core.screenshot_taker import ScreenshotTaker
            screenshotter = ScreenshotTaker(live_hosts[:30])
            screenshots = screenshotter.run()

            if screenshots:
                emit("result", {
                    "key": "screenshots", "value": len(screenshots),
                    "items": [{"url": s.get("url", ""), "path": s.get("path", "")} for s in screenshots[:10]]
                })

        # ─── Step 10.9: WHOIS & DNS Records ───
        whois_data = {}
        if mod_enabled("osint"):
            emit("step", {"name": "WHOIS & DNS Intelligence", "icon": "dns"})
            emit("progress", {"step": 15, "total": 23, "label": "Gathering domain intelligence..."})

            from core.whois_dns import WhoisDNS
            whois_module = WhoisDNS(domain)
            whois_data = whois_module.run()

            emit("result", {
                "key": "whois_dns",
                "value": len(whois_data.get("dns_records", {})),
                "items": {
                    "whois": {k: v for k, v in whois_data.get("whois", {}).items() if k != "raw"},
                    "dns_types": list(whois_data.get("dns_records", {}).keys()),
                }
            })

        # ─── Step 10.10: WAF Detection ───
        waf_results = []
        if mod_enabled("vuln_intel") or mod_enabled("js_analysis") or mod_enabled("crawl"):
            emit("step", {"name": "WAF Detection", "icon": "shield"})
            emit("progress", {"step": 16, "total": 23, "label": "Detecting Web Application Firewalls..."})

            from core.waf_detector import WAFDetector
            waf_detector = WAFDetector(live_hosts[:10])
            waf_results = waf_detector.run()

            emit("result", {
                "key": "waf",
                "value": len([w for w in waf_results if w.get("waf") != "None"]),
                "items": waf_results[:10]
            })

        # ─── Step 10.11: Subdomain Takeover ───
        takeover_results = []
        if mod_enabled("subdomains") or mod_enabled("vuln_intel"):
            emit("step", {"name": "Subdomain Takeover Check", "icon": "warning"})
            emit("progress", {"step": 17, "total": 23, "label": "Checking for subdomain takeover..."})

            from core.subdomain_takeover import SubdomainTakeover
            takeover_checker = SubdomainTakeover(subdomains[:200])
            takeover_results = takeover_checker.run()

            if takeover_results:
                emit("result", {
                    "key": "takeover",
                    "value": len(takeover_results),
                    "items": takeover_results
                })
                alerter.alert_new_items(domain, "subdomain_takeover", [
                    f"{t['subdomain']} → {t['service']}" for t in takeover_results
                ])

        # ─── Step 10.12: Email Harvesting ───
        harvested_emails = []
        if mod_enabled("osint"):
            emit("step", {"name": "Email Harvesting", "icon": "email"})
            emit("progress", {"step": 18, "total": 23, "label": "Harvesting email addresses..."})

            from core.email_harvester import EmailHarvester
            email_harvester = EmailHarvester(domain)
            harvested_emails = email_harvester.run()

            emit("result", {
                "key": "emails",
                "value": len(harvested_emails),
                "items": harvested_emails[:20]
            })

        # ─── Step 10.13: Favicon Hash ───
        favicon_result = None
        if mod_enabled("osint"):
            emit("step", {"name": "Favicon Fingerprint", "icon": "fingerprint"})
            emit("progress", {"step": 19, "total": 23, "label": "Calculating favicon hash..."})

            from core.osint_modules import FaviconHasher
            favicon_hasher = FaviconHasher(domain)
            favicon_result = favicon_hasher.run()

            if favicon_result:
                emit("result", {
                    "key": "favicon",
                    "value": favicon_result.get("hash", "N/A"),
                    "items": favicon_result
                })

        # ─── Step 10.14: GitHub Dorking ───
        github_results = {}
        if mod_enabled("osint"):
            emit("step", {"name": "GitHub & Google Dorking", "icon": "search"})
            emit("progress", {"step": 20, "total": 23, "label": "Searching for leaked data..."})

            from core.osint_modules import GitHubDorker
            github_dorker = GitHubDorker(domain)
            github_results = github_dorker.run()

            emit("result", {
                "key": "github_dorks",
                "value": len(github_results.get("dork_urls", [])) + len(github_results.get("google_dorks", [])),
                "items": {
                    "findings": github_results.get("findings", [])[:10],
                    "dork_urls": github_results.get("dork_urls", []),
                    "google_dorks": github_results.get("google_dorks", []),
                    "dork_count": len(github_results.get("dork_urls", [])),
                    "google_dork_count": len(github_results.get("google_dorks", [])),
                }
            })

        # ─── Step 10.15: Smart Fuzzing ───
        fuzz_results = []
        if mod_enabled("vuln_intel"):
            emit("step", {"name": "Smart Fuzzing", "icon": "fuzz"})
            emit("progress", {"step": 21, "total": 23, "label": "Fuzzing endpoints and parameters..."})

            from core.smart_fuzzer import SmartFuzzer
            try:
                fuzzer = SmartFuzzer(live_hosts[:10], parameters=cleaned_params)
                fuzz_results = fuzzer.run()
            except Exception as e:
                emit("log", {"message": f"[!] Smart Fuzzing error: {e}"})

            emit("result", {
                "key": "fuzzing",
                "value": len(fuzz_results),
                "items": fuzz_results[:20]
            })

        # ─── Step 11: Risk Score ───
        emit("step", {"name": "Risk Calculation", "icon": "risk"})
        emit("progress", {"step": 22, "total": 23, "label": "Calculating risk score..."})

        from core.risk_engine import RiskEngine
        risk_engine = RiskEngine({
            "urls": urls,
            "endpoints": list(endpoints),
            "secrets": secrets,
            "parameters": cleaned_params,
            "findings": vuln_findings,
            "nuclei_findings": nuclei_findings,
            "active_findings": active_findings,
            "headers_findings": headers_findings,
            "port_scan": port_results,
        })
        risk_result = risk_engine.analyze()

        emit("result", {"key": "risk", "value": risk_result["score"], "level": risk_result["level"],
                        "breakdown": risk_result.get("breakdown", {})})

        # ─── Correlation Engine ───
        from core.correlator import Correlator
        correlator = Correlator({
            "subdomains": subdomains,
            "live_hosts": live_hosts,
            "urls": urls,
            "endpoints": list(endpoints),
            "parameters": cleaned_params,
            "secrets": secrets,
            "vuln_findings": vuln_findings,
            "nuclei_findings": nuclei_findings,
            "active_findings": active_findings,
            "technologies": technologies if 'technologies' in dir() else {},
            "security_headers": headers_findings,
            "port_scan": port_results,
            "js_files": js_files,
        })
        correlation_results = correlator.correlate()

        if correlation_results.get("attack_chains"):
            emit("result", {
                "key": "attack_chains",
                "value": len(correlation_results["attack_chains"]),
                "items": correlation_results["attack_chains"]
            })
        if correlation_results.get("high_value_targets"):
            emit("result", {
                "key": "high_value_targets",
                "value": len(correlation_results["high_value_targets"]),
                "items": correlation_results["high_value_targets"][:10]
            })

        # ─── FP Filter & Dedup ───
        emit("step", {"name": "Validation & Dedup", "icon": "filter"})
        emit("progress", {"step": 22, "total": 25, "label": "Filtering false positives..."})

        from core.false_positive_filter import FalsePositiveFilter
        from core.dedup_engine import SmartDeduplicator

        fp_filter = FalsePositiveFilter()
        deduplicator = SmartDeduplicator()

        # Validate secrets (fix count mismatch)
        secrets = fp_filter.validate_secrets(secrets)
        vuln_findings = fp_filter.validate_vuln_findings(vuln_findings)

        # Dedup everything
        urls = deduplicator.dedup_urls(urls)
        subdomains = deduplicator.dedup_subdomains(subdomains)
        js_files = deduplicator.dedup_js_files(js_files)

        fp_stats = fp_filter.get_stats()
        emit("log", {"message": f"🧹 FP Filter: secrets {fp_stats['secrets_before']}→{fp_stats['secrets_after']}, vulns {fp_stats['vulns_before']}→{fp_stats['vulns_after']}"})

        # 🔥 DIFF secrets AFTER FP filter (fix: prevents filtered secrets from showing as 'new' every scan)
        new_secrets = db.diff({"secrets": secrets})["secrets"]
        if new_secrets:
            emit("result", {
                "key": "secrets", "value": len(secrets),
                "items": secrets[:10],
                "new_items": new_secrets[:10], "new_count": len(new_secrets)
            })
            alerter.alert_new_items(domain, "secrets", new_secrets)

        # ─── New Modules: Cloud, API, Params, SourceMaps ───
        cloud_findings = []
        api_findings = []
        sourcemap_results = {}

        if mod_enabled("cloud"):
            emit("step", {"name": "Cloud Asset Discovery", "icon": "cloud"})
            emit("progress", {"step": 23, "total": 25, "label": "Discovering cloud assets..."})
            try:
                from core.cloud_discovery import CloudAssetDiscovery
                cloud_scanner = CloudAssetDiscovery(domain, live_hosts=live_hosts)
                cloud_findings = cloud_scanner.run()
                if cloud_findings:
                    emit("result", {
                        "key": "cloud_assets", "value": len(cloud_findings),
                        "items": cloud_findings[:20]
                    })
            except Exception as e:
                emit("log", {"message": f"[!] Cloud discovery error: {e}"})

        if mod_enabled("api_discovery"):
            emit("step", {"name": "API Discovery", "icon": "api"})
            emit("progress", {"step": 24, "total": 25, "label": "Discovering API endpoints..."})
            try:
                from core.api_discovery import APIDiscovery
                api_scanner = APIDiscovery(live_hosts)
                api_findings = api_scanner.run()
                if api_findings:
                    emit("result", {
                        "key": "api_findings", "value": len(api_findings),
                        "items": api_findings[:20]
                    })
            except Exception as e:
                emit("log", {"message": f"[!] API discovery error: {e}"})

        if mod_enabled("sourcemaps"):
            try:
                from core.sourcemap_hunter import SourceMapHunter
                sm_hunter = SourceMapHunter(js_files, live_hosts=live_hosts)
                sourcemap_results = sm_hunter.run()
                # Merge discovered endpoints and secrets
                if sourcemap_results.get("endpoints"):
                    endpoints.update(sourcemap_results["endpoints"])
                if sourcemap_results.get("secrets"):
                    for sm_secret in sourcemap_results["secrets"]:
                        if sm_secret.get("value") not in set(s.get("value", "") for s in secrets):
                            secrets.append(sm_secret)
                if sourcemap_results.get("source_maps"):
                    emit("log", {"message": f"🗺️ Found {len(sourcemap_results['source_maps'])} source maps!"})
            except Exception as e:
                emit("log", {"message": f"[!] Source map error: {e}"})

        if mod_enabled("param_discovery"):
            emit("step", {"name": "Parameter Discovery", "icon": "param"})
            emit("progress", {"step": 25, "total": 35, "label": "Discovering hidden parameters..."})
            try:
                from core.param_discovery import ParameterDiscovery
                param_disc = ParameterDiscovery(live_hosts, urls=urls, js_files=js_files)
                discovered_params = param_disc.run()
                # Merge with existing params
                for p, urls_list in discovered_params.items():
                    if p not in parameters:
                        parameters[p] = urls_list
                
                # Build items list for frontend display
                param_items = []
                for param_name, source_urls in discovered_params.items():
                    sources = source_urls[:3] if source_urls else []
                    param_items.append({
                        "name": param_name,
                        "sources": sources,
                        "source_count": len(source_urls)
                    })
                
                emit("result", {
                    "key": "hidden_params",
                    "value": len(discovered_params),
                    "items": param_items
                })
                emit("log", {"message": f"🔎 Discovered {len(discovered_params)} total parameters"})
            except Exception as e:
                emit("log", {"message": f"[!] Param discovery error: {e}"})

        # ─── NEW: Git Exposure Hunting ───
        git_findings = []
        if mod_enabled("vuln_intel") or mod_enabled("secrets") or mod_enabled("git_exposure"):
            emit("step", {"name": "Git & Sensitive File Exposure", "icon": "git"})
            emit("progress", {"step": 26, "total": 35, "label": "Scanning for exposed files..."})
            try:
                from core.git_exposure import GitExposureHunter
                git_hunter = GitExposureHunter(live_hosts[:15])
                git_findings = git_hunter.run()
                if git_findings:
                    emit("result", {
                        "key": "git_exposure",
                        "value": len(git_findings),
                        "items": git_findings[:20]
                    })
                    # Alert critical findings
                    critical_git = [f for f in git_findings if f.get("severity") in ("critical", "high") and f.get("confirmed")]
                    if critical_git:
                        alerter.alert_new_items(domain, "exposed_files", [
                            f"{f['name']} — {f['url']}" for f in critical_git
                        ])
            except Exception as e:
                emit("log", {"message": f"[!] Git exposure scan error: {e}"})

        # ─── NEW: Secret Validation ───
        secret_validation = []
        if (mod_enabled("secrets") or mod_enabled("secret_validation")) and secrets:
            emit("step", {"name": "Secret Validation", "icon": "validate"})
            emit("progress", {"step": 27, "total": 35, "label": "Validating discovered secrets..."})
            try:
                from core.secret_validator import SecretValidator
                validator = SecretValidator(secrets)
                secret_validation = validator.run()
                summary = validator.get_summary()
                if summary["valid"] > 0:
                    emit("result", {
                        "key": "secret_validation",
                        "value": summary["valid"],
                        "items": [sv for sv in secret_validation if sv["status"] == "valid"][:10]
                    })
                    # Alert valid secrets
                    alerter.alert_new_items(domain, "valid_secrets", [
                        f"{sv['type']}: {sv['value']}" for sv in secret_validation if sv["status"] == "valid"
                    ])
                emit("log", {"message": f"🔑 Secret Validation: {summary['valid']} valid, {summary['invalid']} invalid, {summary['unknown']} unknown"})
            except Exception as e:
                emit("log", {"message": f"[!] Secret validation error: {e}"})

        # ─── NEW: Response Classification ───
        response_classifications = {}
        if mod_enabled("vuln_intel") or mod_enabled("crawl"):
            emit("step", {"name": "Response Classification", "icon": "classify"})
            emit("progress", {"step": 28, "total": 35, "label": "Classifying endpoints..."})
            try:
                from core.response_classifier import ResponseClassifier
                classifier = ResponseClassifier(list(endpoints)[:200])
                response_classifications = classifier.run()
                if response_classifications.get("tools"):
                    emit("result", {
                        "key": "response_classification",
                        "value": len(response_classifications.get("classifications", [])),
                        "items": classifier.get_flat_results()[:20],
                        "tools": [t["classification"] for t in response_classifications["tools"]]
                    })
                    # Alert detected tools
                    if response_classifications["tools"]:
                        alerter.alert_new_items(domain, "detected_tools", [
                            f"{t['classification']} — {t['url']}" for t in response_classifications["tools"]
                        ])
            except Exception as e:
                emit("log", {"message": f"[!] Response classification error: {e}"})

        # ─── NEW: CDN Origin Discovery ───
        cdn_origin_results = {}
        if mod_enabled("vuln_intel") or mod_enabled("subdomains") or mod_enabled("cdn_origin"):
            emit("step", {"name": "CDN Origin Discovery", "icon": "cdn"})
            emit("progress", {"step": 29, "total": 35, "label": "Discovering origin IPs..."})
            try:
                from core.cdn_origin import CDNOriginDiscovery
                cdn_hunter = CDNOriginDiscovery(domain, live_hosts=live_hosts)
                cdn_origin_results = cdn_hunter.run()
                if cdn_origin_results.get("potential_origins"):
                    emit("result", {
                        "key": "cdn_origin",
                        "value": len(cdn_origin_results["potential_origins"]),
                        "items": cdn_hunter.get_flat_results()[:15]
                    })
            except Exception as e:
                emit("log", {"message": f"[!] CDN origin discovery error: {e}"})

        # ─── NEW: Leaked Credential Monitoring ───
        leaked_cred_findings = []
        if mod_enabled("osint") or mod_enabled("leaked_creds"):
            emit("step", {"name": "Leaked Credential Check", "icon": "leak"})
            emit("progress", {"step": 30, "total": 35, "label": "Checking for credential leaks..."})
            try:
                from core.leaked_creds import LeakedCredentialMonitor
                cred_monitor = LeakedCredentialMonitor(domain, emails=harvested_emails)
                leaked_cred_findings = cred_monitor.run()
                if leaked_cred_findings:
                    emit("result", {
                        "key": "leaked_creds",
                        "value": len(leaked_cred_findings),
                        "items": leaked_cred_findings[:15]
                    })
                    # Alert critical breaches
                    breaches = [f for f in leaked_cred_findings if f.get("type") == "domain_breach"]
                    if breaches:
                        alerter.alert_new_items(domain, "credential_breaches", [
                            f"{b['breach_name']} — {b.get('pwn_count', 0):,} accounts" for b in breaches
                        ])
            except Exception as e:
                emit("log", {"message": f"[!] Leaked credentials error: {e}"})

        # ─── NEW: Smart Wordlist Generation ───
        smart_wordlist = []
        if mod_enabled("vuln_intel") or mod_enabled("crawl"):
            emit("progress", {"step": 31, "total": 35, "label": "Generating smart wordlists..."})
            try:
                from core.smart_wordlist import SmartWordlistGenerator
                wl_gen = SmartWordlistGenerator(
                    domain, js_files=js_files,
                    technologies=technologies if 'technologies' in dir() else {},
                    endpoints=list(endpoints), parameters=parameters
                )
                smart_wordlist = wl_gen.run()
                emit("log", {"message": f"📝 Generated {len(smart_wordlist)} context-aware wordlist entries"})
            except Exception as e:
                emit("log", {"message": f"[!] Smart wordlist error: {e}"})

        # ─── Step 12: Merge & Report ───
        emit("step", {"name": "Saving & Merging", "icon": "merge"})
        emit("progress", {"step": 35, "total": 35, "label": "Generating reports..."})

        scan_data = {
            "subdomains": subdomains,
            "live_hosts": live_hosts,
            "urls": urls,
            "directories": directories,
            "js_files": js_files,
            "endpoints": list(endpoints),
            "parameters": cleaned_params,
            "secrets": secrets,
            "vuln_findings": vuln_findings,
            "nuclei_findings": nuclei_findings,
            "active_findings": active_findings,
            "waf": waf_results,
            "takeover": takeover_results,
            "emails": harvested_emails,
            "favicon": favicon_result,
            "github_dorks": github_results.get("findings", []),
            "fuzz_results": fuzz_results,
            "whois_dns": whois_data,
            "tech_stack": flat_techs,
            # New intelligence data
            "git_exposure": git_findings,
            "tls_intel": tls_results,
            "target_profile": target_profile,
            "cdn_origin": cdn_origin_results,
            "leaked_creds": leaked_cred_findings,
            "response_classifications": response_classifications,
            "secret_validation": secret_validation,
        }

        # Get FULL diff before saving
        full_diff = db.diff(scan_data)

        # Merge & Save
        merged = db.merge_and_save(scan_data)

        # 🔔 Send summary alert
        if is_guard:
            alerter.alert_guard_findings(domain, full_diff, merged["scan_count"], guard_run)
        else:
            alerter.alert_scan_summary(domain, full_diff, merged["scan_count"])

        # Build report with OLD/NEW markers
        def mark_items(all_items, new_items):
            """Mark each item as old or new"""
            if not all_items:
                return []
            new_set = set(new_items) if new_items and isinstance(new_items[0], str) else set()
            result = []
            for item in all_items:
                if isinstance(item, str):
                    result.append({"value": item, "is_new": item in new_set})
                elif isinstance(item, dict):
                    item_copy = dict(item)
                    item_copy["is_new"] = item in (new_items or [])
                    result.append(item_copy)
            return result

        try:
            os.makedirs("reports", exist_ok=True)
        except Exception as e:
            emit("log", {"message": f"[!] Warning: Cannot create or access 'reports' folder: {e}"})

        # 🔥 FIX: Generate timestamp for unique report filename
        from datetime import datetime
        scan_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        scan_number = merged["scan_count"]

        report_data = {
            "domain": domain,
            "scan_count": merged["scan_count"],
            "scan_date": merged["last_scan"],
            "scan_timestamp": scan_timestamp,
            "risk_score": risk_result["score"],
            "risk_level": risk_result["level"],
            "summary": {
                "total_subdomains": len(merged["subdomains"]),
                "total_live_hosts": len(merged["live_hosts"]),
                "total_urls": len(merged["urls"]),
                "total_directories": len(merged["directories"]),
                "total_js_files": len(merged["js_files"]),
                "total_endpoints": len(merged["endpoints"]),
                "total_secrets": len(merged["secrets"]),
                "total_vuln_findings": len(merged["vuln_findings"]),
                "total_nuclei_findings": len(merged["nuclei_findings"]),
                "total_active_findings": len(active_findings),
                "total_headers_findings": len(headers_findings),
                "total_ports": len(port_results),
                "total_screenshots": len(screenshots),
                "total_cloud_assets": len(cloud_findings),
                "total_api_findings": len(api_findings),
                "new_discoveries_count": sum(len(v) for v in full_diff.values() if isinstance(v, list))
            },
            "new_discoveries": {
                "subdomains": full_diff.get("subdomains", []),
                "live_hosts": full_diff.get("live_hosts", []),
                "urls": full_diff.get("urls", []),
                "directories": full_diff.get("directories", []),
                "javascript_files": full_diff.get("js_files", []),
                "endpoints": full_diff.get("endpoints", []),
                "secrets_detected": full_diff.get("secrets", []),
                "vulnerability_hints": full_diff.get("vuln_findings", []),
                "nuclei_findings": full_diff.get("nuclei_findings", []),
            },
            "historical_knowledge_base": {
                "subdomains": [x for x in merged["subdomains"] if x not in full_diff.get("subdomains", [])],
                "live_hosts": [x for x in merged["live_hosts"] if x not in full_diff.get("live_hosts", [])],
                "urls": [x for x in merged["urls"] if x not in full_diff.get("urls", [])],
                "directories": [x for x in merged["directories"] if x not in full_diff.get("directories", [])],
                "javascript_files": [x for x in merged["js_files"] if x not in full_diff.get("js_files", [])],
                "endpoints": [x for x in merged["endpoints"] if x not in full_diff.get("endpoints", [])],
                "secrets_detected": [x for x in merged["secrets"] if x not in full_diff.get("secrets", [])],
                "vulnerability_hints": [x for x in merged["vuln_findings"] if x not in full_diff.get("vuln_findings", [])],
                "nuclei_findings": [x for x in merged["nuclei_findings"] if x not in full_diff.get("nuclei_findings", [])],
            },
            # New data sections
            "port_scan": port_results,
            "security_headers": headers_findings,
            "active_findings": active_findings,
            "screenshots": [{"url": s.get("url", ""), "engine": s.get("engine", "")} for s in screenshots],
            "cloud_assets": cloud_findings,
            "api_findings": api_findings,
            "fp_filter_stats": fp_stats,
        }

        # Generate all report formats (JSON + CSV + HTML + PDF)
        generated_reports = {}
        try:
            from core.report_generator import ProReportGenerator
            reporter = ProReportGenerator(domain, report_data)
            generated_reports = reporter.generate_all()
        except Exception as e:
            emit("log", {"message": f"[!] Report generator failed: {e}"})

        # 🔥 FIX: Save TIMESTAMPED report (so history accumulates, never overwrites)
        timestamped_report_path = os.path.join("reports", f"{domain}_scan{scan_number}_{scan_timestamp}_report.json")
        try:
            with open(timestamped_report_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
        except Exception as e:
            emit("log", {"message": f"[!] Failed to save timestamped report: {e}"})

        # Also save as latest (for quick access)
        report_path = generated_reports.get("json", os.path.join("reports", f"{domain}_report.json"))

        # 📤 Send report file to Telegram
        alerter.send_report_file(domain, report_path, merged["scan_count"], new_items=full_diff)

        scans[scan_id]["status"] = "done"
        scans[scan_id]["report"] = report_data

        # Count total new
        total_new = sum(len(v) for v in full_diff.values() if isinstance(v, list))

        # Emit done with full item lists for clickable cards
        emit("done", {"summary": {
            "subdomains": len(merged["subdomains"]),
            "live_hosts": len(merged["live_hosts"]),
            "urls": len(merged["urls"]),
            "endpoints": len(merged["endpoints"]),
            "js_files": len(merged["js_files"]),
            "directories": len(merged["directories"]),
            "secrets": len(merged["secrets"]),
            "vuln_findings": len(merged["vuln_findings"]),
            "nuclei_findings": len(merged["nuclei_findings"]),
            "active_findings": len(active_findings),
            "headers_findings": len(headers_findings),
            "ports": len(port_results),
            "screenshots": len(screenshots),
            "risk_score": risk_result["score"],
            "risk_level": risk_result["level"],
            "scan_count": merged["scan_count"],
            "total_new": total_new,
            "new_counts": {
                "Subdomains": len(full_diff.get("subdomains", [])),
                "Live Hosts": len(full_diff.get("live_hosts", [])),
                "URLs": len(full_diff.get("urls", [])),
                "Endpoints": len(full_diff.get("endpoints", [])),
                "JS Files": len(full_diff.get("js_files", [])),
                "Directories": len(full_diff.get("directories", [])),
                "Secrets": len(full_diff.get("secrets", [])),
                "Vuln Hints": len(full_diff.get("vuln_findings", [])),
                "Nuclei": len(full_diff.get("nuclei_findings", [])),
                "Active": len(active_findings),
            },
            "port_scan": port_results[:30],
            "headers_findings": headers_findings[:30],
            "active_findings": active_findings[:20],
            "screenshots": [{"url": s.get("url", "")} for s in screenshots[:10]],
            "items": {
                "subdomains": mark_items(merged["subdomains"], full_diff.get("subdomains", [])),
                "live_hosts": mark_items(merged["live_hosts"], full_diff.get("live_hosts", [])),
                "urls": mark_items(merged["urls"][:200], full_diff.get("urls", [])),
                "directories": mark_items(merged["directories"], full_diff.get("directories", [])),
                "js_files": mark_items(merged["js_files"], full_diff.get("js_files", [])),
                "endpoints": mark_items(merged["endpoints"][:200], full_diff.get("endpoints", [])),
                "vuln_findings": mark_items(merged["vuln_findings"], full_diff.get("vuln_findings", [])),
                "nuclei_findings": mark_items(merged["nuclei_findings"], full_diff.get("nuclei_findings", [])),
                "secrets": mark_items(merged["secrets"], full_diff.get("secrets", [])),
                "ports": [p if isinstance(p, str) else f"{p.get('host', '')}:{p.get('port', '')} ({p.get('service', 'tcp')})" for p in port_results],
                "emails": harvested_emails,
                "github_dorks": github_results.get("dork_urls", []),
                "google_dorks": github_results.get("google_dorks", []),
                "tech_stack": merged.get("tech_stack", []),
                "fuzz_results": merged.get("fuzz_results", []),
            },
        }})

    except Exception as e:
        import traceback
        scans[scan_id]["status"] = "error"
        emit("error", {"message": str(e), "trace": traceback.format_exc()})

    finally:
        sys.stdout = old_stdout
        q.put(None)  # sentinel


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.json
    target = data.get("target", "").strip()
    mode = data.get("mode", "1")
    custom_modules = data.get("custom_modules", None)

    if not target:
        return jsonify({"error": "Target required"}), 400

    scan_id = str(uuid.uuid4())[:8]
    q = queue.Queue()

    scans[scan_id] = {
        "queue": q,
        "status": "starting",
        "target": target,
        "mode": mode
    }

    thread = threading.Thread(target=run_scan, args=(scan_id, target, mode), kwargs={"custom_modules": custom_modules}, daemon=True)
    thread.start()

    return jsonify({"scan_id": scan_id})


@app.route("/api/stream/<scan_id>")
def stream(scan_id):
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404

    def generate():
        q = scans[scan_id]["queue"]
        while True:
            try:
                msg = q.get(timeout=60)
                if msg is None:
                    yield f"data: {json.dumps({'type': 'end'})}\n\n"
                    break
                yield f"data: {json.dumps(msg)}\n\n"
            except queue.Empty:
                yield f"data: {json.dumps({'type': 'ping'})}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/report/<scan_id>")
def get_report(scan_id):
    if scan_id in scans and "report" in scans[scan_id]:
        return jsonify(scans[scan_id]["report"])
    return jsonify({"error": "Not found in memory"}), 404

@app.route("/api/report/download/<domain>")
def download_domain_report(domain):
    # Handle exact filename from the frontend
    if domain.endswith("_report.json"):
        report_path = os.path.join("reports", domain)
    else:
        report_path = os.path.join("reports", f"{domain}_report.json")
        
    if os.path.exists(report_path):
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                return jsonify(json.load(f))
        except Exception as e:
            return jsonify({"error": f"Failed to read report: {e}"}), 500
    return jsonify({"error": "Report file not found"}), 404

@app.route("/api/history")
def get_history():
    history = []
    reports_dir = "reports"
    if not os.path.exists(reports_dir):
        return jsonify([])
    
    # Collect all report entries
    all_entries = []
    for file in os.listdir(reports_dir):
        if not (file.endswith("_report.json") or (file.startswith("report_") and file.endswith(".json"))):
            continue
        
        filepath = os.path.join(reports_dir, file)
        
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
                old_k = data.get("historical_knowledge_base", {})
                new_k = data.get("new_discoveries", {})
                summary_data = data.get("summary", {})
                
                subs_count = summary_data.get("total_subdomains", 
                    len(old_k.get("subdomains", [])) + len(new_k.get("subdomains", [])))
                
                entry_id = file.replace("_report.json", "")
                
                is_timestamped = "_scan" in file and any(c.isdigit() for c in file.split("_scan")[-1][:5])
                
                scan_date = data.get("scan_date", data.get("date", ""))
                scan_timestamp = data.get("scan_timestamp", "")
                domain_name = data.get("domain", entry_id)
                scan_count = data.get("scan_count", 1)
                
                all_entries.append({
                    "id": entry_id,
                    "filename": file,
                    "target": domain_name,
                    "date": scan_date,
                    "scan_timestamp": scan_timestamp,
                    "is_latest": not is_timestamped,
                    "is_timestamped": is_timestamped,
                    "scan_count": scan_count,
                    "summary": {
                        "subdomains": subs_count,
                        "risk_score": data.get("risk_score", 0),
                        "scan_count": scan_count,
                        "total_secrets": summary_data.get("total_secrets", len(old_k.get("secrets_detected", [])) + len(new_k.get("secrets_detected", []))),
                        "total_vulns": summary_data.get("total_vuln_findings", 0),
                        "total_endpoints": summary_data.get("total_endpoints", 0),
                    }
                })
        except Exception:
            continue
    
    # Deduplicate: for each domain+scan_count combo, keep only one entry
    # Prefer the "latest" (non-timestamped) file since it's the same data
    seen_keys = {}  # key = (domain, scan_count) -> entry
    for entry in all_entries:
        key = (entry["target"], entry["scan_count"])
        if key not in seen_keys:
            seen_keys[key] = entry
        else:
            existing = seen_keys[key]
            # Prefer the latest (non-timestamped) version
            if entry["is_latest"] and existing["is_timestamped"]:
                seen_keys[key] = entry
            # If both are timestamped or both are latest, keep the newer one
            elif entry.get("scan_timestamp", "") > existing.get("scan_timestamp", ""):
                seen_keys[key] = entry
    
    history = list(seen_keys.values())
    history.sort(key=lambda x: x.get("date", ""), reverse=True)
    return jsonify(history)

@app.route("/api/history/<target>", methods=["DELETE"])
def delete_history(target):
    reports_dir = "reports"
    
    # Handle exact filename from the frontend
    if target.endswith(".json"):
        file_path = os.path.join(reports_dir, target)
    else:
        file_path = os.path.join(reports_dir, f"{target}_report.json")
        
    if os.path.exists(file_path):
        try:
            os.remove(file_path)
            return jsonify({"status": "success"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    return jsonify({"error": "Report not found"}), 404



# ═══ Alert Config API ═══
@app.route("/api/alerts/config", methods=["GET"])
def get_alert_config():
    from core.realtime_alerter import RealtimeAlerter
    alerter = RealtimeAlerter()
    return jsonify(alerter.config)


@app.route("/api/alerts/config", methods=["POST"])
def save_alert_config():
    data = request.json
    from core.realtime_alerter import RealtimeAlerter
    config = RealtimeAlerter.save_config(
        enabled=data.get("enabled", False),
        token=data.get("telegram_token", ""),
        chat_id=data.get("telegram_chat_id", "")
    )
    return jsonify({"status": "saved", "config": config})


@app.route("/api/alerts/test", methods=["POST"])
def test_alert():
    from core.realtime_alerter import RealtimeAlerter
    alerter = RealtimeAlerter()
    if not alerter.is_ready():
        return jsonify({"status": "error", "message": "Alerts not configured"}), 400

    success = alerter.alert_new_items("test.example.com", "subdomains", [
        "new.test.example.com",
        "api.test.example.com"
    ])
    return jsonify({"status": "sent" if success else "failed"})


# ═══ Scheduler API ═══
scheduler_instance = None

def _get_scheduler():
    global scheduler_instance
    if scheduler_instance is None:
        from core.scheduler import ScanScheduler
        def trigger_scan(target, mode, is_guard=False, guard_run=0):
            scan_id = f"sched_{int(__import__('time').time())}"
            scans[scan_id] = {"queue": __import__('queue').Queue(), "status": "queued", "result": None}
            import threading
            threading.Thread(target=run_scan, args=(scan_id, target, mode, None, is_guard, guard_run), daemon=True).start()
        scheduler_instance = ScanScheduler(trigger_scan)
        scheduler_instance.start()
    return scheduler_instance


@app.route("/api/scheduler/list", methods=["GET"])
def list_schedules():
    sched = _get_scheduler()
    return jsonify(sched.get_status())


@app.route("/api/scheduler/add", methods=["POST"])
def add_schedule():
    data = request.json
    target = data.get("target", "")
    if not target:
        return jsonify({"status": "error", "message": "Target required"}), 400
    sched = _get_scheduler()
    schedule = sched.add_schedule(
        target=target,
        mode=data.get("mode", "2"),
        interval=data.get("interval", "daily"),
        custom_hours=data.get("custom_hours")
    )
    return jsonify({"status": "added", "schedule": schedule})


@app.route("/api/scheduler/remove", methods=["POST"])
def remove_schedule():
    data = request.json
    schedule_id = data.get("id", "")
    if not schedule_id:
        return jsonify({"status": "error", "message": "Schedule ID required"}), 400
    sched = _get_scheduler()
    sched.remove_schedule(schedule_id)
    return jsonify({"status": "removed"})


@app.route("/api/scheduler/toggle", methods=["POST"])
def toggle_schedule():
    data = request.json
    schedule_id = data.get("id", "")
    if not schedule_id:
        return jsonify({"status": "error", "message": "Schedule ID required"}), 400
    sched = _get_scheduler()
    result = sched.toggle_schedule(schedule_id)
    return jsonify({"status": "toggled", "schedule": result})


# ═══ Report Download API ═══
@app.route("/api/reports/download/<domain>/<fmt>", methods=["GET"])
def download_report(domain, fmt):
    """Download report in specified format (json, html, csv)"""
    import glob
    reports_dir = "reports"

    if fmt == "html":
        filepath = os.path.join(reports_dir, f"{domain}_report.html")
    elif fmt == "json":
        filepath = os.path.join(reports_dir, f"{domain}_report.json")
    elif fmt == "pdf":
        filepath = os.path.join(reports_dir, f"{domain}_report.pdf")
    elif fmt == "csv":
        # Return zip of all CSV files for this domain
        import zipfile
        import io
        csv_files = glob.glob(os.path.join(reports_dir, f"{domain}_*.csv"))
        if not csv_files:
            return jsonify({"status": "error", "message": "No CSV reports found"}), 404
        
        memory_file = io.BytesIO()
        with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zf:
            for csv_file in csv_files:
                zf.write(csv_file, os.path.basename(csv_file))
        memory_file.seek(0)
        
        from flask import send_file
        return send_file(
            memory_file,
            mimetype='application/zip',
            as_attachment=True,
            download_name=f"{domain}_reports.zip"
        )
    else:
        return jsonify({"status": "error", "message": f"Unknown format: {fmt}"}), 400

    if not os.path.exists(filepath):
        return jsonify({"status": "error", "message": "Report not found"}), 404

    from flask import send_file
    return send_file(filepath, as_attachment=True)


@app.route("/api/reports/list", methods=["GET"])
def list_reports():
    """List all available reports"""
    import glob
    reports = []
    for f in glob.glob(os.path.join("reports", "*_report.*")):
        reports.append({
            "filename": os.path.basename(f),
            "size": os.path.getsize(f),
            "modified": os.path.getmtime(f),
            "format": os.path.splitext(f)[1][1:]
        })
    reports.sort(key=lambda x: x["modified"], reverse=True)
    return jsonify(reports)


# ═══ Tool Status API ═══
@app.route("/api/tools/status", methods=["GET"])
def check_tools():
    """Check which external tools are installed"""
    import shutil
    tools = [
        "subfinder", "amass", "assetfinder", "findomain", "bbot", "chaos",
        "httpx", "naabu", "masscan",
        "gau", "katana", "waymore", "hakrawler", "gospider", "waybackurls",
        "xnLinkFinder", "SecretFinder", "linkfinder",
        "trufflehog", "gitleaks", "mantra",
        "whatweb", "wappalyzer",
        "gowitness", "aquatone",
        "nuclei", "dalfox", "sqlmap",
        "ffuf", "subjack", "wafw00f", "theHarvester",
    ]
    status = {}
    for tool in tools:
        status[tool] = shutil.which(tool) is not None
    
    installed = sum(1 for v in status.values() if v)
    return jsonify({
        "tools": status,
        "installed": installed,
        "total": len(tools),
        "coverage": f"{installed}/{len(tools)}"
    })


if __name__ == "__main__":
    # Auto-start scheduler on launch
    _get_scheduler()
    app.run(debug=True, threaded=True, port=5000)
