import os
import re
import json
import time
import base64
import socket
import shutil
import tempfile
import ipaddress
import subprocess
import urllib.parse
import random
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import geoip2.database

# ================= تنظیمات اصلی =================
SUBS_FILE = "subscriptions.txt"
STATE_FILE = "state.json"      # نگهداری آمار پایداری و سرعت بین اجراها
OUTPUT_DIR = "sub"             # پوشه خروجی فایل‌های سابسکریپشن
SINGBOX_BIN = "./sing-box"
GEOIP_DB = "GeoLite2-City.mmdb"

# منطق پایداری و مدیریت ظرفیت
MIN_CHECKS_BEFORE_PRUNE = 3    # حداقل دفعات تست قبل از حذف دائمی سرور ضعیف
MIN_UPTIME_PERCENT = 35.0      # حداقل درصد پایداری برای ماندن در چرخه
MAX_TRACKED_PROXIES = 1500     # سقف کل سرورهای ذخیره‌شده در state.json
MAX_NEW_PER_RUN = 400          # سقف تست کانفیگ‌های جدید در هر اجرا
MAX_WORKERS = 30               # تعداد تست هم‌زمان

# تنظیمات فیلتر کیفیت، تاخیر و سرعت
CONNECT_TIMEOUT = 6            # حداکثر زمان مجاز برای برقراری اتصال اولیه (ثانیه)
MAX_LATENCY_MS = 3500          # حذف سرورهای با پینگ/تاخیر بالاتر از این مقدار (میلی‌ثانیه)
ENABLE_SPEED_TEST = True       # فعال‌سازی تست سرعت واقعی
DOWNLOAD_BYTES = 524288        # حجم تست دانلود: 512 کیلوبایت
DOWNLOAD_TIMEOUT = 10          # حداکثر زمان مجاز برای دانلود 512 کیلوبایت (ثانیه)
MIN_SPEED_KBPS = 150           # حداقل سرعت قابل قبول برای ورود به لیست (KB/s)
FAST_SPEED_KBPS = 1200         # حداقل سرعت برای قرارگیری در فایل ویژه fast.txt (KB/s)
STABLE_MIN_UPTIME = 80.0       # حداقل آپتایم برای قرارگیری در فایل ویژه stable.txt

# رمزنگاری‌های استاندارد و پشتیبانی‌شده در sing-box
SUPPORTED_METHODS = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "none",
}
# ================================================


def fix_b64(data: str) -> str:
    data = data.strip().replace("-", "+").replace("_", "/")
    return data + "=" * (-len(data) % 4)


def country_code_to_flag(code: str) -> str:
    if not code or len(code) != 2:
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())


def is_valid_public_ip(ip_str: str) -> bool:
    """بررسی عمومی و معتبر بودن IP (حذف آدرس‌های لوکال، خصوصی و رزرو‌شده)"""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        return ip_obj.is_global
    except ValueError:
        return False


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_state(state: dict):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)


def get_runner_ip() -> str:
    """دریافت IP مستقیم سرور اجراکننده برای جلوگیری از ثبت پروکسی‌های بدون تغییر IP"""
    for url in ["https://api.ipify.org", "http://www.cloudflare.com/cdn-cgi/trace"]:
        try:
            r = requests.get(url, timeout=5)
            if r.status_code == 200:
                if "ip=" in r.text:
                    m = re.search(r"ip=([^\s]+)", r.text)
                    if m:
                        return m.group(1).strip()
                else:
                    return r.text.strip()
        except Exception:
            continue
    return ""


def build_normalized_ss(host: str, port, method: str, password: str, plugin: str = ""):
    """اعتبارسنجی مشترک برای لینک‌های ss:// و آبجکت‌های JSON و ساخت لینک استاندارد"""
    try:
        if plugin and str(plugin).strip():
            return None

        host = str(host).strip("[]").strip()
        port = int(port)
        method = str(method).lower().strip()
        password = str(password).strip()

        if not host or not (1 <= port <= 65535):
            return None

        if method not in SUPPORTED_METHODS or not password:
            return None

        # بررسی طول کلید در رمزنگاری‌های استاندارد SS-2022
        if method.startswith("2022-blake3-"):
            try:
                raw_key = base64.b64decode(fix_b64(password))
                expected_len = 16 if "128" in method else 32
                if len(raw_key) != expected_len:
                    return None
            except Exception:
                return None

        b64_cred = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        formatted_host = f"[{host}]" if ":" in host else host
        normalized_url = f"ss://{b64_cred}@{formatted_host}:{port}"

        return {
            "url": normalized_url,
            "host": host,
            "port": port,
            "method": method,
            "password": password,
        }
    except Exception:
        return None


def parse_ss_syntax(link: str):
    """استخراج و اعتبارسنجی لینک‌های متنی ss://"""
    try:
        clean_link = link.split("#")[0].strip()
        if not clean_link.startswith("ss://"):
            return None

        if "?" in clean_link:
            base_part, query_part = clean_link[5:].split("?", 1)
            if "plugin=" in query_part.lower():
                return None
            body = base_part
        else:
            body = clean_link[5:]

        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            userinfo = urllib.parse.unquote(userinfo)
            if ":" not in userinfo:
                userinfo = base64.b64decode(fix_b64(userinfo)).decode("utf-8")
            method, password = userinfo.split(":", 1)
        else:
            decoded = base64.b64decode(fix_b64(body)).decode("utf-8")
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)

        if ":" not in hostport:
            return None
        host, port_str = hostport.rsplit(":", 1)

        return build_normalized_ss(host, port_str, method, password)
    except Exception:
        return None


def extract_from_json_payload(data) -> tuple[int, list]:
    """استخراج کانفیگ‌ها از خروجی JSON (مانند API سایت Shadowmere و استاندارد SIP008)"""
    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        if isinstance(data.get("servers"), list):
            items = data["servers"]
        elif "server" in data and "server_port" in data:
            items = [data]

    parsed_list = []
    for item in items:
        if not isinstance(item, dict):
            continue
        host = item.get("server") or item.get("host") or item.get("address")
        port = item.get("server_port") or item.get("port")
        method = item.get("method") or item.get("cipher")
        password = item.get("password")
        plugin = item.get("plugin") or ""

        parsed = build_normalized_ss(host, port, method, password, plugin)
        if parsed:
            parsed_list.append(parsed)

    return len(items), parsed_list


def fetch_subscription_content(url: str, session: requests.Session) -> str:
    """دریافت محتوای سابسکریپشن با هدرهای استاندارد JSON/Browser و مسیر پشتیبان برای خطای 403"""
    r = session.get(url, timeout=15)
    if r.status_code == 403 and "raw.githubusercontent.com" not in url:
        # تلاش مجدد از طریق رله عمومی در صورت مسدود شدن IP دیتاسنتر گیت‌هاب توسط کلودفلر
        proxy_fetch_url = f"https://api.allorigins.win/raw?url={urllib.parse.quote(url, safe='')}"
        r = session.get(proxy_fetch_url, timeout=18)

    r.raise_for_status()
    return r.text.strip()


def resolve_host(host: str):
    """حل DNS با پشتیبانی از IPv4 و IPv6 و اعتبارسنجی عمومی بودن IP"""
    try:
        if is_valid_public_ip(host):
            return host
        info = socket.getaddrinfo(host, None)
        for item in info:
            ip_candidate = item[4][0]
            if is_valid_public_ip(ip_candidate):
                return ip_candidate
        return None
    except Exception:
        return None


def poll_subscriptions() -> dict:
    """دریافت، تشخیص خودکار فرمت (JSON / Base64 / Plain)، حل DNS موازی و یکتاسازی"""
    if not os.path.exists(SUBS_FILE):
        print(f"[!] File {SUBS_FILE} not found!")
        return {}

    with open(SUBS_FILE, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    print(f"[*] Found {len(urls)} subscription URLs in {SUBS_FILE}")

    session = requests.Session()
    session.headers.update({
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
    })

    raw_candidates = {}

    for url in urls:
        try:
            content = fetch_subscription_content(url, session)
            fmt_label = "text"
            raw_count = 0
            valid_syntax = 0

            # حالت ۱: بررسی فرمت JSON (مانند خروجی /api/sub/ در Shadowmere)
            json_handled = False
            if content.startswith("[") or content.startswith("{"):
                try:
                    json_data = json.loads(content)
                    raw_count, parsed_items = extract_from_json_payload(json_data)
                    fmt_label = "json"
                    json_handled = True
                    for parsed in parsed_items:
                        raw_key = f"{parsed['host'].lower()}:{parsed['port']}"
                        if raw_key not in raw_candidates:
                            raw_candidates[raw_key] = parsed
                            valid_syntax += 1
                except Exception:
                    json_handled = False

            # حالت ۲: فرمت متنی یا Base64 حاوی لینک‌های ss://
            if not json_handled:
                if "ss://" not in content:
                    try:
                        decoded_text = base64.b64decode(fix_b64(content)).decode("utf-8", errors="ignore")
                        if "ss://" in decoded_text:
                            content = decoded_text
                            fmt_label = "base64"
                    except Exception:
                        pass

                raw_links = re.findall(r"ss://[^\s\"'<>]+", content)
                raw_count = len(raw_links)
                for raw in raw_links:
                    parsed = parse_ss_syntax(raw)
                    if parsed:
                        raw_key = f"{parsed['host'].lower()}:{parsed['port']}"
                        if raw_key not in raw_candidates:
                            raw_candidates[raw_key] = parsed
                            valid_syntax += 1

            print(
                f"    -> {url[:52]}... | format: {fmt_label} | raw: {raw_count} | valid: {valid_syntax}"
            )
        except Exception as e:
            print(f"[!] Error polling {url}: {e}")

    # حل موازی DNS برای تمام دامنه‌های منحصربه‌فرد
    unique_hosts = list({item["host"] for item in raw_candidates.values()})
    print(f"[*] Resolving DNS for {len(unique_hosts)} unique hosts in parallel...")
    host_to_ip = {}

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_map = {executor.submit(resolve_host, h): h for h in unique_hosts}
        for fut in as_completed(future_map):
            h = future_map[fut]
            ip = fut.result()
            if ip:
                host_to_ip[h] = ip

    found_proxies = {}
    for item in raw_candidates.values():
        entry_ip = host_to_ip.get(item["host"])
        if not entry_ip:
            continue
        dedup_key = f"{entry_ip}:{item['port']}"
        if dedup_key not in found_proxies:
            found_proxies[dedup_key] = {
                "key": dedup_key,
                "url": item["url"],
                "entry_ip": entry_ip,
                "host": item["host"],
                "port": item["port"],
                "method": item["method"],
                "password": item["password"],
            }

    return found_proxies


def get_location_info(ip: str, geo_reader) -> dict:
    """تشخیص کشور، شهر و پرچم بر اساس IP خروجی واقعی"""
    default_info = {"country_code": "XX", "location_tag": "🌐 Unknown"}
    if not geo_reader or not ip:
        return default_info

    try:
        resp = geo_reader.city(ip)
        country_code = resp.country.iso_code or "XX"
        country_name = resp.country.name
        city = resp.city.name
        subdivision = resp.subdivisions.most_specific.iso_code if resp.subdivisions else None
        flag = country_code_to_flag(country_code)

        parts = [p for p in [city, subdivision, country_name] if p]
        location_str = ", ".join(parts) if parts else "Unknown"

        return {
            "country_code": country_code,
            "location_tag": f"{flag} {location_str}",
        }
    except Exception:
        return default_info


def wait_for_local_port(port: int, proc: subprocess.Popen, timeout: float = 1.5) -> bool:
    """انتظار هوشمند تا لحظه آماده شدن پورت لوکال sing-box (بدون تاخیر ثابت)"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.1)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.05)
    return False


def test_proxy(proxy_data: dict, port_offset: int, runner_ip: str):
    """تست چندمرحله‌ای: اتصال + جلوگیری از نشت IP + پینگ واقعی + سرعت دانلود از ۲ منبع"""
    local_port = 20000 + (port_offset % 30000)
    cfg = {
        "log": {"level": "panic"},
        "inbounds": [
            {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": local_port}
        ],
        "outbounds": [
            {
                "type": "shadowsocks",
                "tag": "out",
                "server": proxy_data["host"],
                "server_port": proxy_data["port"],
                "method": proxy_data["method"],
                "password": proxy_data["password"],
            }
        ],
    }

    proxies = {
        "http": f"socks5h://127.0.0.1:{local_port}",
        "https": f"socks5h://127.0.0.1:{local_port}",
    }

    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
    json.dump(cfg, tmp)
    tmp.close()

    proc = None
    try:
        proc = subprocess.Popen(
            [SINGBOX_BIN, "run", "-c", tmp.name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not wait_for_local_port(local_port, proc):
            return False, 0.0, 0, None

        # مرحله ۱: تست اتصال، اندازه‌گیری تاخیر (Latency) و دریافت IP خروجی
        exit_ip = None
        latency_ms = 0

        for trace_url in ["http://www.cloudflare.com/cdn-cgi/trace", "http://api.ipify.org"]:
            try:
                t0 = time.perf_counter()
                resp = requests.get(trace_url, proxies=proxies, timeout=CONNECT_TIMEOUT)
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                if resp.status_code == 200:
                    if "ip=" in resp.text:
                        m = re.search(r"ip=([^\s]+)", resp.text)
                        candidate_ip = m.group(1).strip() if m else ""
                    else:
                        candidate_ip = resp.text.strip()

                    if is_valid_public_ip(candidate_ip):
                        exit_ip = candidate_ip
                        latency_ms = elapsed_ms
                        break
            except Exception:
                continue

        if not exit_ip:
            return False, 0.0, 0, None

        # رد کردن پروکسی‌هایی که IP را تغییر نمی‌دهند (Transparent / Leak)
        if runner_ip and exit_ip == runner_ip:
            return False, 0.0, latency_ms, None

        # فیلتر تاخیر بیش از حد
        if latency_ms > MAX_LATENCY_MS:
            return False, 0.0, latency_ms, exit_ip

        if not ENABLE_SPEED_TEST:
            return True, 0.0, latency_ms, exit_ip

        # مرحله ۲: تست پهنای باند واقعی از ۲ منبع مستقل (با جداسازی زمان هندشیک از دانلود)
        speed_urls = [
            f"https://speed.cloudflare.com/__down?bytes={DOWNLOAD_BYTES}",
            "https://fsn1-speed.hetzner.com/100MB.bin",
        ]

        best_speed = 0.0
        for test_url in speed_urls:
            dl = None
            try:
                dl = requests.get(
                    test_url,
                    proxies=proxies,
                    timeout=(CONNECT_TIMEOUT, DOWNLOAD_TIMEOUT),
                    stream=True,
                )
                if dl.status_code != 200:
                    continue

                downloaded = 0
                dl_start = time.perf_counter()
                for chunk in dl.iter_content(chunk_size=65536):
                    if chunk:
                        downloaded += len(chunk)
                        if downloaded >= DOWNLOAD_BYTES:
                            break

                dl_elapsed = time.perf_counter() - dl_start
                if downloaded >= DOWNLOAD_BYTES and dl_elapsed > 0:
                    speed_kbps = round((downloaded / 1024) / dl_elapsed, 1)
                    if speed_kbps > best_speed:
                        best_speed = speed_kbps
                    if best_speed >= MIN_SPEED_KBPS:
                        break
            except Exception:
                continue
            finally:
                if dl:
                    dl.close()

        if best_speed < MIN_SPEED_KBPS:
            return False, best_speed, latency_ms, exit_ip

        return True, best_speed, latency_ms, exit_ip
    except Exception:
        return False, 0.0, 0, None
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        if os.path.exists(tmp.name):
            os.remove(tmp.name)


def compute_quality_score(item: dict) -> float:
    """محاسبه امتیاز ترکیبی کیفیت بر اساس سرعت، پایداری و پینگ"""
    speed = item.get("speed_kbps", 0.0)
    uptime = item.get("uptime", 0.0)
    latency = item.get("latency_ms", 1000)
    return round((speed * 0.6) + (uptime * 2.0) - (latency * 0.05), 2)


def save_sub_pair(base_path: str, links: list):
    """ذخیره همزمان فایل متنی و فایل Base64 سابسکریپشن"""
    plain = "\n".join(links)
    with open(f"{base_path}.txt", "w", encoding="utf-8") as f:
        f.write(plain)
    with open(f"{base_path}_base64.txt", "w", encoding="utf-8") as f:
        f.write(base64.b64encode(plain.encode("utf-8")).decode("utf-8"))


def generate_subs(state: dict):
    """تولید فایل‌های سابسکریپشن رتبه‌بندی‌شده: کلی، پرسرعت، پایدار، کشور و پورت"""
    if os.path.exists(OUTPUT_DIR):
        shutil.rmtree(OUTPUT_DIR)
    os.makedirs(os.path.join(OUTPUT_DIR, "by_country"), exist_ok=True)
    os.makedirs(os.path.join(OUTPUT_DIR, "by_port"), exist_ok=True)

    active_items = [item for item in state.values() if item.get("is_active")]
    sorted_items = sorted(active_items, key=compute_quality_score, reverse=True)

    all_links = []
    fast_links = []
    stable_links = []
    by_country = {}
    by_port = {}

    for item in sorted_items:
        loc_tag = item.get("location_tag", "🌐 Unknown")
        speed = item.get("speed_kbps", 0)
        latency = item.get("latency_ms", 0)

        if ENABLE_SPEED_TEST and speed > 0:
            full_tag = f"{loc_tag} | {int(speed)}KB/s | {latency}ms"
        else:
            full_tag = f"{loc_tag} | {latency}ms"

        tagged_url = f"{item['url']}#{urllib.parse.quote(full_tag)}"

        all_links.append(tagged_url)

        if ENABLE_SPEED_TEST and speed >= FAST_SPEED_KBPS:
            fast_links.append(tagged_url)

        if item.get("uptime", 0) >= STABLE_MIN_UPTIME and item.get("times_checked", 0) >= 2:
            stable_links.append(tagged_url)

        by_country.setdefault(item.get("country_code", "XX"), []).append(tagged_url)
        by_port.setdefault(str(item["port"]), []).append(tagged_url)

    save_sub_pair(os.path.join(OUTPUT_DIR, "all"), all_links)
    save_sub_pair(os.path.join(OUTPUT_DIR, "fast"), fast_links)
    save_sub_pair(os.path.join(OUTPUT_DIR, "stable"), stable_links)

    for country, links in by_country.items():
        save_sub_pair(os.path.join(OUTPUT_DIR, "by_country", country), links)

    for port, links in by_port.items():
        save_sub_pair(os.path.join(OUTPUT_DIR, "by_port", port), links)

    print(
        f"[*] Generated subs -> All: {len(all_links)} | Fast: {len(fast_links)} | "
        f"Stable: {len(stable_links)} | Countries: {len(by_country)}"
    )


def main():
    if not os.path.exists(SINGBOX_BIN):
        print(f"[!] Error: {SINGBOX_BIN} binary not found!")
        return

    runner_ip = get_runner_ip()
    state = load_state()
    polled = poll_subscriptions()
    print(f"[*] Existing in state: {len(state)} | Polled valid unique: {len(polled)}")

    new_keys = [k for k in polled.keys() if k not in state]
    random.shuffle(new_keys)
    new_keys = new_keys[:MAX_NEW_PER_RUN]
    to_test = {**state, **{k: polled[k] for k in new_keys}}
    print(f"[*] Testing {len(to_test)} proxies ({len(state)} existing + {len(new_keys)} new)...")

    geo_reader = None
    if os.path.exists(GEOIP_DB):
        try:
            geo_reader = geoip2.database.Reader(GEOIP_DB)
        except Exception as e:
            print(f"[!] Warning: Could not open {GEOIP_DB}: {e}")

    now_iso = datetime.now(timezone.utc).isoformat()
    results = {}

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(test_proxy, data, idx, runner_ip): key
            for idx, (key, data) in enumerate(to_test.items())
        }
        for future in as_completed(futures):
            key = futures[future]
            results[key] = future.result()

    passed_count = sum(1 for ok, _, _, _ in results.values() if ok)
    print(f"[*] Test finished: {passed_count}/{len(results)} proxies passed all quality filters.")

    updated_state = {}
    for key, (is_ok, speed_kbps, latency_ms, exit_ip) in results.items():
        if key in state:
            entry = state[key]
            entry["times_checked"] += 1
            if is_ok:
                entry["times_succeeded"] += 1
                entry["speed_kbps"] = speed_kbps
                entry["latency_ms"] = latency_ms
                if exit_ip and exit_ip != entry.get("exit_ip"):
                    loc = get_location_info(exit_ip, geo_reader)
                    entry["exit_ip"] = exit_ip
                    entry["country_code"] = loc["country_code"]
                    entry["location_tag"] = loc["location_tag"]

            entry["uptime"] = round((entry["times_succeeded"] / entry["times_checked"]) * 100, 1)
            entry["is_active"] = is_ok
            entry["last_checked"] = now_iso

            if entry["times_checked"] >= MIN_CHECKS_BEFORE_PRUNE and entry["uptime"] < MIN_UPTIME_PERCENT:
                continue
            updated_state[key] = entry
        else:
            if is_ok:
                data = polled[key]
                loc = get_location_info(exit_ip or data["entry_ip"], geo_reader)
                updated_state[key] = {
                    "key": key,
                    "url": data["url"],
                    "entry_ip": data["entry_ip"],
                    "exit_ip": exit_ip,
                    "host": data["host"],
                    "port": data["port"],
                    "method": data["method"],
                    "password": data["password"],
                    "country_code": loc["country_code"],
                    "location_tag": loc["location_tag"],
                    "speed_kbps": speed_kbps,
                    "latency_ms": latency_ms,
                    "times_checked": 1,
                    "times_succeeded": 1,
                    "uptime": 100.0,
                    "is_active": True,
                    "last_checked": now_iso,
                }

    if geo_reader:
        geo_reader.close()

    # محدودسازی حجم state.json با نگه داشتن باکیفیت‌ترین سرورها
    if len(updated_state) > MAX_TRACKED_PROXIES:
        top_keys = sorted(
            updated_state.keys(),
            key=lambda k: compute_quality_score(updated_state[k]),
            reverse=True,
        )[:MAX_TRACKED_PROXIES]
        updated_state = {k: updated_state[k] for k in top_keys}

    save_state(updated_state)
    generate_subs(updated_state)


if __name__ == "__main__":
    main()
