import os
import re
import json
import time
import base64
import socket
import shutil
import tempfile
import subprocess
import urllib.parse
import random
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import geoip2.database

# ================= تنظیمات اصلی =================
SUBS_FILE = "subscriptions.txt"
STATE_FILE = "state.json"      # نگهداری آمار Uptime بین اجراها
OUTPUT_DIR = "sub"             # پوشه نهایی فایل‌های سابسکریپشن
SINGBOX_BIN = "./sing-box"
GEOIP_DB = "GeoLite2-City.mmdb"

# منطق پایداری و حذف (مشابه Shadowmere)
MIN_CHECKS_BEFORE_PRUNE = 3    # حداقل دفعات تست قبل از حذف سرور ضعیف
MIN_UPTIME_PERCENT = 30.0      # حداقل درصد پایداری برای ماندن
MAX_NEW_PER_RUN = 500          # سقف کانفیگ‌های جدید در هر اجرا
MAX_WORKERS = 25               # تعداد تست هم‌زمان

# تنظیمات تست اتصال و سرعت
CONNECT_TIMEOUT = 8            # تایم‌اوت گرفتن IP خروجی (ثانیه)
ENABLE_SPEED_TEST = False      # برای فیلتر سرعت (مثل 50 KB/s) این گزینه را True کنید
DOWNLOAD_BYTES = 262144        # حجم تست دانلود (256 کیلوبایت)
DOWNLOAD_TIMEOUT = 12          # تایم‌اوت دانلود (ثانیه)
MIN_SPEED_KBPS = 50            # حداقل سرعت قابل قبول (KB/s)
# ================================================


def fix_b64(data: str) -> str:
    data = data.strip().replace("-", "+").replace("_", "/")
    return data + "=" * (-len(data) % 4)


def country_code_to_flag(code: str) -> str:
    if not code or len(code) != 2:
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())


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


def resolve_ip(host: str):
    """پشتیبانی از IPv4 و IPv6"""
    try:
        info = socket.getaddrinfo(host, None)
        return info[0][4][0] if info else None
    except Exception:
        return None


def parse_ss(link: str):
    """استانداردسازی لینک Shadowsocks و ساخت کلید یکتا"""
    try:
        clean_link = link.split("#")[0].strip()
        if not clean_link.startswith("ss://"):
            return None
        body = clean_link[5:].split("?")[0]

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
        host = host.strip("[]")
        port = int(port_str)

        entry_ip = resolve_ip(host)
        if not entry_ip:
            return None

        dedup_key = f"{entry_ip}:{port}"
        b64_cred = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        formatted_host = f"[{host}]" if ":" in host else host
        normalized_url = f"ss://{b64_cred}@{formatted_host}:{port}"

        return {
            "key": dedup_key,
            "url": normalized_url,
            "entry_ip": entry_ip,
            "host": host,
            "port": port,
            "method": method,
            "password": password,
        }
    except Exception:
        return None


def poll_subscriptions() -> dict:
    """دریافت و تجمیع کانفیگ‌ها از فایل subscriptions.txt"""
    found_proxies = {}
    if not os.path.exists(SUBS_FILE):
        print(f"[!] File {SUBS_FILE} not found!")
        return found_proxies

    with open(SUBS_FILE, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    print(f"[*] Found {len(urls)} subscription URLs in {SUBS_FILE}")
    headers = {"User-Agent": "Mozilla/5.0"}

    for url in urls:
        try:
            r = requests.get(url, headers=headers, timeout=15)
            r.raise_for_status()
            content = r.text.strip()
            if "ss://" not in content:
                try:
                    content = base64.b64decode(fix_b64(content)).decode("utf-8", errors="ignore")
                except Exception:
                    pass

            raw_links = re.findall(r"ss://[^\s\"'<>]+", content)
            added_from_url = 0
            for raw in raw_links:
                parsed = parse_ss(raw)
                if parsed and parsed["key"] not in found_proxies:
                    found_proxies[parsed["key"]] = parsed
                    added_from_url += 1

            print(f"    -> {url[:60]}... | raw ss: {len(raw_links)} | new unique: {added_from_url}")
        except Exception as e:
            print(f"[!] Error polling {url}: {e}")

    return found_proxies


def get_location_info(ip: str, geo_reader) -> dict:
    """تشخیص پرچم، شهر، استان و کشور بر اساس IP خروجی واقعی"""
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


def test_proxy(proxy_data: dict, port_offset: int):
    """تست اتصال + استخراج IP خروجی واقعی (مشابه ShadowTest) + تست سرعت اختیاری"""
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
        time.sleep(0.6)
        if proc.poll() is not None:
            return False, 0.0, None

        # مرحله ۱: تست اتصال واقعی و گرفتن IP خروجی سرور (مشابه ShadowTest)
        trace = requests.get(
            "http://www.cloudflare.com/cdn-cgi/trace",
            proxies=proxies,
            timeout=CONNECT_TIMEOUT,
        )
        if trace.status_code != 200:
            return False, 0.0, None

        ip_match = re.search(r"ip=([^\s]+)", trace.text)
        if not ip_match:
            return False, 0.0, None
        exit_ip = ip_match.group(1).strip()

        if not ENABLE_SPEED_TEST:
            return True, 0.0, exit_ip

        # مرحله ۲: تست دانلود واقعی (در صورت فعال بودن)
        start_time = time.time()
        dl = requests.get(
            f"https://speed.cloudflare.com/__down?bytes={DOWNLOAD_BYTES}",
            proxies=proxies,
            timeout=DOWNLOAD_TIMEOUT,
            stream=True,
        )
        if dl.status_code != 200:
            return False, 0.0, exit_ip

        downloaded = 0
        for chunk in dl.iter_content(chunk_size=65536):
            if chunk:
                downloaded += len(chunk)

        elapsed = time.time() - start_time
        if downloaded < DOWNLOAD_BYTES or elapsed <= 0:
            return False, 0.0, exit_ip

        speed_kbps = round((downloaded / 1024) / elapsed, 1)
        if speed_kbps < MIN_SPEED_KBPS:
            return False, speed_kbps, exit_ip

        return True, speed_kbps, exit_ip
    except Exception:
        return False, 0.0, None
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        if os.path.exists(tmp.name):
            os.remove(tmp.name)


def save_sub_pair(base_path: str, links: list):
    """ذخیره همزمان فایل متنی و فایل Base64 سابسکریپشن"""
    plain = "\n".join(links)
    with open(f"{base_path}.txt", "w", encoding="utf-8") as f:
        f.write(plain)
    with open(f"{base_path}_base64.txt", "w", encoding="utf-8") as f:
        f.write(base64.b64encode(plain.encode("utf-8")).decode("utf-8"))


def generate_subs(state: dict):
    """تولید فایل‌های سابسکریپشن کلی، به تفکیک کشور و به تفکیک پورت"""
    if os.path.exists(OUTPUT_DIR):
        shutil.rmtree(OUTPUT_DIR)
    os.makedirs(os.path.join(OUTPUT_DIR, "by_country"), exist_ok=True)
    os.makedirs(os.path.join(OUTPUT_DIR, "by_port"), exist_ok=True)

    active_links = []
    by_country = {}
    by_port = {}

    sorted_items = sorted(
        state.values(),
        key=lambda x: (x.get("uptime", 0), x.get("speed_kbps", 0)),
        reverse=True,
    )

    for item in sorted_items:
        if not item.get("is_active"):
            continue

        tag = item.get("location_tag", "🌐 Unknown")
        tagged_url = f"{item['url']}#{urllib.parse.quote(tag)}"

        active_links.append(tagged_url)
        by_country.setdefault(item.get("country_code", "XX"), []).append(tagged_url)
        by_port.setdefault(str(item["port"]), []).append(tagged_url)

    save_sub_pair(os.path.join(OUTPUT_DIR, "all"), active_links)

    for country, links in by_country.items():
        save_sub_pair(os.path.join(OUTPUT_DIR, "by_country", country), links)

    for port, links in by_port.items():
        save_sub_pair(os.path.join(OUTPUT_DIR, "by_port", port), links)

    print(f"[*] Generated subs: {len(active_links)} active proxies across {len(by_country)} countries.")


def main():
    if not os.path.exists(SINGBOX_BIN):
        print(f"[!] Error: {SINGBOX_BIN} binary not found!")
        return

    state = load_state()
    polled = poll_subscriptions()
    print(f"[*] Existing in state: {len(state)} | Polled unique: {len(polled)}")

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
            executor.submit(test_proxy, data, idx): key
            for idx, (key, data) in enumerate(to_test.items())
        }
        for future in as_completed(futures):
            key = futures[future]
            results[key] = future.result()

    passed_count = sum(1 for ok, _, _ in results.values() if ok)
    print(f"[*] Test finished: {passed_count}/{len(results)} proxies passed.")

    updated_state = {}
    for key, (is_ok, speed_kbps, exit_ip) in results.items():
        if key in state:
            entry = state[key]
            entry["times_checked"] += 1
            if is_ok:
                entry["times_succeeded"] += 1
                entry["speed_kbps"] = speed_kbps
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
                    "times_checked": 1,
                    "times_succeeded": 1,
                    "uptime": 100.0,
                    "is_active": True,
                    "last_checked": now_iso,
                }

    if geo_reader:
        geo_reader.close()

    save_state(updated_state)
    generate_subs(updated_state)


if __name__ == "__main__":
    main()
