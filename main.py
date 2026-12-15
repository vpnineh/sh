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
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import geoip2.database

# ================= تنظیمات اصلی =================
SUBS_FILE = "subscriptions.txt"
DB_FILE = "database.json"
OUTPUT_DIR = "output"
SINGBOX_BIN = "./sing-box"
GEOIP_DB = "GeoLite2-City.mmdb"

# منطق حذف و پایداری Shadowmere
MIN_CHECKS_BEFORE_PRUNE = 3    # حداقل دفعات تست قبل از حذف سرور قدیمی
MIN_UPTIME_PERCENT = 30.0      # حداقل درصد پایداری برای ماندن در دیتابیس
MAX_NEW_PER_RUN = 150          # سقف کانفیگ‌های جدید در هر اجرا
MAX_WORKERS = 15               # تعداد تست هم‌زمان

# تنظیمات تست واقعی و دانلود
CONNECT_TIMEOUT = 6            # تایم‌اوت اتصال اولیه (ثانیه)
DOWNLOAD_BYTES = 1048576       # حجم فایل تست دانلود (1 مگابایت)
DOWNLOAD_TIMEOUT = 15          # حداکثر زمان مجاز برای دانلود (ثانیه)
MIN_SPEED_KBPS = 150           # حداقل سرعت دانلود قابل قبول (KB/s)
# ================================================


def fix_b64(data: str) -> str:
    data = data.strip().replace("-", "+").replace("_", "/")
    return data + "=" * (-len(data) % 4)


def country_code_to_flag(code: str) -> str:
    """تبدیل کد دوحرفی کشور (مثل FR) به ایموجی پرچم (🇫🇷)"""
    if not code or len(code) != 2:
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())


def load_db() -> dict:
    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_db(db: dict):
    with open(DB_FILE, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)


def resolve_ip(host: str):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def parse_ss(link: str):
    """استانداردسازی کلید Shadowsocks و استخراج IP برای حذف تکراری‌ها"""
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

        ip = resolve_ip(host)
        if not ip:
            return None

        # کلید یکتا بر اساس IP و Port برای حذف تکراری‌ها
        dedup_key = f"{ip}:{port}"
        b64_cred = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
        normalized_url = f"ss://{b64_cred}@{host}:{port}"

        return {
            "key": dedup_key,
            "url": normalized_url,
            "ip": ip,
            "host": host,
            "port": port,
            "method": method,
            "password": password,
        }
    except Exception:
        return None


def poll_subscriptions() -> dict:
    """خواندن لینک‌های ساب و حذف تکراری‌ها بر اساس IP:Port"""
    found_proxies = {}
    if not os.path.exists(SUBS_FILE):
        return found_proxies

    with open(SUBS_FILE, "r", encoding="utf-8") as f:
        urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    for url in urls:
        try:
            r = requests.get(url, timeout=15)
            content = r.text.strip()
            if "ss://" not in content:
                try:
                    content = base64.b64decode(fix_b64(content)).decode("utf-8", errors="ignore")
                except Exception:
                    pass
            for raw in re.findall(r"ss://[^\s\"'<>]+", content):
                parsed = parse_ss(raw)
                if parsed and parsed["key"] not in found_proxies:
                    found_proxies[parsed["key"]] = parsed
        except Exception as e:
            print(f"[!] Error polling {url}: {e}")

    return found_proxies


def get_location_info(ip: str, geo_reader) -> dict:
    """تشخیص دقیق پرچم، شهر، استان و کشور (مشابه 🇫🇷 Paris, IDF, France)"""
    default_info = {
        "country_code": "XX",
        "location_tag": "🌐 Unknown",
    }
    if not geo_reader:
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
    """تست اتصال واقعی + تست دانلود ۱ مگابایتی با sing-box"""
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
        time.sleep(1.0)

        # مرحله ۱: تست اتصال واقعی (معادل ShadowTest)
        resp = requests.get(
            "http://cp.cloudflare.com/generate_204",
            proxies=proxies,
            timeout=CONNECT_TIMEOUT,
        )
        if resp.status_code != 204:
            return False, 0.0

        # مرحله ۲: تست دانلود واقعی ۱ مگابایتی
        start_time = time.time()
        dl = requests.get(
            f"https://speed.cloudflare.com/__down?bytes={DOWNLOAD_BYTES}",
            proxies=proxies,
            timeout=DOWNLOAD_TIMEOUT,
            stream=True,
        )
        if dl.status_code != 200:
            return False, 0.0

        downloaded = 0
        for chunk in dl.iter_content(chunk_size=65536):
            if chunk:
                downloaded += len(chunk)

        elapsed = time.time() - start_time
        if downloaded < DOWNLOAD_BYTES or elapsed <= 0:
            return False, 0.0

        speed_kbps = round((downloaded / 1024) / elapsed, 1)
        if speed_kbps < MIN_SPEED_KBPS:
            return False, speed_kbps

        return True, speed_kbps
    except Exception:
        return False, 0.0
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        if os.path.exists(tmp.name):
            os.remove(tmp.name)


def generate_outputs(db: dict):
    """ساخت خروجی‌های کلی، تفکیک کشور و تفکیک پورت با تگ دقیق لوکیشن"""
    if os.path.exists(OUTPUT_DIR):
        shutil.rmtree(OUTPUT_DIR)
    os.makedirs(os.path.join(OUTPUT_DIR, "by_country"), exist_ok=True)
    os.makedirs(os.path.join(OUTPUT_DIR, "by_port"), exist_ok=True)

    active_links = []
    by_country = {}
    by_port = {}

    # مرتب‌سازی بر اساس بالاترین Uptime و سپس بیشترین سرعت دانلود
    sorted_items = sorted(
        db.values(),
        key=lambda x: (x.get("uptime", 0), x.get("speed_kbps", 0)),
        reverse=True,
    )

    for item in sorted_items:
        if not item.get("is_active"):
            continue

        # تگ نهایی دقیقاً مشابه خروجی Shadowmere (مثلاً: 🇫🇷 Paris, IDF, France)
        tag = item.get("location_tag", "🌐 Unknown")
        tagged_url = f"{item['url']}#{urllib.parse.quote(tag)}"

        active_links.append(tagged_url)
        by_country.setdefault(item.get("country_code", "XX"), []).append(tagged_url)
        by_port.setdefault(str(item["port"]), []).append(tagged_url)

    # ۱. خروجی کل سرورهای فعال
    all_plain = "\n".join(active_links)
    with open(os.path.join(OUTPUT_DIR, "all.txt"), "w", encoding="utf-8") as f:
        f.write(all_plain)
    with open(os.path.join(OUTPUT_DIR, "all_base64.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode(all_plain.encode()).decode())

    # ۲. خروجی تفکیک‌شده بر اساس کشور
    for country, links in by_country.items():
        with open(os.path.join(OUTPUT_DIR, "by_country", f"{country}.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(links))

    # ۳. خروجی تفکیک‌شده بر اساس پورت
    for port, links in by_port.items():
        with open(os.path.join(OUTPUT_DIR, "by_port", f"{port}.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(links))

    print(f"[*] Generated outputs: {len(active_links)} active proxies across {len(by_country)} countries.")


def main():
    db = load_db()
    polled = poll_subscriptions()
    print(f"[*] Existing in DB (unique IP:Port): {len(db)} | Polled unique: {len(polled)}")

    # افزودن سرورهای جدیدی که IP:Port آن‌ها در دیتابیس نیست
    new_keys = [k for k in polled.keys() if k not in db][:MAX_NEW_PER_RUN]
    to_test = {**db, **{k: polled[k] for k in new_keys}}

    geo_reader = geoip2.database.Reader(GEOIP_DB) if os.path.exists(GEOIP_DB) else None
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

    updated_db = {}
    for key, (is_ok, speed_kbps) in results.items():
        if key in db:
            # سرور قدیمی
            entry = db[key]
            entry["times_checked"] += 1
            if is_ok:
                entry["times_succeeded"] += 1
                entry["speed_kbps"] = speed_kbps
            entry["uptime"] = round((entry["times_succeeded"] / entry["times_checked"]) * 100, 1)
            entry["is_active"] = is_ok
            entry["last_checked"] = now_iso

            if entry["times_checked"] >= MIN_CHECKS_BEFORE_PRUNE and entry["uptime"] < MIN_UPTIME_PERCENT:
                continue
            updated_db[key] = entry
        else:
            # سرور جدید: فقط در صورت قبولی در تست اتصال و دانلود وارد دیتابیس می‌شود
            if is_ok:
                data = polled[key]
                loc = get_location_info(data["ip"], geo_reader)
                updated_db[key] = {
                    "key": key,
                    "url": data["url"],
                    "ip": data["ip"],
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

    save_db(updated_db)
    generate_outputs(updated_db)


if __name__ == "__main__":
    main()
