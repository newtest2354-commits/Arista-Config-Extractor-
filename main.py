import os
import re
import json
import base64
import requests

from pathlib import Path
from urllib.parse import urlsplit
from bs4 import BeautifulSoup
from datetime import datetime, timezone, timedelta

CHANNELS = os.getenv("TELEGRAM_CHANNELS", "").splitlines()
MAX_PAGES = int(os.getenv("MAX_PAGES", "5"))
REQUEST_TIMEOUT = 30

OUTPUT_DIR = Path("output")

PROTOCOLS = {
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "ss": "shadowsocks",
    "hysteria": "hysteria",
    "hysteria2": "hysteria2",
}

SCHEME_PATTERN = re.compile(
    r"(?i)(?<![a-zA-Z0-9+.-])"
    r"(vless|vmess|trojan|ss|hysteria2|hysteria)://"
)

TRAILING_CHARS = ".,;:!?،؛»\"'"

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
    )
})


def normalize_channel_url(value):
    value = value.strip()
    if not value:
        return None

    value = value.rstrip("/")
    match = re.search(
        r"(?:https?://)?t\.me/(?:s/)?([a-zA-Z0-9_]+)",
        value,
        re.I
    )

    if not match:
        return None

    return f"https://t.me/s/{match.group(1)}"


def decode_base64(value):
    value = value.strip()
    value += "=" * (-len(value) % 4)

    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(value.encode()).decode("utf-8-sig")
        except Exception:
            pass

    raise ValueError("Invalid Base64")


def valid_host_port(host, port):
    if not host or any(c.isspace() for c in host):
        return False

    try:
        port = int(port)
        return 1 <= port <= 65535
    except (TypeError, ValueError):
        return False


def validate_vmess(link):
    payload = link[len("vmess://"):].split("#", 1)[0]

    try:
        data = json.loads(decode_base64(payload))
        host = data.get("add")
        port = data.get("port")
        user_id = data.get("id")

        return bool(
            host
            and user_id
            and valid_host_port(host, port)
        )
    except Exception:
        return False


def validate_ss(link):
    payload = link[len("ss://"):]
    payload = payload.split("#", 1)[0]

    try:
        parsed = urlsplit("ss://" + payload)

        if parsed.hostname and parsed.port:
            return valid_host_port(parsed.hostname, parsed.port)

    except ValueError:
        pass

    encoded = payload.split("?", 1)[0]

    if "@" in encoded:
        encoded = encoded.rsplit("@", 1)[0]

    try:
        decoded = decode_base64(encoded)

        if "@" not in decoded:
            return False

        credentials, server = decoded.rsplit("@", 1)
        host, separator, port = server.rpartition(":")

        return bool(
            credentials
            and separator
            and valid_host_port(host.strip("[]"), port)
        )
    except Exception:
        return False


def validate_uri(link, scheme):
    try:
        parsed = urlsplit(link)

        if parsed.scheme.lower() != scheme:
            return False

        host = parsed.hostname
        port = parsed.port

        if not host:
            return False

        if port is not None and not 1 <= port <= 65535:
            return False

        if scheme in ("vless", "trojan"):
            return bool(parsed.username)

        if scheme in ("hysteria", "hysteria2"):
            return bool(
                parsed.username
                or parsed.password
                or parsed.query
            )

        return True

    except ValueError:
        return False


def validate_config(link, scheme):
    if scheme == "vmess":
        return validate_vmess(link)

    if scheme == "ss":
        return validate_ss(link)

    return validate_uri(link, scheme)


def extract_configs(text):
    results = []

    matches = list(SCHEME_PATTERN.finditer(text))

    for index, match in enumerate(matches):
        start = match.start()

        if index + 1 < len(matches):
            end = matches[index + 1].start()
        else:
            end = len(text)

        candidate = text[start:end].strip()

        candidate = re.split(
            r"[\s<>\[\]{}|`]",
            candidate,
            maxsplit=1
        )[0]

        candidate = candidate.rstrip(TRAILING_CHARS)

        scheme = match.group(1).lower()

        if candidate and validate_config(candidate, scheme):
            results.append((PROTOCOLS[scheme], candidate))

    return results


def get_channel_name(url):
    return url.rstrip("/").split("/")[-1]


def get_message_post_time(post):
    time_tag = post.find("time")

    if not time_tag:
        return None

    dt_str = time_tag.get("datetime")

    if not dt_str:
        return None

    try:
        normalized = dt_str.strip()

        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"

        post_time = datetime.fromisoformat(normalized)

        if post_time.tzinfo is None:
            post_time = post_time.replace(tzinfo=timezone.utc)
        else:
            post_time = post_time.astimezone(timezone.utc)

        return post_time

    except (ValueError, TypeError, AttributeError):
        return None


def is_today_message(post):
    post_time = get_message_post_time(post)

    if post_time is None:
        return False

    now = datetime.now(timezone.utc)

    age = now - post_time

    return timedelta(0) <= age <= timedelta(hours=24)


def fetch_channel_page(url):
    response = SESSION.get(
        url,
        timeout=REQUEST_TIMEOUT
    )

    response.raise_for_status()
    return BeautifulSoup(response.text, "html.parser")


def extract_post_texts(soup):
    posts = []

    for post in soup.select(".tgme_widget_message_wrap"):
        if not is_today_message(post):
            continue

        text_parts = []

        message_text = post.select_one(
            ".tgme_widget_message_text"
        )

        if message_text:
            text_parts.append(
                message_text.get_text("\n", strip=True)
            )

        for anchor in post.select("a[href]"):
            href = anchor.get("href", "").strip()

            if SCHEME_PATTERN.match(href):
                text_parts.append(href)

        if text_parts:
            posts.append("\n".join(text_parts))

    return posts


def fetch_channel_configs(channel_url):
    all_configs = []
    before_id = None
    visited_oldest = set()
    stop_scanning = False

    for page_number in range(MAX_PAGES):
        if stop_scanning:
            break

        page_url = channel_url

        if before_id:
            page_url += f"?before={before_id}"

        try:
            soup = fetch_channel_page(page_url)
        except requests.RequestException as exc:
            print(f"[ERROR] {channel_url}: {exc}")
            break

        posts = extract_post_texts(soup)

        if not posts:
            break

        for post_text in posts:
            all_configs.extend(extract_configs(post_text))

        post_ids = []

        for element in soup.select(
            ".tgme_widget_message_wrap[data-post], "
            ".tgme_widget_message[data-post]"
        ):
            value = element.get("data-post", "")
            match = re.search(r"/(\d+)$", value)

            if match:
                post_ids.append(int(match.group(1)))

        if not post_ids:
            break

        oldest_id = min(post_ids)

        if oldest_id in visited_oldest:
            break

        visited_oldest.add(oldest_id)
        before_id = oldest_id

        print(
            f"[INFO] {get_channel_name(channel_url)} "
            f"| Page {page_number + 1} "
            f"| Posts: {len(posts)}"
        )

    return all_configs


def save_results(results):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    all_configs = []

    for protocol in PROTOCOLS.values():
        configs = results[protocol]

        output_file = OUTPUT_DIR / f"{protocol}.txt"
        output_file.write_text(
            "".join(config + "\n" for config in configs),
            encoding="utf-8"
        )

        all_configs.extend(configs)

    (OUTPUT_DIR / "all_configs.txt").write_text(
        "".join(config + "\n" for config in all_configs),
        encoding="utf-8"
    )

    return len(all_configs)


def main():
    channels = [
        normalize_channel_url(channel)
        for channel in CHANNELS
    ]

    channels = list(dict.fromkeys(
        channel for channel in channels if channel
    ))

    if not channels:
        print("[ERROR] No valid Telegram channels found.")
        return

    results = {
        protocol: [] for protocol in PROTOCOLS.values()
    }

    seen = set()
    total_found = 0

    print("========== Arista Config Extractor ==========")

    for channel in channels:
        print(f"\n[CHANNEL] {channel}")

        configs = fetch_channel_configs(channel)

        for protocol, config in configs:
            total_found += 1

            if config not in seen:
                seen.add(config)
                results[protocol].append(config)

    unique_total = save_results(results)

    print("\n============== FINAL REPORT ==============")
    print(f"Channels       : {len(channels)}")
    print(f"Found          : {total_found}")
    print(f"Unique         : {unique_total}")
    print(f"Duplicates     : {total_found - unique_total}")

    for protocol in PROTOCOLS.values():
        print(f"{protocol:14}: {len(results[protocol])}")

    print("==========================================")
    print(f"Output: {OUTPUT_DIR.resolve()}")


if __name__ == "__main__":
    main()
