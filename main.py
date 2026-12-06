
import os
import re
import html
import requests

from pathlib import Path
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from datetime import datetime, timezone, timedelta

CHANNELS = os.getenv("TELEGRAM_CHANNELS", "").splitlines()
MAX_PAGES = int(os.getenv("MAX_PAGES", "5"))
REQUEST_TIMEOUT = 30
DEBUG = os.getenv("DEBUG", "true").lower() in ("1", "true", "yes", "on")
MAX_FILE_SIZE = 10 * 1024 * 1024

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


def log(message):
    print(message, flush=True)


def debug(message):
    if DEBUG:
        log(f"[DEBUG] {message}")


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

    age = datetime.now(timezone.utc) - post_time

    return timedelta(0) <= age <= timedelta(hours=24)


def get_post_id(post):
    value = post.get("data-post", "")
    match = re.search(r"/(\d+)$", value)

    return match.group(1) if match else "unknown"


def clean_candidate(candidate):
    candidate = html.unescape(candidate.strip())
    return candidate.rstrip(TRAILING_CHARS)


def extract_configs(text):
    results = []

    if not text:
        return results

    text = html.unescape(text)

    for invisible in ("\u200b", "\ufeff", "\u2060", "\u00ad"):
        text = text.replace(invisible, "")

    matches = list(SCHEME_PATTERN.finditer(text))

    debug(f"Scheme matches in content: {len(matches)}")

    for index, match in enumerate(matches):
        start = match.start()
        end = len(text)

        if index + 1 < len(matches):
            end = min(end, matches[index + 1].start())

        newline = text.find("\n", start)

        if newline != -1:
            end = min(end, newline)

        candidate = clean_candidate(text[start:end])

        scheme = match.group(1).lower()

        if candidate:
            results.append((PROTOCOLS[scheme], candidate))

            debug(
                f"EXTRACTED {PROTOCOLS[scheme]} "
                f"| Length: {len(candidate)} "
                f"| {candidate[:180]}"
            )

    return results


def fetch_response(url):
    response = SESSION.get(
        url,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True
    )

    response.raise_for_status()

    debug(
        f"HTTP {response.status_code} "
        f"| Type: {response.headers.get('Content-Type', 'Unknown')} "
        f"| Size: {len(response.content)} bytes "
        f"| Final URL: {response.url}"
    )

    return response


def fetch_channel_page(url):
    response = fetch_response(url)

    return BeautifulSoup(response.text, "html.parser")


def is_document_link(anchor):
    href = anchor.get("href", "").strip()
    label = anchor.get_text(" ", strip=True).lower()

    classes = " ".join(anchor.get("class", [])).lower()

    parent = anchor.parent
    parent_classes = ""

    if parent:
        parent_classes = " ".join(
            parent.get("class", [])
        ).lower()

    path = urlparse(href).path.lower()

    return bool(
        path.endswith(".txt")
        or ".txt" in label
        or "document" in classes
        or "document" in parent_classes
    )


def collect_post_content(post):
    text_parts = []
    document_links = []

    message_text = post.select_one(
        ".tgme_widget_message_text, "
        ".js-message_text"
    )

    if message_text:
        message_html = str(message_text)

        for br in message_text.select("br"):
            br.replace_with("\n")

        visible_text = message_text.get_text("", strip=False)

        if visible_text.strip():
            text_parts.append(visible_text)

        debug(
            f"Message HTML size: {len(message_html)} "
            f"| Visible text size: {len(visible_text)}"
        )

    for anchor in post.select("a[href]"):
        href = anchor.get("href", "").strip()
        anchor_text = anchor.get_text(" ", strip=True)

        if not href:
            continue

        if SCHEME_PATTERN.search(href):
            text_parts.append(href)

        if SCHEME_PATTERN.search(anchor_text):
            text_parts.append(anchor_text)

        if is_document_link(anchor):
            document_url = urljoin("https://t.me", href)

            document_links.append((
                document_url,
                anchor_text or href
            ))

            debug(
                f"Document link detected "
                f"| Label: {anchor_text[:100]} "
                f"| URL: {document_url}"
            )

    for element in post.select(
        "[data-text], [data-content], [data-url], [data-href]"
    ):
        for attribute in (
            "data-text",
            "data-content",
            "data-url",
            "data-href"
        ):
            value = element.get(attribute, "").strip()

            if value:
                text_parts.append(value)

    for element in post.select("[title], [aria-label]"):
        for attribute in ("title", "aria-label"):
            value = element.get(attribute, "").strip()

            if value and SCHEME_PATTERN.search(value):
                text_parts.append(value)

    document_links = list(dict.fromkeys(document_links))

    return text_parts, document_links


def find_file_links(soup, base_url):
    links = []

    for anchor in soup.select("a[href]"):
        href = anchor.get("href", "").strip()

        if not href:
            continue

        label = anchor.get_text(" ", strip=True)
        path = urlparse(href).path.lower()
        classes = " ".join(anchor.get("class", [])).lower()

        if (
            path.endswith(".txt")
            or ".txt" in label.lower()
            or "document" in classes
        ):
            links.append((
                urljoin(base_url, href),
                label or href
            ))

    return list(dict.fromkeys(links))


def download_text_attachment(url, label="", visited=None, depth=0):
    if visited is None:
        visited = set()

    if url in visited:
        debug(f"Attachment already visited: {url}")
        return []

    if depth > 3:
        debug(f"Attachment inspection depth limit reached: {url}")
        return []

    visited.add(url)

    log(
        f"[FILE] Inspecting attachment "
        f"| Depth: {depth} "
        f"| Label: {label[:100]} "
        f"| URL: {url}"
    )

    try:
        response = fetch_response(url)

    except requests.RequestException as exc:
        log(f"[FILE ERROR] Download failed: {url} | {exc}")
        return []

    content_type = response.headers.get(
        "Content-Type", ""
    ).lower()

    content_disposition = response.headers.get(
        "Content-Disposition", ""
    ).lower()

    final_path = urlparse(response.url).path.lower()

    is_txt = (
        final_path.endswith(".txt")
        or ".txt" in content_disposition
        or ".txt" in label.lower()
    )

    if len(response.content) > MAX_FILE_SIZE:
        log(
            f"[FILE SKIPPED] File exceeds size limit "
            f"| Size: {len(response.content)} bytes"
        )
        return []

    if "text/html" in content_type or response.content[:100].lower().lstrip().startswith(
        (b"<!doctype html", b"<html")
    ):
        log(
            f"[FILE] Received HTML page instead of raw file "
            f"| Inspecting page for download links"
        )

        soup = BeautifulSoup(response.content, "html.parser")
        file_links = find_file_links(soup, response.url)

        debug(f"File links found on attachment page: {len(file_links)}")

        configs = []

        for file_url, file_label in file_links:
            configs.extend(
                download_text_attachment(
                    file_url,
                    file_label,
                    visited,
                    depth + 1
                )
            )

        if not configs:
            debug(
                f"No downloadable text attachment discovered "
                f"| Page: {response.url}"
            )

        return configs

    if not (
        is_txt
        or "text/plain" in content_type
        or "application/octet-stream" in content_type
    ):
        log(
            f"[FILE SKIPPED] Unsupported content "
            f"| Type: {content_type or 'Unknown'} "
            f"| Label: {label}"
        )
        return []

    if "application/octet-stream" in content_type and not is_txt:
        debug(
            "Binary content type without a .txt filename; "
            "attempting text decoding"
        )

    try:
        content = response.content.decode("utf-8-sig")
    except UnicodeDecodeError:
        content = response.content.decode("utf-8", errors="replace")

    if "\x00" in content:
        log(f"[FILE SKIPPED] Binary data detected: {response.url}")
        return []

    log(
        f"[FILE DOWNLOADED] "
        f"| Bytes: {len(response.content)} "
        f"| Characters: {len(content)} "
        f"| Lines: {len(content.splitlines())} "
        f"| Type: {content_type}"
    )

    debug(f"Attachment preview: {repr(content[:1200])}")

    configs = extract_configs(content)

    log(
        f"[FILE RESULT] "
        f"| Extracted configs: {len(configs)} "
        f"| URL: {response.url}"
    )

    return configs


def extract_post_texts(soup):
    posts = []
    eligible_count = 0
    expired_count = 0
    unknown_date_count = 0

    for post in soup.select(".tgme_widget_message_wrap"):
        post_id = get_post_id(post)
        post_time = get_message_post_time(post)

        if post_time is None:
            unknown_date_count += 1
            debug(f"Post {post_id} skipped | Date unavailable")
            continue

        if not is_today_message(post):
            expired_count += 1

            debug(
                f"Post {post_id} skipped "
                f"| Outside 24-hour window "
                f"| Date: {post_time.isoformat()}"
            )
            continue

        eligible_count += 1

        text_parts, document_links = collect_post_content(post)

        combined_text = "\n".join(text_parts)

        debug(
            f"Post {post_id} eligible "
            f"| Date: {post_time.isoformat()} "
            f"| Text parts: {len(text_parts)} "
            f"| Document links: {len(document_links)} "
            f"| Text length: {len(combined_text)}"
        )

        if combined_text:
            posts.append(combined_text)

        for document_url, label in document_links:
            file_configs = download_text_attachment(
                document_url,
                label
            )

            for protocol, config in file_configs:
                posts.append(config)

                debug(
                    f"Attachment config added "
                    f"| Protocol: {protocol} "
                    f"| Length: {len(config)}"
                )

    debug(
        f"Post filtering summary "
        f"| Eligible: {eligible_count} "
        f"| Outside 24h: {expired_count} "
        f"| Unknown date: {unknown_date_count}"
    )

    return posts, eligible_count


def get_post_ids(soup):
    post_ids = []

    elements = soup.select(
        ".tgme_widget_message_wrap[data-post], "
        ".tgme_widget_message[data-post]"
    )

    for element in elements:
        value = element.get("data-post", "")
        match = re.search(r"/(\d+)$", value)

        if match:
            post_ids.append(int(match.group(1)))

    return sorted(set(post_ids))


def fetch_channel_configs(channel_url):
    all_configs = []
    before_id = None
    visited_oldest = set()

    channel_name = get_channel_name(channel_url)

    for page_number in range(MAX_PAGES):
        page_url = channel_url

        if before_id:
            page_url += f"?before={before_id}"

        log(
            f"\n[PAGE] {channel_name} "
            f"| Page: {page_number + 1}/{MAX_PAGES} "
            f"| Before ID: {before_id or 'Latest'}"
        )

        try:
            soup = fetch_channel_page(page_url)

        except requests.RequestException as exc:
            log(f"[ERROR] {channel_name}: {exc}")
            break

        post_elements = soup.select(".tgme_widget_message_wrap")

        if not post_elements:
            log(
                f"[STOP] {channel_name} "
                f"| No posts found on page {page_number + 1}"
            )
            break

        posts, eligible_count = extract_post_texts(soup)

        page_configs = []

        for post_text in posts:
            page_configs.extend(extract_configs(post_text))

        all_configs.extend(page_configs)

        post_ids = get_post_ids(soup)

        log(
            f"[INFO] {channel_name} "
            f"| Page: {page_number + 1} "
            f"| Total Posts: {len(post_elements)} "
            f"| Eligible Posts: {eligible_count} "
            f"| Page Configs: {len(page_configs)} "
            f"| Total Configs: {len(all_configs)}"
        )

        if not post_ids:
            log(f"[STOP] {channel_name} | No post IDs found")
            break

        oldest_id = min(post_ids)

        if oldest_id in visited_oldest:
            log(
                f"[STOP] {channel_name} "
                f"| Repeated oldest post ID: {oldest_id}"
            )
            break

        visited_oldest.add(oldest_id)
        before_id = oldest_id

        debug(
            f"Pagination updated "
            f"| Oldest post ID: {oldest_id} "
            f"| Next page before: {before_id}"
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

        log(
            f"[SAVE] {output_file} "
            f"| Configs: {len(configs)}"
        )

        all_configs.extend(configs)

    all_file = OUTPUT_DIR / "all_configs.txt"

    all_file.write_text(
        "".join(config + "\n" for config in all_configs),
        encoding="utf-8"
    )

    log(
        f"[SAVE] {all_file} "
        f"| Configs: {len(all_configs)}"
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
        log("[ERROR] No valid Telegram channels found.")
        return

    results = {
        protocol: [] for protocol in PROTOCOLS.values()
    }

    seen = set()
    total_found = 0

    log("========== Arista Config Extractor ==========")
    log(f"[CONFIG] Channels: {len(channels)}")
    log(f"[CONFIG] Max pages: {MAX_PAGES}")
    log(f"[CONFIG] Time filter: Last 24 hours")
    log(f"[CONFIG] Config validation: Disabled")
    log(f"[CONFIG] Attachment inspection: Enabled")
    log(f"[CONFIG] Maximum file size: {MAX_FILE_SIZE} bytes")
    log(f"[CONFIG] Debug logging: {DEBUG}")

    for channel in channels:
        log(f"\n[CHANNEL] {channel}")

        configs = fetch_channel_configs(channel)

        log(
            f"[CHANNEL RESULT] {get_channel_name(channel)} "
            f"| Extracted: {len(configs)}"
        )

        for protocol, config in configs:
            total_found += 1

            if config not in seen:
                seen.add(config)
                results[protocol].append(config)
            else:
                debug(
                    f"Duplicate skipped "
                    f"| Protocol: {protocol} "
                    f"| {config[:150]}"
                )

    unique_total = save_results(results)

    log("\n============== FINAL REPORT ==============")
    log(f"Channels       : {len(channels)}")
    log(f"Found          : {total_found}")
    log(f"Unique         : {unique_total}")
    log(f"Duplicates     : {total_found - unique_total}")

    for protocol in PROTOCOLS.values():
        log(f"{protocol:14}: {len(results[protocol])}")

    log("==========================================")
    log(f"Output: {OUTPUT_DIR.resolve()}")


if __name__ == "__main__":
    main()
