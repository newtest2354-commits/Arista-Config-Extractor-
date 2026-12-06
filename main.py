
import os
import re
import html
import json
import requests

from pathlib import Path
from urllib.parse import urljoin, urlparse, unquote
from bs4 import BeautifulSoup
from datetime import datetime, timezone, timedelta

try:
    from telethon.sync import TelegramClient
    from telethon.sessions import StringSession
    TELETHON_AVAILABLE = True
except ImportError:
    TelegramClient = None
    StringSession = None
    TELETHON_AVAILABLE = False


CHANNELS = os.getenv("TELEGRAM_CHANNELS", "").splitlines()
MAX_PAGES = max(1, int(os.getenv("MAX_PAGES", "5")))
REQUEST_TIMEOUT = 30
DEBUG = os.getenv("DEBUG", "true").lower() in ("1", "true", "yes", "on")
MAX_FILE_SIZE = 10 * 1024 * 1024
MAX_ATTACHMENT_DEPTH = 3

API_ID = os.getenv("TELEGRAM_API_ID", "").strip()
API_HASH = os.getenv("TELEGRAM_API_HASH", "").strip()
TELEGRAM_SESSION = os.getenv("TELEGRAM_SESSION", "").strip()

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

URL_PATTERN = re.compile(
    r"""https?://[^\s"'<>]+""",
    re.I
)

TRAILING_CHARS = ".,;:!?،؛»\"'"

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,"
        "application/octet-stream,text/plain,*/*"
    ),
    "Accept-Language": "en-US,en;q=0.9"
})


def log(message):
    print(message, flush=True)


def debug(message):
    if DEBUG:
        log(f"[DEBUG] {message}")


def normalize_channel_url(value):
    value = value.strip().rstrip("/")

    if not value:
        return None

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
    candidates = [post]
    candidates.extend(post.select("[data-post]"))

    for element in candidates:
        value = element.get("data-post", "").strip()

        if value:
            match = re.search(r"/(\d+)(?:\?.*)?$", value)

            if match:
                return match.group(1)

    for element in [post] + post.select("[id]"):
        value = element.get("id", "")

        match = re.search(
            r"(?:message|post)[_-](\d+)$",
            value,
            re.I
        )

        if match:
            return match.group(1)

    return "unknown"


def is_post_permalink(url):
    try:
        parsed = urlparse(url)
        host = parsed.netloc.lower()
        path = parsed.path.strip("/")

        if host not in ("t.me", "www.t.me"):
            return False

        parts = path.split("/")

        if len(parts) == 2 and parts[1].isdigit():
            return True

        if len(parts) == 3 and parts[0] == "s" and parts[2].isdigit():
            return True

        return False

    except (ValueError, AttributeError):
        return False


def is_direct_text_url(url, label=""):
    try:
        parsed = urlparse(url)
        path = unquote(parsed.path).lower()
        filename = unquote(label).lower()

        if is_post_permalink(url):
            return False

        return (
            path.endswith(".txt")
            or ".txt" in filename
            or (
                "filename=" in parsed.query.lower()
                and ".txt" in parsed.query.lower()
            )
        )

    except (ValueError, AttributeError):
        return False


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
        allow_redirects=True,
        stream=False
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

    return BeautifulSoup(response.content, "html.parser")


def get_element_attributes(element):
    values = []

    for key, value in element.attrs.items():
        if isinstance(value, list):
            value = " ".join(str(item) for item in value)

        if isinstance(value, str) and value.strip():
            values.append((key.lower(), value.strip()))

    return values


def get_document_label(element):
    parts = []

    for selector in (
        ".tgme_widget_message_document_title",
        ".tgme_widget_message_document_name",
        ".tgme_widget_message_document_extra",
        ".tgme_widget_message_document_size"
    ):
        for child in element.select(selector):
            value = child.get_text(" ", strip=True)

            if value:
                parts.append(value)

    title = element.get("title", "")
    aria_label = element.get("aria-label", "")

    if title:
        parts.append(title)

    if aria_label:
        parts.append(aria_label)

    visible_text = element.get_text(" ", strip=True)

    if visible_text:
        parts.append(visible_text)

    return " ".join(dict.fromkeys(parts)).strip()


def collect_document_urls(element, base_url):
    links = []

    for node in [element] + element.select("*"):
        for key, value in get_element_attributes(node):
            if key in (
                "href",
                "src",
                "data-url",
                "data-href",
                "data-download",
                "data-file",
                "data-document",
                "data-src"
            ):
                if value.startswith(("http://", "https://", "/")):
                    links.append(urljoin(base_url, value))

            elif key.startswith("data-"):
                for match in URL_PATTERN.findall(value):
                    links.append(html.unescape(match))

    raw_html = str(element)

    for match in URL_PATTERN.findall(raw_html):
        links.append(html.unescape(match))

    result = []

    for link in links:
        link = link.rstrip(".,;:!?\"'")

        if link not in result:
            result.append(link)

    return result


def is_document_element(element):
    classes = " ".join(element.get("class", [])).lower()

    identifiers = (
        "document",
        "file",
        "attachment"
    )

    if any(item in classes for item in identifiers):
        return True

    for key, value in get_element_attributes(element):
        if key.startswith("data-") and any(
            item in key for item in identifiers
        ):
            return True

    return False


def collect_post_content(post, base_url):
    text_parts = []
    document_links = []

    message_text = post.select_one(
        ".tgme_widget_message_text, "
        ".js-message_text"
    )

    if message_text:
        message_copy = BeautifulSoup(
            str(message_text),
            "html.parser"
        )

        for br in message_copy.select("br"):
            br.replace_with("\n")

        visible_text = message_copy.get_text("", strip=False)

        if visible_text.strip():
            text_parts.append(visible_text)

        debug(
            f"Message HTML size: {len(str(message_text))} "
            f"| Visible text size: {len(visible_text)}"
        )

    for anchor in post.select("a[href]"):
        href = anchor.get("href", "").strip()
        anchor_text = anchor.get_text(" ", strip=True)

        if not href:
            continue

        absolute_url = urljoin(base_url, href)

        if SCHEME_PATTERN.search(href):
            text_parts.append(href)

        if SCHEME_PATTERN.search(anchor_text):
            text_parts.append(anchor_text)

        if is_document_element(anchor) or is_direct_text_url(
            absolute_url,
            anchor_text
        ):
            label = get_document_label(anchor) or anchor_text or href

            document_links.append((absolute_url, label))

            debug(
                f"Document element detected "
                f"| Label: {label[:120]} "
                f"| URL: {absolute_url}"
            )

    document_selectors = (
        ".tgme_widget_message_document_wrap",
        ".tgme_widget_message_document",
        "[data-document]",
        "[data-file]",
        "[data-download]"
    )

    for selector in document_selectors:
        for element in post.select(selector):
            label = get_document_label(element)

            urls = collect_document_urls(element, base_url)

            for url in urls:
                document_links.append((url, label))

                debug(
                    f"Document attribute URL detected "
                    f"| Selector: {selector} "
                    f"| Label: {label[:100]} "
                    f"| URL: {url}"
                )

    for element in post.select(
        "[data-text], [data-content], [data-url], [data-href]"
    ):
        for key, value in get_element_attributes(element):
            if key in (
                "data-text",
                "data-content",
                "data-url",
                "data-href"
            ):
                text_parts.append(value)

    for element in post.select("[title], [aria-label]"):
        for key in ("title", "aria-label"):
            value = element.get(key, "").strip()

            if value and SCHEME_PATTERN.search(value):
                text_parts.append(value)

    unique_links = []
    seen = set()

    for url, label in document_links:
        key = (url, label)

        if key not in seen:
            seen.add(key)
            unique_links.append((url, label))

    return text_parts, unique_links


def find_file_links(soup, base_url):
    links = []

    for anchor in soup.select("a[href]"):
        href = anchor.get("href", "").strip()

        if not href:
            continue

        url = urljoin(base_url, href)
        label = get_document_label(anchor) or anchor.get_text(
            " ",
            strip=True
        )

        if is_direct_text_url(url, label):
            links.append((url, label or href))

    for element in soup.select(
        "[data-url], [data-href], [data-download], "
        "[data-file], [data-document], [data-src]"
    ):
        label = get_document_label(element)

        for url in collect_document_urls(element, base_url):
            if is_direct_text_url(url, label):
                links.append((url, label))

    raw_html = html.unescape(str(soup))

    for match in URL_PATTERN.findall(raw_html):
        url = match.rstrip(".,;:!?\"'")

        if is_direct_text_url(url):
            links.append((url, "TXT attachment URL"))

    unique = []
    seen = set()

    for url, label in links:
        if url not in seen:
            seen.add(url)
            unique.append((url, label))

    return unique


def extract_embedded_urls(soup, base_url):
    found = []

    for script in soup.find_all("script"):
        content = script.string or script.get_text()

        if not content:
            continue

        content = html.unescape(content)

        for match in URL_PATTERN.findall(content):
            url = match.rstrip(".,;:!?\"'")

            if is_direct_text_url(url):
                found.append(url)

        try:
            data = json.loads(content)
            serialized = json.dumps(data, ensure_ascii=False)

            for match in URL_PATTERN.findall(serialized):
                url = match.rstrip(".,;:!?\"'")

                if is_direct_text_url(url):
                    found.append(url)

        except (ValueError, TypeError):
            pass

    for meta in soup.select("meta[content]"):
        value = meta.get("content", "").strip()

        if value.startswith(("http://", "https://")):
            url = urljoin(base_url, value)

            if is_direct_text_url(url):
                found.append(url)

    return list(dict.fromkeys(found))


def decode_text_content(content):
    for encoding in ("utf-8-sig", "utf-8", "utf-16"):
        try:
            decoded = content.decode(encoding)

            if "\x00" not in decoded:
                return decoded

        except (UnicodeDecodeError, LookupError):
            continue

    return content.decode("utf-8", errors="replace")


class TelegramMediaClient:

    def __init__(self):
        self.client = None
        self.entities = {}

    def connect(self):
        if not TELETHON_AVAILABLE:
            log(
                "[MTProto ERROR] Telethon is not installed. "
                "Add telethon to requirements.txt."
            )
            return False

        if not API_ID or not API_HASH or not TELEGRAM_SESSION:
            log(
                "[MTProto ERROR] Missing Telegram credentials. "
                "Check TELEGRAM_API_ID, TELEGRAM_API_HASH "
                "and TELEGRAM_SESSION GitHub Secrets."
            )
            return False

        try:
            self.client = TelegramClient(
                StringSession(TELEGRAM_SESSION),
                int(API_ID),
                API_HASH,
                timeout=REQUEST_TIMEOUT,
                connection_retries=3,
                retry_delay=2
            )

            self.client.connect()

            if not self.client.is_user_authorized():
                log(
                    "[MTProto ERROR] Session is not authorized. "
                    "Generate a new TELEGRAM_SESSION."
                )
                self.disconnect()
                return False

            log("[MTProto] Telegram account authenticated successfully.")

            return True

        except Exception as exc:
            log(
                f"[MTProto ERROR] Connection failed "
                f"| {type(exc).__name__}: {exc}"
            )
            self.disconnect()
            return False

    def get_entity(self, channel_name):
        if channel_name in self.entities:
            return self.entities[channel_name]

        try:
            entity = self.client.get_entity(channel_name)
            self.entities[channel_name] = entity

            debug(
                f"[MTProto] Channel resolved "
                f"| Username: {channel_name} "
                f"| ID: {entity.id}"
            )

            return entity

        except Exception as exc:
            log(
                f"[MTProto ERROR] Channel resolution failed "
                f"| Channel: {channel_name} "
                f"| {type(exc).__name__}: {exc}"
            )
            return None

    def get_message(self, channel_name, message_id):
        entity = self.get_entity(channel_name)

        if entity is None:
            return None

        try:
            message = self.client.get_messages(
                entity,
                ids=int(message_id)
            )

            if not message:
                debug(
                    f"[MTProto] Message not found "
                    f"| Channel: {channel_name} "
                    f"| ID: {message_id}"
                )
                return None

            return message

        except Exception as exc:
            log(
                f"[MTProto ERROR] Message retrieval failed "
                f"| Channel: {channel_name} "
                f"| ID: {message_id} "
                f"| {type(exc).__name__}: {exc}"
            )
            return None

    def get_message_content(self, message):
        if not message:
            return "", []

        text_parts = []
        configs = []

        message_text = message.message or ""

        if message_text.strip():
            text_parts.append(message_text)

        if not message.document:
            if message_text:
                configs.extend(extract_configs(message_text))

            return message_text, configs

        file_name = ""
        file_size = 0
        mime_type = ""

        if message.file:
            file_name = message.file.name or ""
            file_size = message.file.size or 0
            mime_type = message.file.mime_type or ""

        is_txt = (
            file_name.lower().endswith(".txt")
            or mime_type.lower().startswith("text/plain")
        )

        log(
            f"[MTProto FILE] Document detected "
            f"| Name: {file_name or 'Unknown'} "
            f"| Size: {file_size} bytes "
            f"| MIME: {mime_type or 'Unknown'}"
        )

        if not is_txt:
            log(
                f"[MTProto FILE SKIPPED] "
                f"Not a TXT attachment "
                f"| {file_name or 'Unknown'}"
            )

            if message_text:
                configs.extend(extract_configs(message_text))

            return message_text, configs

        if file_size > MAX_FILE_SIZE:
            log(
                f"[MTProto FILE SKIPPED] "
                f"File exceeds size limit "
                f"| Size: {file_size} bytes "
                f"| Limit: {MAX_FILE_SIZE}"
            )

            if message_text:
                configs.extend(extract_configs(message_text))

            return message_text, configs

        try:
            log(
                f"[MTProto FILE] Downloading "
                f"| {file_name or 'TXT attachment'}"
            )

            content_bytes = self.client.download_media(
                message,
                file=bytes
            )

            if not isinstance(content_bytes, bytes):
                log(
                    "[MTProto FILE ERROR] "
                    "Download did not return byte content."
                )

                if message_text:
                    configs.extend(extract_configs(message_text))

                return message_text, configs

            if len(content_bytes) > MAX_FILE_SIZE:
                log(
                    f"[MTProto FILE SKIPPED] "
                    f"Downloaded file exceeds size limit "
                    f"| Size: {len(content_bytes)} bytes"
                )

                if message_text:
                    configs.extend(extract_configs(message_text))

                return message_text, configs

            content = decode_text_content(content_bytes)

            if "\x00" in content:
                log(
                    f"[MTProto FILE SKIPPED] "
                    f"Binary content detected "
                    f"| {file_name}"
                )

                if message_text:
                    configs.extend(extract_configs(message_text))

                return message_text, configs

            log(
                f"[MTProto FILE DOWNLOADED] "
                f"| Name: {file_name or 'Unknown'} "
                f"| Bytes: {len(content_bytes)} "
                f"| Characters: {len(content)} "
                f"| Lines: {len(content.splitlines())}"
            )

            debug(
                f"[MTProto FILE PREVIEW] "
                f"{repr(content[:1000])}"
            )

            file_configs = extract_configs(content)
            configs.extend(file_configs)

            log(
                f"[MTProto FILE RESULT] "
                f"| Extracted configs: {len(file_configs)} "
                f"| File: {file_name or 'Unknown'}"
            )

            if message_text:
                configs.extend(extract_configs(message_text))

            return content, configs

        except Exception as exc:
            log(
                f"[MTProto FILE ERROR] Download failed "
                f"| File: {file_name or 'Unknown'} "
                f"| {type(exc).__name__}: {exc}"
            )

            if message_text:
                configs.extend(extract_configs(message_text))

            return message_text, configs

    def disconnect(self):
        if self.client:
            try:
                if self.client.is_connected():
                    self.client.disconnect()
                    log("[MTProto] Disconnected.")
            except Exception as exc:
                debug(
                    f"[MTProto] Disconnect warning "
                    f"| {type(exc).__name__}: {exc}"
                )

            self.client = None


def download_text_attachment(
    url,
    label="",
    visited=None,
    depth=0
):
    if visited is None:
        visited = set()

    if url in visited:
        debug(f"Attachment already visited: {url}")
        return []

    if depth > MAX_ATTACHMENT_DEPTH:
        debug(f"Attachment depth limit reached: {url}")
        return []

    visited.add(url)

    if is_post_permalink(url):
        log(
            f"[FILE] Telegram post permalink detected "
            f"| Not a direct file URL "
            f"| {url}"
        )

    log(
        f"[FILE] Inspecting attachment "
        f"| Depth: {depth} "
        f"| Label: {label[:120]} "
        f"| URL: {url}"
    )

    try:
        response = fetch_response(url)

    except requests.RequestException as exc:
        log(f"[FILE ERROR] Request failed | {url} | {exc}")
        return []

    content_type = response.headers.get(
        "Content-Type",
        ""
    ).lower()

    content_disposition = response.headers.get(
        "Content-Disposition",
        ""
    ).lower()

    final_url = response.url
    final_path = unquote(urlparse(final_url).path).lower()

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

    content_start = response.content[:200].lower().lstrip()

    is_html_response = (
        "text/html" in content_type
        or content_start.startswith(
            (b"<!doctype html", b"<html", b"<head", b"<body")
        )
    )

    if is_html_response:
        log(
            "[FILE] HTML page received "
            "| Searching for real download URLs"
        )

        soup = BeautifulSoup(response.content, "html.parser")

        file_links = find_file_links(soup, final_url)
        embedded_links = extract_embedded_urls(soup, final_url)

        for embedded_url in embedded_links:
            file_links.append((
                embedded_url,
                "Embedded TXT attachment"
            ))

        unique_links = []
        seen_links = set()

        for file_url, file_label in file_links:
            if file_url not in seen_links:
                seen_links.add(file_url)
                unique_links.append((file_url, file_label))

        debug(
            f"Attachment page analysis "
            f"| HTML size: {len(response.content)} "
            f"| Download links: {len(unique_links)} "
            f"| Embedded links: {len(embedded_links)}"
        )

        configs = []

        for file_url, file_label in unique_links:
            configs.extend(
                download_text_attachment(
                    file_url,
                    file_label,
                    visited,
                    depth + 1
                )
            )

        if not configs:
            if is_post_permalink(final_url):
                log(
                    "[FILE INFO] Telegram public page "
                    "does not expose a direct TXT download URL. "
                    "Native attachment retrieval is handled "
                    "through MTProto."
                )
            else:
                log(
                    f"[FILE UNAVAILABLE] No downloadable TXT "
                    f"link found | {final_url}"
                )

        return configs

    is_text_response = (
        "text/plain" in content_type
        or "application/octet-stream" in content_type
        or is_txt
    )

    if not is_text_response:
        log(
            f"[FILE SKIPPED] Unsupported content "
            f"| Type: {content_type or 'Unknown'} "
            f"| Label: {label}"
        )
        return []

    content = decode_text_content(response.content)

    if "\x00" in content:
        log(f"[FILE SKIPPED] Binary data detected: {final_url}")
        return []

    log(
        f"[FILE DOWNLOADED] "
        f"| Bytes: {len(response.content)} "
        f"| Characters: {len(content)} "
        f"| Lines: {len(content.splitlines())} "
        f"| Type: {content_type}"
    )

    debug(f"Attachment preview: {repr(content[:1000])}")

    configs = extract_configs(content)

    log(
        f"[FILE RESULT] "
        f"| Extracted configs: {len(configs)} "
        f"| URL: {final_url}"
    )

    return configs


def extract_post_texts(
    soup,
    channel_url,
    telegram_client=None
):
    posts = []
    attachment_configs = []

    eligible_count = 0
    expired_count = 0
    unknown_date_count = 0
    native_message_count = 0
    native_file_count = 0

    channel_name = get_channel_name(channel_url)

    post_elements = soup.select(".tgme_widget_message_wrap")

    for post in post_elements:
        post_id = get_post_id(post)
        post_time = get_message_post_time(post)

        if post_time is None:
            unknown_date_count += 1

            debug(
                f"Post {post_id} skipped "
                f"| Date unavailable"
            )
            continue

        age = datetime.now(timezone.utc) - post_time

        if age < timedelta(0) or age > timedelta(hours=24):
            expired_count += 1

            debug(
                f"Post {post_id} skipped "
                f"| Outside 24-hour window "
                f"| Date: {post_time.isoformat()}"
            )
            continue

        eligible_count += 1

        text_parts, document_links = collect_post_content(
            post,
            channel_url
        )

        if telegram_client and post_id.isdigit():
            message = telegram_client.get_message(
                channel_name,
                post_id
            )

            if message:
                native_message_count += 1

                message_date = message.date

                if message_date:
                    if message_date.tzinfo is None:
                        message_date = message_date.replace(
                            tzinfo=timezone.utc
                        )
                    else:
                        message_date = message_date.astimezone(
                            timezone.utc
                        )

                    message_age = (
                        datetime.now(timezone.utc) - message_date
                    )

                    if (
                        message_age < timedelta(0)
                        or message_age > timedelta(hours=24)
                    ):
                        debug(
                            f"MTProto message skipped "
                            f"| ID: {post_id} "
                            f"| Outside 24-hour window"
                        )
                        message = None

                if message:
                    native_text, native_configs = (
                        telegram_client.get_message_content(message)
                    )

                    if native_text.strip():
                        text_parts.append(native_text)

                    if message.document:
                        native_file_count += 1

                    attachment_configs.extend(native_configs)

                    debug(
                        f"MTProto message processed "
                        f"| ID: {post_id} "
                        f"| Document: {bool(message.document)} "
                        f"| Configs: {len(native_configs)}"
                    )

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

            attachment_configs.extend(file_configs)

            debug(
                f"Post {post_id} web attachment result "
                f"| Configs: {len(file_configs)}"
            )

    debug(
        f"Post filtering summary "
        f"| Eligible: {eligible_count} "
        f"| Outside 24h: {expired_count} "
        f"| Unknown date: {unknown_date_count} "
        f"| MTProto messages: {native_message_count} "
        f"| Native documents: {native_file_count}"
    )

    return posts, attachment_configs, eligible_count


def get_post_ids(soup):
    post_ids = []

    for element in soup.select(
        ".tgme_widget_message_wrap, "
        ".tgme_widget_message"
    ):
        post_id = get_post_id(element)

        if post_id.isdigit():
            post_ids.append(int(post_id))

    return sorted(set(post_ids))


def fetch_channel_configs(
    channel_url,
    telegram_client=None
):
    all_configs = []
    before_id = None
    visited_oldest = set()
    visited_page_ids = set()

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

        post_ids = get_post_ids(soup)
        page_signature = tuple(post_ids)

        if not page_signature:
            log(
                f"[STOP] {channel_name} "
                f"| No valid post IDs found"
            )
            break

        if page_signature in visited_page_ids:
            log(
                f"[STOP] {channel_name} "
                f"| Repeated page detected"
            )
            break

        visited_page_ids.add(page_signature)

        posts, attachment_configs, eligible_count = extract_post_texts(
            soup,
            channel_url,
            telegram_client
        )

        page_configs = []

        for post_text in posts:
            page_configs.extend(extract_configs(post_text))

        page_configs.extend(attachment_configs)

        all_configs.extend(page_configs)

        log(
            f"[INFO] {channel_name} "
            f"| Page: {page_number + 1} "
            f"| Total Posts: {len(post_elements)} "
            f"| Eligible Posts: {eligible_count} "
            f"| Page Configs: {len(page_configs)} "
            f"| Total Configs: {len(all_configs)}"
        )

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

    telegram_client = TelegramMediaClient()
    mtproto_connected = telegram_client.connect()

    if not mtproto_connected:
        log(
            "[WARNING] MTProto is unavailable. "
            "Native Telegram attachments cannot be downloaded."
        )

    log("========== Arista Config Extractor ==========")
    log(f"[CONFIG] Channels: {len(channels)}")
    log(f"[CONFIG] Max pages: {MAX_PAGES}")
    log("[CONFIG] Time filter: Last 24 hours")
    log("[CONFIG] Config validation: Disabled")
    log("[CONFIG] Attachment inspection: Enabled")
    log(f"[CONFIG] Maximum file size: {MAX_FILE_SIZE} bytes")
    log(f"[CONFIG] Debug logging: {DEBUG}")
    log(f"[CONFIG] Telethon available: {TELETHON_AVAILABLE}")
    log(f"[CONFIG] MTProto connected: {mtproto_connected}")

    try:
        for channel in channels:
            log(f"\n[CHANNEL] {channel}")

            configs = fetch_channel_configs(
                channel,
                telegram_client if mtproto_connected else None
            )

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

    finally:
        telegram_client.disconnect()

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
