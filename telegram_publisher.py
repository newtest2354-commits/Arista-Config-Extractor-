
import os
import sys
import time
import html
import logging
from pathlib import Path

import requests


BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

CONFIGS_PER_MESSAGE = 20
MAX_MESSAGE_LENGTH = 4096
TAG = "aristapanel"
REQUEST_TIMEOUT = 30
TEXT_SEPARATOR = "➖➖➖➖➖➖➖➖"

PROTOCOLS = {
    "vless": {
        "title": "🔹 VLESS",
        "hashtag": "#VLESS #AristaPanel",
        "scheme": "vless",
    },
    "vmess": {
        "title": "🔷 VMESS",
        "hashtag": "#VMESS #AristaPanel",
        "scheme": "vmess",
    },
    "trojan": {
        "title": "🟠 TROJAN",
        "hashtag": "#TROJAN #AristaPanel",
        "scheme": "trojan",
    },
    "shadowsocks": {
        "title": "🟣 SHADOWSOCKS",
        "hashtag": "#Shadowsocks #AristaPanel",
        "scheme": "ss",
    },
    "hysteria": {
        "title": "⚡ HYSTERIA",
        "hashtag": "#Hysteria #AristaPanel",
        "scheme": "hysteria",
    },
    "hysteria2": {
        "title": "🚀 HYSTERIA2",
        "hashtag": "#Hysteria2 #AristaPanel",
        "scheme": "hysteria2",
    },
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("AristaPublisher")


def normalize_config(config, protocol):
    config = config.strip()

    scheme = PROTOCOLS[protocol]["scheme"]

    if not config.lower().startswith(f"{scheme}://"):
        return None

    config = config.split("#", 1)[0].strip()

    if not config:
        return None

    return f"{config}#{TAG}"


def load_configs(protocol):
    file_path = OUTPUT_DIR / f"{protocol}.txt"

    if not file_path.exists():
        logger.warning("Output file not found: %s", file_path.name)
        return []

    configs = []
    seen = set()

    try:
        content = file_path.read_text(encoding="utf-8-sig")
    except Exception as error:
        logger.error("Failed to read %s: %s", file_path.name, error)
        return []

    for line in content.splitlines():
        config = normalize_config(line, protocol)

        if not config or config in seen:
            continue

        seen.add(config)
        configs.append(config)

    logger.info(
        "%s | Loaded: %s | Unique: %s",
        protocol.upper(),
        len(content.splitlines()),
        len(configs),
    )

    return configs


def build_footer(protocol):
    hashtag = PROTOCOLS[protocol]["hashtag"]

    return (
        f"\n\n{TEXT_SEPARATOR}\n"
        "<blockquote>@AristaConfigs</blockquote>\n"
        f"{TEXT_SEPARATOR}\n\n"
        f"{hashtag}"
    )


def build_message(protocol, batch, batch_number, total_batches):
    info = PROTOCOLS[protocol]

    title = info["title"]
    part = f" | {batch_number}/{total_batches}"

    text = "\n".join(batch)
    escaped_text = html.escape(text, quote=False)

    msg = (
        f"<b>{title}{part}</b>\n\n"
        f"<blockquote expandable><code>{escaped_text}</code></blockquote>"
        f"{build_footer(protocol)}"
    )

    if len(msg) > MAX_MESSAGE_LENGTH:
        raise ValueError(
            f"Message exceeds Telegram limit: {protocol} "
            f"({len(msg)} characters)"
        )

    return msg


def create_batches(protocol, configs):
    batches = []
    current_batch = []

    for config in configs:
        candidate = current_batch + [config]

        try:
            build_message(
                protocol,
                candidate,
                999,
                999,
            )

            if len(candidate) <= CONFIGS_PER_MESSAGE:
                current_batch = candidate
                continue

        except ValueError:
            pass

        if current_batch:
            batches.append(current_batch)

        current_batch = [config]

        try:
            build_message(
                protocol,
                current_batch,
                999,
                999,
            )
        except ValueError:
            logger.error(
                "Single config exceeds Telegram message limit: %s",
                protocol.upper(),
            )
            current_batch = []

    if current_batch:
        batches.append(current_batch)

    return batches


def send_message(message):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"

    payload = {
        "chat_id": CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    for attempt in range(3):
        try:
            response = requests.post(
                url,
                json=payload,
                timeout=REQUEST_TIMEOUT,
            )

            result = response.json()

            if result.get("ok"):
                return True

            error_code = result.get("error_code")
            description = result.get("description", "Unknown error")

            if error_code == 429:
                retry_after = result.get(
                    "parameters", {}
                ).get("retry_after", 5)

                logger.warning(
                    "Rate limited. Waiting %s seconds.",
                    retry_after,
                )

                time.sleep(retry_after + 1)
                continue

            logger.error(
                "Telegram API error | %s | %s",
                error_code,
                description,
            )

            return False

        except requests.RequestException as error:
            logger.error(
                "Telegram request failed | Attempt %s | %s",
                attempt + 1,
                error,
            )

            if attempt < 2:
                time.sleep(3)

        except ValueError as error:
            logger.error(
                "Invalid Telegram API response | Attempt %s | %s",
                attempt + 1,
                error,
            )

            if attempt < 2:
                time.sleep(3)

    return False


def publish_protocol(protocol):
    configs = load_configs(protocol)

    if not configs:
        logger.info("%s | No configs to publish.", protocol.upper())
        return 0, False

    batches = create_batches(protocol, configs)

    if not batches:
        logger.warning("%s | No valid batches created.", protocol.upper())
        return 0, True

    logger.info(
        "%s | Publishing %s configs in %s messages.",
        protocol.upper(),
        len(configs),
        len(batches),
    )

    sent_configs = 0

    for index, batch in enumerate(batches, start=1):
        try:
            message = build_message(
                protocol,
                batch,
                index,
                len(batches),
            )
        except ValueError as error:
            logger.error("%s", error)
            return sent_configs, True

        if not send_message(message):
            logger.error(
                "%s | Publishing stopped at message %s/%s.",
                protocol.upper(),
                index,
                len(batches),
            )
            return sent_configs, True

        sent_configs += len(batch)

        logger.info(
            "%s | Message %s/%s sent | Configs: %s",
            protocol.upper(),
            index,
            len(batches),
            len(batch),
        )

        time.sleep(1.1)

    return sent_configs, False


def main():
    if not BOT_TOKEN:
        logger.error("TELEGRAM_BOT_TOKEN is not configured.")
        return 1

    if not CHAT_ID:
        logger.error("TELEGRAM_CHAT_ID is not configured.")
        return 1

    if not OUTPUT_DIR.exists():
        logger.error("Output directory does not exist: %s", OUTPUT_DIR)
        return 1

    logger.info("========== ARISTA TELEGRAM PUBLISHER ==========")
    logger.info("Output directory: %s", OUTPUT_DIR)
    logger.info("Configs per message: %s", CONFIGS_PER_MESSAGE)

    total_sent = 0
    failed = []

    for protocol in PROTOCOLS:
        try:
            sent, has_error = publish_protocol(protocol)
            total_sent += sent

            if has_error:
                failed.append(protocol)

        except Exception:
            logger.exception(
                "Unexpected error while publishing %s.",
                protocol.upper(),
            )
            failed.append(protocol)

    logger.info("============== PUBLISH REPORT ==============")
    logger.info("Total published configs: %s", total_sent)
    logger.info("Failed protocols: %s", failed or "None")
    logger.info("============================================")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
