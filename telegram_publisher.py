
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
MAX_RETRIES = 5
TAG = "aristapanel"
REQUEST_TIMEOUT = 30
RETRY_DELAY = 3
TEXT_SEPARATOR = "➖➖➖➖➖➖➖➖"

PROTOCOLS = {
    "vless": {
        "title": "🔹 VLESS",
        "hashtag": "#VLESS #AristaPanel",
        "scheme": "vless",
        "sticker": "CAACAgQAAxkBAAFY8ZJrF49zsxxXU18VI5T74-lAlS7qygACxR4AAiJXwFD-mCqmGIjGtj0E",
    },
    "vmess": {
        "title": "🔷 VMESS",
        "hashtag": "#VMESS #AristaPanel",
        "scheme": "vmess",
        "sticker": "CAACAgQAAxkBAAFY8ZRrF5AFkBtL3ZasNrneTW88dVqywQACyTUAAik0wFB7HD2dscg-Kz0E",
    },
    "trojan": {
        "title": "🟠 TROJAN",
        "hashtag": "#TROJAN #AristaPanel",
        "scheme": "trojan",
        "sticker": "CAACAgQAAxkBAAFY8ZhrF5BrifdrNymaSKjBbjt_vmPdWgAC5SEAAq6JwFCmmUGpjkloNj0E",
    },
    "shadowsocks": {
        "title": "🟣 SHADOWSOCKS",
        "hashtag": "#Shadowsocks #AristaPanel",
        "scheme": "ss",
        "sticker": "CAACAgQAAxkBAAFY8ZxrF5C794Fjn8Y3kQpT5ShfuajJfwACYyUAAt_VwFD-xYxCBwuz_z0E",
    },
    "hysteria": {
        "title": "⚡ HYSTERIA",
        "hashtag": "#Hysteria #AristaPanel",
        "scheme": "hysteria",
        "sticker": "CAACAgQAAxkBAAFY8aJrF5DxdiB_zmOMmpEkR5QIKPyN-wACYSkAAiDUwFA8JUEP1scZRj0E",
    },
    "hysteria2": {
        "title": "🚀 HYSTERIA2",
        "hashtag": "#Hysteria2 #AristaPanel",
        "scheme": "hysteria2",
        "sticker": "CAACAgQAAxkBAAFY8alrF5Etgsy8zw6u2A8XVeVJgKHiKwACSyIAApNKuFADL_H8kuHx1z0E",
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


def send_telegram_request(method, payload, protocol, item_type):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"

    for attempt in range(1, MAX_RETRIES + 1):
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
                    "%s | %s | Rate limited | Attempt %s/%s | Waiting %s seconds.",
                    protocol.upper(),
                    item_type,
                    attempt,
                    MAX_RETRIES,
                    retry_after,
                )

                if attempt < MAX_RETRIES:
                    time.sleep(retry_after + 1)
                    continue

            else:
                logger.warning(
                    "%s | %s | Telegram API error | Attempt %s/%s | %s | %s",
                    protocol.upper(),
                    item_type,
                    attempt,
                    MAX_RETRIES,
                    error_code,
                    description,
                )

            if attempt < MAX_RETRIES and error_code != 429:
                time.sleep(RETRY_DELAY)

        except requests.RequestException as error:
            logger.warning(
                "%s | %s | Request failed | Attempt %s/%s | %s",
                protocol.upper(),
                item_type,
                attempt,
                MAX_RETRIES,
                error,
            )

            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)

        except (ValueError, AttributeError) as error:
            logger.warning(
                "%s | %s | Invalid Telegram response | Attempt %s/%s | %s",
                protocol.upper(),
                item_type,
                attempt,
                MAX_RETRIES,
                error,
            )

            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)

    logger.error(
        "%s | %s | Failed after %s attempts.",
        protocol.upper(),
        item_type,
        MAX_RETRIES,
    )

    return False


def send_message(message, protocol):
    payload = {
        "chat_id": CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    return send_telegram_request(
        "sendMessage",
        payload,
        protocol,
        "Message",
    )


def send_sticker(protocol):
    sticker = PROTOCOLS[protocol]["sticker"]

    payload = {
        "chat_id": CHAT_ID,
        "sticker": sticker,
    }

    return send_telegram_request(
        "sendSticker",
        payload,
        protocol,
        "Sticker",
    )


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

    sticker_sent = send_sticker(protocol)

    if sticker_sent:
        logger.info(
            "%s | Sticker sent successfully.",
            protocol.upper(),
        )
    else:
        logger.warning(
            "%s | Sticker delivery failed. Continuing with messages.",
            protocol.upper(),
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

        if not send_message(message, protocol):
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
    logger.info("Maximum retries: %s", MAX_RETRIES)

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
