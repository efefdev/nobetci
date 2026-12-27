"""Minimal Telegram Bot API client."""
import re

from nobetci import net

LIMIT = 4000
_TAG = re.compile(r"<(/?)([a-z]+)[^>]*>")


def fit(text, limit=LIMIT):
    """
    Cut HTML to the limit without splitting an entity or a tag, and close the
    tags left open, so Telegram does not reject the whole message.
    """
    if len(text) <= limit:
        return text
    cut = text[:limit - 40]
    amp, semi = cut.rfind("&"), cut.rfind(";")
    if amp > semi:
        cut = cut[:amp]
    if cut.rfind("<") > cut.rfind(">"):
        cut = cut[:cut.rfind("<")]
    open_tags = []
    for closing, name in _TAG.findall(cut):
        if not closing:
            open_tags.append(name)
        elif name in open_tags:
            del open_tags[len(open_tags) - 1 - open_tags[::-1].index(name)]
    return cut + "…" + "".join(f"</{name}>" for name in reversed(open_tags))


class Telegram:
    def __init__(self, token, chat_id):
        self.token = token
        self.chat_id = str(chat_id)

    def call(self, method, payload=None, timeout=30):
        # Retries, pacing and the circuit breaker live in nobetci.net
        try:
            return net.telegram_api(self.token, method, payload, timeout=timeout)
        except Exception as exc:
            # Never print the URL: it contains the bot token
            print(f"Telegram {method} failed: {type(exc).__name__}: {getattr(exc, 'code', '')}")
            return None

    def send(self, text, buttons=None, chat_id=None):
        payload = {
            "chat_id": chat_id or self.chat_id,
            "text": fit(text),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if buttons:
            payload["reply_markup"] = {"inline_keyboard": buttons}
        result = self.call("sendMessage", payload)
        if result and result.get("ok"):
            return result["result"]["message_id"]
        return None

    def edit(self, message_id, text, buttons=None, chat_id=None):
        payload = {
            "chat_id": chat_id or self.chat_id,
            "message_id": message_id,
            "text": fit(text),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
            "reply_markup": {"inline_keyboard": buttons or []},
        }
        return self.call("editMessageText", payload)

    def answer(self, callback_id, text=""):
        return self.call("answerCallbackQuery", {"callback_query_id": callback_id, "text": text[:190]})

    def typing(self):
        return self.call("sendChatAction", {"chat_id": self.chat_id, "action": "typing"})


def button(text, data):
    return {"text": text, "callback_data": data[:64]}
