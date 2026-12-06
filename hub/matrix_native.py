"""Native Matrix event parsing, reply generation and bound-room transport."""

import json
import re
import secrets
from email import policy
from email.parser import BytesParser
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


def parse_hookshot_event(raw, *, room_id, ignored_senders=(), content_type="application/json"):
    """Return one text event for the configured room, or None for ignored events."""
    if content_type.split(";", 1)[0].strip().lower() == "multipart/form-data":
        if "\r" in content_type or "\n" in content_type:
            raise ValueError("Invalid Hookshot content type")
        form = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: " + content_type.encode("ascii") + b"\r\n\r\n" + raw
        )
        events = [part for part in form.iter_parts() if part.get_content_disposition() == "form-data"
                  and part.get_param("name", header="Content-Disposition") == "event"]
        if form.defects or len(events) != 1 or events[0].is_multipart():
            raise ValueError("Expected one Hookshot event part")
        raw = events[0].get_payload(decode=True)
    event = json.loads(raw)
    if not isinstance(event, dict):
        raise ValueError("Expected a Matrix event object")
    if not room_id or event.get("room_id") != room_id or event.get("type") != "m.room.message":
        return None
    sender = event.get("sender")
    event_id = event.get("event_id")
    if not isinstance(sender, str) or not sender.startswith("@") or sender in ignored_senders:
        return None
    if not isinstance(event_id, str) or not event_id.startswith("$") or len(event_id) < 2:
        return None
    content = event.get("content")
    if not isinstance(content, dict) or content.get("msgtype") not in ("m.text", "m.emote"):
        return None
    relation = content.get("m.relates_to")
    if isinstance(relation, dict) and relation.get("rel_type") == "m.replace":
        return None
    message = content.get("body")
    if not isinstance(message, str) or not message.strip():
        return None
    return {"event_id": event_id, "room_id": room_id, "sender": sender, "query": message}


def format_reply(output):
    """Unwrap the reply field used by the legacy workflow, preserving plain text."""
    if not isinstance(output, str):
        raise ValueError("Expected a Matrix reply string")
    match = re.search(r"\{[\s\S]*\}", output)
    if match is None:
        return output
    try:
        parsed = json.loads(match[0])
    except json.JSONDecodeError:
        clean = re.sub(r'^\s*\{\s*"reply":\s*"', "", output.strip())
        clean = re.sub(r'"\s*\}\s*$', "", clean)
        return clean.replace(r'\"', '"').replace(r"\\", "\\").replace(r"\n", "\n")
    if isinstance(parsed, dict) and isinstance(parsed.get("reply"), str) and parsed["reply"]:
        return parsed["reply"]
    return output


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class MatrixClient:
    def __init__(self, base_url, room_id, user_id, access_token):
        parsed = urlsplit(base_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or not room_id.startswith("!") or not user_id.startswith("@") or not access_token):
            raise ValueError("Invalid native Matrix client configuration")
        self.base_url = base_url.rstrip("/") + "/_matrix/client/v3"
        self.room_id = room_id
        self.room_path = "/rooms/" + quote(room_id, safe="")
        self.user_id = user_id
        self.headers = {"Authorization": "Bearer " + access_token, "Content-Type": "application/json"}
        self.opener = build_opener(NoRedirect())

    def request(self, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.base_url + path, data=data, headers=self.headers,
                      method="PUT" if data is not None else "GET")
        with self.opener.open(req, timeout=10) as response:
            return json.loads(response.read(65536))

    def verify_identity(self):
        if self.request("/account/whoami").get("user_id") != self.user_id:
            raise ValueError("Matrix token is for a different bot")
        membership = self.request(self.room_path + "/state/m.room.member/" + quote(self.user_id, safe=""))
        if membership.get("membership") != "join":
            raise ValueError("Matrix bot is not joined to the room")
        try:
            self.request(self.room_path + "/state/m.room.encryption")
        except HTTPError as error:
            if error.code == 404:
                return
            raise
        raise ValueError("Native Matrix client cannot send to an encrypted room")

    def typing(self, active):
        body = {"typing": active}
        if active:
            body["timeout"] = 20_000
        self.request(self.room_path + "/typing/" + quote(self.user_id, safe=""), body)

    def send(self, run_id, reply):
        if not re.fullmatch(r"[0-9]{1,18}", run_id):
            raise ValueError("Invalid Matrix transaction ID")
        result = self.request(self.room_path + "/send/m.room.message/syndex-" + run_id,
                              {"msgtype": "m.notice", "body": reply})
        if not isinstance(result.get("event_id"), str) or not result["event_id"].startswith("$"):
            raise ValueError("Matrix did not confirm delivery")


MATRIX_SEARCH_TOOL = {"web_search": ("web_search", "query", "Search public documentation for a specific question.")}
MATRIX_READ_TOOLS = {"howto": ("howto", "target", "Read the runbook for an exact host, service or CI key.")}


def matrix_reply(job, complete, view, *, web_search=False):
    from native_agents import assistant_approval_chat
    messages = []
    for turn in job["history"]:
        messages.extend(({"role": "user", "content": turn["query"][:3000]},
                         {"role": "assistant", "content": turn["reply"][:3000]}))
    messages.append({"role": "user", "content": job["query"]})
    tools = MATRIX_READ_TOOLS | (MATRIX_SEARCH_TOOL if web_search else {})
    reply, _ = assistant_approval_chat(messages, complete, view, lambda *_: None, extra_tools=tools)
    return format_reply(reply)


def run_matrix_turn(action, client, complete, view, *, web_search=False):
    lease = secrets.token_hex(16)
    job = action({"action": "native_matrix_claim", "lease": lease})
    if not job.get("claimed"):
        return job
    fields = {"slug": "matrix", "id": job["id"], "lease": lease}
    if job["room_id"] != client.room_id:
        return action({**fields, "action": "native_matrix_fail"})
    try:
        reply = job.get("reply")
        if reply is None:
            try:
                try:
                    client.typing(True)
                except (OSError, ValueError):
                    pass
                reply = matrix_reply(job, complete, lambda name, value: view(fields, name, value),
                                     web_search=web_search)
                staged = action({**fields, "action": "native_matrix_stage", "reply": reply})
                if not staged.get("ok"):
                    return action({**fields, "action": "native_matrix_fail"})
                reply = staged.get("reply", reply)
            finally:
                try:
                    client.typing(False)
                except (OSError, ValueError):
                    pass
        client.send(job["id"], reply)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError):
        return action({**fields, "action": "native_matrix_retry"})
    return action({**fields, "action": "native_matrix_finish"})
