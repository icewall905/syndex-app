#!/usr/bin/env python3
import json
import sys
from pathlib import Path
from unittest.mock import Mock
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hub"))
from matrix_native import MatrixClient, format_reply, parse_hookshot_event, run_matrix_turn

room = "!fixture:example.net"
sender = "@reader:example.net"
bot = "@hookshot:example.net"
event = {"room_id": room, "sender": sender, "event_id": "$fixture", "type": "m.room.message",
         "content": {"msgtype": "m.text", "body": "Hello"}}


def parse(value, configured=room):
    return parse_hookshot_event(json.dumps(value), room_id=configured, ignored_senders={bot})


assert parse(event) == {"room_id": room, "sender": sender, "event_id": "$fixture", "query": "Hello"}
part = b'Content-Disposition: form-data; name="event"; filename="event.json"\r\n\r\n' + json.dumps(event).encode()
form = b"--fixture\r\n" + part + b"\r\n--fixture--\r\n"
assert parse_hookshot_event(form, room_id=room, content_type="multipart/form-data; boundary=fixture") == parse(event)
assert parse(dict(event, content={"msgtype": "m.emote", "body": "waves"}))["query"] == "waves"
for ignored in (
    dict(event, sender=bot),
    dict(event, sender=[]),
    dict(event, room_id="!other:example.net"),
    dict(event, event_id=None),
    dict(event, type="m.room.member"),
    dict(event, content={"msgtype": "m.notice", "body": "notice"}),
    dict(event, content={"msgtype": "m.text", "body": " "}),
    dict(event, content={"msgtype": "m.text", "body": "edit", "m.relates_to": {"rel_type": "m.replace"}}),
):
    assert parse(ignored) is None
assert parse(event, configured="") is None
for malformed in ("bad JSON", "[]"):
    try:
        parse_hookshot_event(malformed, room_id=room)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected an invalid Matrix event")

assert format_reply("Plain text") == "Plain text"
assert format_reply('prefix {"reply":"Two\\nlines"} suffix') == "Two\nlines"
assert format_reply(r'{"reply": "Path C:\work, \"quoted\""}') == 'Path C:\\work, "quoted"'
assert format_reply('{"other":"keep"}') == '{"other":"keep"}'

client = Mock(room_id=room)
job = {"claimed": True, "id": "8000000000000001", "room_id": room,
       "query": "Hello", "reply": None, "history": []}
action = Mock(side_effect=[job, {"ok": True}, {"ok": True, "status": "retry"}])
model = Mock(return_value={"choices": [{"message": {"content": '{"reply":"Hi"}'}}]})
client.send.side_effect = TimeoutError()
assert run_matrix_turn(action, client, model, Mock())["status"] == "retry"
assert action.call_args_list[1].args[0]["reply"] == "Hi"
client.send.assert_called_once_with(job["id"], "Hi")
client.send.reset_mock(side_effect=True)
action = Mock(side_effect=[dict(job, reply="Hi"), {"ok": True, "status": "success"}])
model.reset_mock()
assert run_matrix_turn(action, client, model, Mock())["status"] == "success"
model.assert_not_called()
client.send.assert_called_once_with(job["id"], "Hi")

transport = MatrixClient("https://matrix.example.net", room, bot, "fixture-token")
transport.request = Mock(return_value={"event_id": "$reply"})
transport.send(job["id"], "Hi")
transport.request.assert_called_once_with(
    "/rooms/%21fixture%3Aexample.net/send/m.room.message/syndex-8000000000000001",
    {"msgtype": "m.notice", "body": "Hi"},
)
transport.request = Mock(side_effect=[
    {"user_id": bot}, {"membership": "join"}, HTTPError("", 404, "", {}, None),
])
transport.verify_identity()
transport.request = Mock(side_effect=[
    {"user_id": bot}, {"membership": "join"}, {"algorithm": "m.megolm.v1.aes-sha2"},
])
try:
    transport.verify_identity()
except ValueError as error:
    assert "encrypted room" in str(error)
else:
    raise AssertionError("Native Matrix bot must refuse encrypted rooms")
from matrix_native import matrix_reply, memory_context
assert memory_context([]) is None
assert "#7 (2026-12-06): Backups run at 02:00" in memory_context(
    [{"id": 7, "note": "Backups run at 02:00", "saved": "2026-12-06T10:00:00Z"}])["content"]
calls = []


def fake_model(messages, tools):
    calls.append((messages, tools))
    if len(calls) == 1:
        return {"choices": [{"message": {"content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {
            "name": "memory_save", "arguments": json.dumps({"note": "Long note " + "x" * 400})}}]}}]}
    return {"choices": [{"message": {"content": "Saved."}}]}


seen = []
memory_job = dict(job, query="Remember this", history=[{"query": "Earlier question", "reply": "Earlier reply"}],
                  memories=[{"id": 7, "note": "Backups run at 02:00", "saved": "2026-12-06"}])
assert matrix_reply(memory_job, fake_model, lambda name, value: seen.append((name, value)) or {"ok": True, "id": 8}) == "Saved."
assert seen[0][0] == "memory_save" and len(seen[0][1]) > 400
messages = calls[0][0]
assert [message["content"] for message in messages[1:3]] == ["Earlier question", "Earlier reply"]
assert "Backups run at 02:00" in messages[3]["content"] and messages[5]["content"] == "Remember this"
assert {"memory_save", "memory_search", "memory_delete", "wiki_save", "howto_note"} <= {
    tool["function"]["name"] for tool in calls[0][1]}
print("Matrix Hookshot parsing, room and sender boundaries, edit suppression, and reply formatting passed.")
