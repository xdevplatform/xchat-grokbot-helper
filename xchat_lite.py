#!/usr/bin/env python3
"""Thin local crypto helper for XChat via X MCP + chatxdk.

Network stays on the X connector MCP. This process only unlocks Juicebox
keys (or loads a saved key) and encrypts/decrypts; chatxdk itself also reads
the X API's feature switches with an anonymous GET of
https://api.x.com/2/chat/features (sends are v1 unless it turns v1_send off).
Never print PIN, private keys, or juicebox tokens.

Env:
  CHAT_PIN              Juicebox PIN (secret-request → env; never echo)
  XCHAT_USER_ID         numeric X user id (optional if --user-id)
  XCHAT_KEY_VERSION     public_key_version (optional if --key-version)
  XCHAT_JUICEBOX_JSON   path to juicebox_config JSON file, or inline JSON

CLI:
  --remember-key          # after a PIN unlock, save the private keys in the OS keyring, else in
                          # ~/.config/xchat-grokbot-helper/saved-key.json (mode 600). Later runs
                          # for the same user id and key version skip Juicebox and the PIN.
  unlock-check            # stdout adds key_source (saved | pin) and key_saved
  forget                  # delete the saved key
  decrypt                 # stdin: {"events":[...], "conversation_key_events":[...], "signing_keys":[...]}
                          #         or a bare list of event base64 strings
                          # events: data[].encoded_event strings (or the data[] objects)
                          # signing_keys: get_users_public_keys entries for every sender, as returned
                          # notice: system events (group, settings, deletes, key changes) add one; encrypted
                          #         group titles/avatars/descriptions are opened into new fields
                          # stdout: messages[], one per event, with display text and status
                          #         verified | unencrypted | unverified (placeholder text and
                          #         an error when an event can't be decoded),
                          #         unverified_senders, skipped_signing_keys, errors
  decrypt-media           # stdin: decrypt's input (the media's message event, conversation_key_events,
                          #        signing_keys) plus "media": [{"media_hash_key": "...", "input": PATH}]
                          # input: a saved chat_media_download result, or the raw downloaded bytes
                          # --out-dir: where decrypted files go (default
                          #            ~/.cache/xchat-grokbot-helper/media, mode 700)
                          # stdout: media[] with each decrypted file's path (mode 600), mime_type and
                          #         size_bytes, and errors keyed by media index
  prepare-media           # stdin: session-encrypt's conversation_id, events, conversation_key_events and
                          #        signing_keys, plus "media": [{"input": PATH, "filename"?}]
                          # events: pages only up to the one holding the latest key change
                          # input: a PNG, JPEG, GIF or WebP image of at most 5 MiB
                          # stdout: upload_conversation_id (the colon form the upload tools take) and
                          #         media[] with total_bytes (chat_media_upload_initialize), width, height
                          #         and conversation_key_version; errors keyed by media index
                          # Nothing is encrypted yet: session-encrypt's media encrypts each image
  prepare-keys            # stdin: {"public_keys":[...], "conversation_id"?}
                          # public_keys: both users' get_users_public_keys entries, as returned. Each needs
                          #              user_id, public_key (identity) or identity_public_key, and
                          #              public_key_version (or key_version); connected_apps adds a key
                          #              copy for each app's owner
                          # stdout: the add_conversation_keys body, with connected_app_conversation_keys
                          #         when a user has a connected app (+ local-only _local_* fields)
  encrypt CONV_ID TEXT    # needs conversation key in cache OR pass --from-decrypt/--from-prepare
                          # encrypt and session-encrypt mark URLs, emails, @mentions, #hashtags and
                          # $cashtags as rich-text entities
  session-encrypt         # stdin JSON: warm keys then encrypt in ONE process
                          # {
                          #   "conversation_id": "...",
                          #   "text": "...",
                          #   "events": [...],              # optional: decrypt to warm cache
                          #   "signing_keys": [...],        # with events; in a 1:1 also both users'
                          #                                 # current get_users_public_keys entries
                          #   "prepare": {"public_keys":[...], "conversation_id"?}  # optional: first contact,
                          #                                 # or a new key after recipient-key-changed
                          #   "reply_to": "SEQ_OR_MESSAGE_ID",   # optional: reply to a message in events
                          #   "edit": "SEQ_OR_MESSAGE_ID",       # optional: text replaces that message's text
                          #   "reaction": {"target": "SEQ_OR_MESSAGE_ID", "emoji": "👍", "remove"?: true},
                          #   "attachments": [...], "ttl_msec": N, "should_notify": false  # optional, chat-xdk shapes
                          #   "media": [{"media_hash_key": "...", "input": PATH, "filename"?,
                          #              "conversation_key_version"?}]  # optional: prepare-media's result
                          #            with chat_media_upload_initialize's media_hash_key; text may then
                          #            be left out
                          # }
                          # --out-dir, --part-bytes: as decrypt-media's --out-dir; encrypted bytes per
                          #                          upload part, 65536 to 4194304 (the default)
                          # stdout adds "action": message | reply | reaction | reaction_removed | edit
                          # stdout with media adds upload_dir and media[] with total_bytes, num_parts
                          #         and parts[] (segment_index and a mode-600 file holding the base64
                          #         media for chat_media_upload_append), each image encrypted from the
                          #         message
                          # stdout "id" is the conversation id in the hyphen form send_chat_message takes
                          # stdout with prepare, or when a 1:1 key's connected app copies are out of date,
                          #         adds add_conversation_keys (post it as is before send_chat_message),
                          #         needs_add_conversation_keys_before_send and any skipped_connected_apps
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any

from chat_xdk import (
    Chat,
    ChatXdkError,
    ConversationKeyChangeParams,
    DecryptEventsParams,
    DecryptFileParams,
    EncryptEditParams,
    EncryptFileParams,
    EncryptMessageParams,
    EncryptReactionParams,
    EncryptReplyParams,
    ImportKeysParams,
    InvalidInputError,
    InvalidPinError,
    SetIdentityParams,
    detect_image_dimensions,
    detect_mime_type,
    encrypted_file_size,
)


def _as_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    try:
        return dict(obj)
    except Exception:
        return {}


def _b64(v: Any) -> str:
    if isinstance(v, (bytes, bytearray)):
        return base64.b64encode(bytes(v)).decode()
    return str(v)


def _load_juicebox_config(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise SystemExit("Set --juicebox or XCHAT_JUICEBOX_JSON to a file path or JSON string")
    # Inline JSON holds Juicebox auth tokens: never treat it as a path, whose errors echo it.
    if raw.startswith("{"):
        return raw
    try:
        return Path(raw).read_text(encoding="utf-8")
    except (OSError, ValueError) as e:
        reason = getattr(e, "strerror", None) or type(e).__name__
        raise SystemExit(
            f"Can't read the juicebox config file ({reason}); set --juicebox or XCHAT_JUICEBOX_JSON "
            f"to the file's path or to the juicebox_config JSON itself"
        ) from None


def _load_pin() -> str:
    pin = os.environ.get("CHAT_PIN", "").strip()
    if pin:
        return pin
    # Grok Bot secret card store (never print contents)
    for candidate in (
        Path("/home/box/agent-data/box-secrets.json"),
        Path.home() / "agent-data" / "box-secrets.json",
    ):
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            card = data.get("card") or {}
            pin = str(card.get("CHAT_PIN") or "").strip()
            if pin:
                return pin
        except Exception:
            continue
    raise SystemExit("CHAT_PIN is not set (env or box-secrets card)")


_SAVED_KEY_SERVICE = "xchat-grokbot-helper"
_SAVED_KEY_NAME = "saved-key"
_SAVED_KEY_FORMAT = 1
_OS_KEYRINGS = tuple(
    f"keyring.backends.{name}" for name in ("macOS", "Windows", "SecretService", "libsecret", "kwallet")
)


def _key_file() -> Path:
    config = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(config) / _SAVED_KEY_SERVICE / f"{_SAVED_KEY_NAME}.json"


def _keyring() -> Any:
    """The OS keyring backend, or None.

    Other keyring backends are skipped: they can store secrets in plain files
    or prompt for a password.
    """
    try:
        import keyring

        backend = keyring.get_keyring()
        candidates = [*getattr(backend, "backends", []), backend]
    except Exception:
        return None
    return next((b for b in candidates if type(b).__module__ in _OS_KEYRINGS), None)


def _read_saved_key() -> str | None:
    backend = _keyring()
    if backend is not None:
        try:
            saved = backend.get_password(_SAVED_KEY_SERVICE, _SAVED_KEY_NAME)
        except Exception:
            saved = None
        if saved:
            return saved
    try:
        return _key_file().read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None


def _forget_key_file() -> bool:
    try:
        _key_file().unlink()
        return True
    except FileNotFoundError:
        return False


def _forget_keyring_key(backend: Any) -> bool:
    if backend is None:
        return False
    try:
        if backend.get_password(_SAVED_KEY_SERVICE, _SAVED_KEY_NAME) is None:
            return False
        backend.delete_password(_SAVED_KEY_SERVICE, _SAVED_KEY_NAME)
        return True
    except Exception as e:
        print(f"Could not reach the OS keyring to delete a saved X Chat key ({type(e).__name__}).", file=sys.stderr)
        return False


def _forget_saved_key() -> bool:
    """Delete the saved key from the key file and the OS keyring. True when there was one."""
    forgotten = _forget_key_file()
    return _forget_keyring_key(_keyring()) or forgotten


def _write_saved_key(saved: str) -> None:
    """Store in the OS keyring, or in a mode-600 file in a mode-700 directory when that fails.

    The copy in the other place is deleted only once the new key is stored, so a
    failed save leaves the previous key in place.
    """
    backend = _keyring()
    if backend is not None:
        try:
            backend.set_password(_SAVED_KEY_SERVICE, _SAVED_KEY_NAME, saved)
        except Exception:
            pass
        else:
            _forget_key_file()
            return
    _write_key_file(saved)
    _forget_keyring_key(backend)


def _write_key_file(saved: str) -> None:
    path = _key_file()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    # mkstemp creates the file with mode 600.
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(saved)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _save_key(chat: Chat, user_id: str, version: str) -> bool:
    """Save the unlocked private keys for later runs. Warns and returns False when that fails."""
    keys = chat.export_keys()
    try:
        record = {
            "format": _SAVED_KEY_FORMAT,
            "user_id": user_id,
            "key_version": version,
            "private_keys": base64.b64encode(keys).decode(),
        }
        _write_saved_key(json.dumps(record))
        return True
    except Exception as e:
        print(f"Could not save the X Chat key on this computer ({type(e).__name__}).", file=sys.stderr)
        return False
    finally:
        if keys:
            keys[:] = bytes(len(keys))


def _load_saved_key(user_id: str, version: str) -> Chat | None:
    """A Chat holding the key saved for this user id and key version, or None.

    A saved key that is unreadable or was saved for another user id, key
    version or file format also gives None, so the caller unlocks with the PIN.
    """
    saved = _read_saved_key()
    if saved is None:
        return None
    try:
        record = json.loads(saved)
        expected = {"format": _SAVED_KEY_FORMAT, "user_id": user_id, "key_version": version}
        mismatched = [name for name, value in expected.items() if record.get(name) != value]
        if not mismatched:
            chat = Chat()
            keys = base64.b64decode(record["private_keys"], validate=True)
            chat.import_keys(ImportKeysParams(keys, signing_key_version=version))
            return chat
        reason = "different " + ", ".join(mismatched)
    except Exception:
        reason = "unreadable"
    print(f"Saved X Chat key not used ({reason}); the Chat PIN is needed.", file=sys.stderr)
    return None


def _open_session(args: argparse.Namespace) -> tuple[Chat, str, dict[str, Any]]:
    """Load the saved key, or unlock Juicebox with the PIN once and save the key on --remember-key."""
    user_id = args.user_id or os.environ.get("XCHAT_USER_ID", "")
    version = str(
        args.key_version
        or os.environ.get("XCHAT_KEY_VERSION", "")
        or "1"
    )
    if not user_id:
        raise SystemExit("Pass --user-id or set XCHAT_USER_ID")

    chat = _load_saved_key(user_id, version)
    if chat is not None:
        key_status = {"key_source": "saved", "key_saved": True}
    else:
        pin = _load_pin()
        juicebox = _load_juicebox_config(
            args.juicebox or os.environ.get("XCHAT_JUICEBOX_JSON", "")
        )
        chat = Chat(juicebox)
        try:
            chat.unlock(pin)
        except InvalidPinError as e:
            left = getattr(e, "guesses_remaining", None)
            raise SystemExit(
                "The Chat PIN is wrong" + (f"; {left} guess(es) left before the keys lock" if left is not None else "")
            ) from None
        except ChatXdkError as e:
            raise SystemExit(f"Could not unlock the X Chat keys ({getattr(e, 'kind', None) or 'error'}): {e}") from None
        saved = args.remember_key and _save_key(chat, user_id, version)
        key_status = {"key_source": "pin", "key_saved": saved}
    try:
        chat.set_identity(SetIdentityParams(user_id, version))
    except InvalidInputError as e:
        raise SystemExit(f"{e}. Pass the numeric --user-id and the --key-version get_users_public_key returns.") from None
    chat.set_cache_keys(True)
    return chat, user_id, key_status


def _session_from_env(args: argparse.Namespace) -> tuple[Chat, str]:
    chat, user_id, _ = _open_session(args)
    return chat, user_id


def _normalize_conversation_keys(raw: Any) -> dict[str, Any]:
    """SDK may return {keys: {ver: bytes}, latest_version: str} or a flat map."""
    if not isinstance(raw, dict):
        return {}
    if "keys" in raw and isinstance(raw.get("keys"), dict):
        return {
            "keys": {str(k): _b64(v) for k, v in raw["keys"].items()},
            "latest_version": raw.get("latest_version"),
        }
    return {str(k): _b64(v) for k, v in raw.items()}


def _prep_to_add_keys(prep: dict[str, Any], has_connected_apps: bool) -> dict[str, Any]:
    """The add_conversation_keys body chat-xdk built for a prepared key change, plus local-only fields.

    The body has connected_app_conversation_keys when a participant works through a connected app.
    """
    if isinstance(prep.get("request_body"), dict):
        out: dict[str, Any] = dict(prep["request_body"])
    elif has_connected_apps:
        raise SystemExit(
            "a participant works through a connected app, and the installed chatxdk is too old to give "
            "the app a copy of the conversation key: X would refuse the upload. Rerun the install line "
            "in the README."
        )
    else:
        # A venv built from an earlier requirements.txt stays in use until it is rebuilt. Its chatxdk
        # builds no body, and the fields it returns are the whole body when no connected app is involved.
        out = {
            "conversation_key_version": str(prep.get("conversation_key_version") or ""),
            "conversation_participant_keys": prep.get("conversation_participant_keys") or [],
            "action_signatures": prep.get("action_signatures") or [],
        }
    # Local-only fields; strip before MCP if you copy by hand
    if prep.get("conversation_key") is not None:
        out["_local_conversation_key_b64"] = _b64(prep["conversation_key"])
    if prep.get("skipped_connected_apps"):
        out["_local_skipped_connected_apps"] = prep["skipped_connected_apps"]
    return out


def _prepare_key_change(
    chat: Chat, public_keys: list[dict[str, Any]], conversation_id: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    """A new conversation key for these users: its add_conversation_keys fields, and the key as encrypt options."""
    params = ConversationKeyChangeParams(public_keys, conversation_id=conversation_id)
    prep = _as_dict(chat.prepare_conversation_key_change(params))
    enc_kwargs: dict[str, Any] = {}
    if prep.get("conversation_key") is not None:
        enc_kwargs["conversation_key"] = (
            prep["conversation_key"]
            if isinstance(prep["conversation_key"], (bytes, bytearray))
            else base64.b64decode(prep["conversation_key"])
        )
    if prep.get("conversation_key_version") is not None:
        enc_kwargs["conversation_key_version"] = str(prep["conversation_key_version"])
    has_connected_apps = any(key.get("connected_apps") for key in public_keys)
    return _prep_to_add_keys(prep, has_connected_apps), enc_kwargs


def _canonical_conversation_id(conversation_id: str, user_id: str) -> str:
    """A 1:1 conversation id as events carry it: the two user ids, smaller first, joined by a colon.

    Takes a colon or hyphen pair in either order, or the other participant's bare user id.
    Group ids come back unchanged.
    """
    pair = re.fullmatch(r"([0-9]+)[:-]([0-9]+)", conversation_id)
    if pair:
        ids = pair.groups()
    elif re.fullmatch(r"[0-9]+", conversation_id) and re.fullmatch(r"[0-9]+", user_id):
        ids = (conversation_id, user_id)
    else:
        return conversation_id
    return ":".join(sorted(ids, key=lambda i: (len(i), i)))


_URL = re.compile(r"https?://[^\s<>\"'`]+")
_URL_TRAILING = ".,;:!?'\")]}*_"


def _url_entities(text: str) -> list[tuple[int, int, str]]:
    """(start, end, "url") for each http(s) URL, in UTF-16 code units, as the X apps mark links.

    Trailing punctuation isn't part of the link; a closing parenthesis is when it balances one
    in the URL.
    """
    spans = []
    for match in _URL.finditer(text):
        url = match.group(0)
        while url and url[-1] in _URL_TRAILING:
            if url[-1] == ")" and url.count("(") >= url.count(")"):
                break
            url = url[:-1]
        if len(url) <= len("https://"):
            continue
        start = len(text[: match.start()].encode("utf-16-le")) // 2
        spans.append((start, start + len(url.encode("utf-16-le")) // 2, "url"))
    return spans


# Mentions, hashtags and cashtags as twitter-text finds them, and emails with x-android's regex.
_EMAIL = re.compile(r"[a-zA-Z0-9+._%-]{1,256}@[a-zA-Z0-9][a-zA-Z0-9-]{0,64}(\.[a-zA-Z0-9][a-zA-Z0-9-]{1,63})+")
# twitter-text's LATIN_ACCENTS: a mention that runs into one isn't a mention.
_LATIN_ACCENTS = (
    r"\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u00ff\u0100-\u024f\u0253\u0254\u0256\u0257\u0259\u025b\u0263"
    r"\u0268\u026f\u0272\u0289\u028b\u02bb\u0300-\u036f\u1e00-\u1eff"
)
_MENTION = re.compile(
    r"(?:(?<![A-Za-z0-9_!@＠#$%&*])|(?<=(?<![A-Za-z0-9_+~.-])[Rr][Tt]))"
    r"[@＠][A-Za-z0-9_]{1,20}(?![A-Za-z0-9_@＠" + _LATIN_ACCENTS + r"]|://)"
)
# twitter-text's other hashtag characters: underscore, ZWNJ, ZWJ and some in-word punctuation.
_HASHTAG_EXTRAS = "_\u200c\u200d\ua67e\u05be\u05f3\u05f4\uff5e\u301c\u309b\u309c\u30a0\u30fb\u3003\u0f0b\u0f0c\u00b7"
_CASHTAG = re.compile(r"(?:^|(?<=\s))\$[A-Za-z]{1,6}(?:[._][A-Za-z]{1,2})?(?=$|\s|[!-/:-@\[-`{-~])")


def _hashtag_pattern(text: str) -> re.Pattern[str]:
    """twitter-text's hashtag regex, with classes built from this text's characters.

    re has no \\p{L}, \\p{M} or \\p{Nd}, and classifying all of Unicode with unicodedata takes
    about 0.25s, so the classes hold ASCII plus the text's letters, Mn/Mc marks and digits.
    """
    letters, digits = "A-Za-z", "0-9"
    for ch in sorted(set(text)):
        if ch > "\x7f":
            category = unicodedata.category(ch)
            if category[0] == "L" or category in ("Mn", "Mc"):
                letters += ch
            elif category == "Nd":
                digits += ch
    chars = letters + digits + _HASHTAG_EXTRAS
    # Hashtag characters in the end check keep the regex from backtracking to a shorter tag.
    return re.compile(
        rf"(?:(?<=[\ufe0e\ufe0f])|(?<![&{chars}]))[#＃](?![\ufe0f\u20e3])"
        rf"[{chars}]*[{letters}][{chars}]*(?![#＃{chars}]|://)"
    )


def _utf16_offset(text: str, index: int) -> int:
    return len(text[:index].encode("utf-16-le")) // 2


def _text_entities(text: str) -> list[tuple[int, int, str]]:
    """URL, email, mention, hashtag and cashtag entities, in UTF-16 code units, as the X apps send them.

    URLs win over anything inside them; otherwise the earlier kind in the list wins an overlap.
    """
    spans = list(_url_entities(text))
    patterns = (("email", _EMAIL), ("mention", _MENTION), ("hashtag", _hashtag_pattern(text)), ("cashtag", _CASHTAG))
    for kind, pattern in patterns:
        for match in pattern.finditer(text):
            start, end = _utf16_offset(text, match.start()), _utf16_offset(text, match.end())
            if all(end <= s or start >= e for s, e, _ in spans):
                spans.append((start, end, kind))
    return sorted(spans)


_RAW_UNICODE_ESCAPE = re.compile(
    r"(?:\\U(?:000[0-9A-Fa-f]{5}|0010[0-9A-Fa-f]{4})"
    r"|\\u[Dd][89ABab][0-9A-Fa-f]{2}\\u[Dd][CDEFcdef][0-9A-Fa-f]{2}"
    r"|\\u\{(?:0?[0-9A-Fa-f]{4,5}|10[0-9A-Fa-f]{4})\})+"
    r"|(?<![A-Za-z0-9_])(?:U00(?:0[0-9A-Fa-f]|10)[0-9A-Fa-f]{4})+(?![A-Za-z0-9_])"
)
# Unicode 17's emoji and emoji components from U+0080 to U+FFFF.
_BMP_EMOJI = re.compile(
    r"[\u00a9\u00ae\u200d\u203c\u2049\u20e3\u2122\u2139\u2194-\u2199\u21a9\u21aa\u231a\u231b\u2328\u23cf"
    r"\u23e9-\u23f3\u23f8-\u23fa\u24c2\u25aa\u25ab\u25b6\u25c0\u25fb-\u25fe\u2600-\u2604\u260e\u2611\u2614"
    r"\u2615\u2618\u261d\u2620\u2622\u2623\u2626\u262a\u262e\u262f\u2638-\u263a\u2640\u2642\u2648-\u2653"
    r"\u265f\u2660\u2663\u2665\u2666\u2668\u267b\u267e\u267f\u2692-\u2697\u2699\u269b\u269c\u26a0\u26a1"
    r"\u26a7\u26aa\u26ab\u26b0\u26b1\u26bd\u26be\u26c4\u26c5\u26c8\u26ce\u26cf\u26d1\u26d3\u26d4\u26e9"
    r"\u26ea\u26f0-\u26f5\u26f7-\u26fa\u26fd\u2702\u2705\u2708-\u270d\u270f\u2712\u2714\u2716\u271d\u2721"
    r"\u2728\u2733\u2734\u2744\u2747\u274c\u274e\u2753-\u2755\u2757\u2763\u2764\u2795-\u2797\u27a1\u27b0"
    r"\u27bf\u2934\u2935\u2b05-\u2b07\u2b1b\u2b1c\u2b50\u2b55\u3030\u303d\u3297\u3299\ufe0f]"
)
_RAW_UNICODE_CODE = re.compile(r"\\?U[0-9A-Fa-f]{8}|\\u[0-9A-Fa-f]{4}\\u[0-9A-Fa-f]{4}|\\u\{[0-9A-Fa-f]+\}")


def _decode_raw_unicode_escape(token: str) -> str | None:
    if token.startswith("\\u{") and token.endswith("}"):
        code_point = int(token[3:-1], 16)
    elif token.startswith(("\\u", "\\U")) and len(token) == 12:
        hi = int(token[2:6], 16)
        lo = int(token[8:12], 16)
        code_point = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
    else:
        hex_digits = token[2:] if token.startswith("\\U") else token[1:]
        code_point = int(hex_digits, 16)
    if not (0x20 <= code_point <= 0x10FFFF) or (0xD800 <= code_point <= 0xDFFF):
        return None
    return chr(code_point)


def _may_be_identifier(token: str) -> bool:
    """Whether the token is one code with no backslash that names no emoji, such as a part number U00001234."""
    return re.fullmatch(r"U0000[0-9A-Fa-f]{4}", token) is not None and not _BMP_EMOJI.match(chr(int(token[1:], 16)))


def _allows_raw_unicode(args: argparse.Namespace, body: dict[str, Any] | None = None) -> bool:
    return bool(getattr(args, "allow_raw_unicode", False)) or (
        body is not None and body.get("allow_raw_unicode") is True
    )


def _reject_raw_unicode_escapes(text: str, allow_raw_unicode: bool = False) -> None:
    if allow_raw_unicode or not text:
        return
    tokens = (match.group(0) for match in _RAW_UNICODE_ESCAPE.finditer(text))
    token = next((token for token in tokens if not _may_be_identifier(token)), None)
    if token is None:
        return
    decoded = [_decode_raw_unicode_escape(code) for code in _RAW_UNICODE_CODE.findall(token)]
    hint = "" if None in decoded else f", which is {''.join(decoded)}"
    raise SystemExit(
        f"text contains an unexpanded Unicode escape ({token}{hint}); pass the literal UTF-8 "
        f"character in JSON stdin instead of \\U/\\u escape sequences, or pass "
        f"--allow-raw-unicode to send it literally"
    )


def _encrypt_payload(chat: Chat, conversation_id: str, text: str, **kwargs: Any) -> dict[str, str]:
    # Without entities X Chat shows links, mentions and tags as plain text.
    if "entities" not in kwargs:
        kwargs["entities"] = _text_entities(text) or None
    return _send_fields(chat.encrypt_message(EncryptMessageParams(conversation_id, text, **kwargs)))


def _send_fields(payload: Any) -> dict[str, str]:
    return {
        "message_id": payload.message_id,
        "encoded_message_create_event": payload.encoded_message_create_event,
        "encoded_message_event_signature": payload.encoded_message_event_signature,
        "xdk_version": payload.xdk_version,
    }


# session-encrypt options for a message or a reply. All but media pass straight to
# encrypt_message / encrypt_reply.
_MESSAGE_OPTIONS = ("attachments", "media", "ttl_msec", "should_notify")


def _target_message(decrypted: dict[str, Any] | None, target: str) -> dict[str, Any]:
    """The decrypted row of the message with this sequence id or message id."""
    for message in (decrypted or {}).get("messages") or []:
        event = message.get("event") or {}
        if event.get("type") == "Message" and target in (event.get("sequence_id"), event.get("id")):
            if "error" not in message:
                return message
    raise SystemExit(f"message {target} isn't among the decrypted events; include its event to reply, react or edit")


def _reply_key_events(body: dict[str, Any], decrypted: dict[str, Any], target: dict[str, Any]) -> list[str]:
    """Key change events for the target's key version, when the conversation has rotated keys."""
    keys = (decrypted.get("conversation_keys") or {}).get("keys") or {}
    version = target["event"].get("conversation_key_version")
    if not version or len(keys) < 2:
        return []
    events = [_event_b64(item) for item in body.get("conversation_key_events") or []]
    return [e for e in events if e and (_event_info(e) or {}).get("key_version") == version]


def _encrypt_action(
    chat: Chat,
    body: dict[str, Any],
    conversation_id: str,
    decrypted: dict[str, Any] | None,
    enc_kwargs: dict[str, Any],
    out_dir: str = "",
    part_bytes: int = 0,
    allow_raw_unicode: bool = False,
) -> dict[str, Any]:
    """Send fields for session-encrypt's message, reply, reaction or edit, with "action" added.

    A message or reply with media also gets the images encrypted from it into upload parts.
    """
    text = body.get("text")
    reaction = body.get("reaction")
    reply_to, edit = _scalar(body.get("reply_to")), _scalar(body.get("edit"))
    for name, target in (("reply_to", reply_to), ("edit", edit)):
        if body.get(name) is not None and not target:
            raise SystemExit(f"{name} must be the sequence id or message id of a message in events")
    if sum(1 for option in (reaction, reply_to, edit) if option) > 1:
        raise SystemExit("pass only one of reply_to, reaction and edit")
    options = {name: body[name] for name in _MESSAGE_OPTIONS if body.get(name) is not None}
    if options and (reaction or edit):
        raise SystemExit(f"{', '.join(options)} only apply to a message or a reply")
    if isinstance(reaction, dict):
        target = _target_message(decrypted, _scalar(reaction.get("target")))
        emoji = _scalar(reaction.get("emoji"))
        if not emoji:
            raise SystemExit("reaction needs target and emoji")
        _reject_raw_unicode_escapes(emoji, allow_raw_unicode)
        remove = reaction.get("remove") is True
        encrypt = chat.encrypt_remove_reaction if remove else chat.encrypt_add_reaction
        fields = _send_fields(encrypt(EncryptReactionParams(target["original_b64"], emoji, **enc_kwargs)))
        return {**fields, "action": "reaction_removed" if remove else "reaction",
                "target_sequence_id": target["event"].get("sequence_id")}
    if reaction is not None:
        raise SystemExit("reaction must be an object with target and emoji")
    if text is None and options.get("media"):
        text = ""
    if not isinstance(text, str):
        raise SystemExit("stdin needs conversation_id and text")
    _reject_raw_unicode_escapes(text, allow_raw_unicode)
    entities = _text_entities(text) or None
    if edit:
        target = _target_message(decrypted, edit)
        params = EncryptEditParams(target["original_b64"], text, entities=entities, **enc_kwargs)
        fields = _send_fields(chat.encrypt_edit(params))
        return {**fields, "action": "edit", "target_sequence_id": target["event"].get("sequence_id")}
    media = options.pop("media", None) or []
    images = [_media_attachment(entry) for entry in media]
    if images:
        options["attachments"] = [*(options.get("attachments") or []), *(attachment for attachment, _ in images)]
    if reply_to:
        target = _target_message(decrypted, reply_to)
        ckces = _reply_key_events(body, decrypted or {}, target)
        payload = chat.encrypt_reply(
            EncryptReplyParams(
                conversation_id, text, target["original_b64"],
                reply_to_ckces=ckces or None, entities=entities, **options, **enc_kwargs,
            )
        )
        action = {"action": "reply", "target_sequence_id": target["event"].get("sequence_id")}
    else:
        payload = chat.encrypt_message(
            EncryptMessageParams(conversation_id, text, entities=entities, **options, **enc_kwargs)
        )
        action = {"action": "message"}
    # session-encrypt passes a conversation key only when this run made it; the images are encrypted under it below.
    made_key_here = "conversation_key" in enc_kwargs
    for entry in media:
        version = _scalar(entry.get("conversation_key_version"))
        if version and not made_key_here and version != payload.conversation_key_version:
            raise SystemExit(
                f"the image was prepared under conversation key {version}, but the message is under "
                f"{payload.conversation_key_version}; run prepare-media again with the same events "
                f"and start a new upload"
            )
    out = {**_send_fields(payload), **action}
    if images:
        out.update(_encrypt_uploads(chat, payload, images, enc_kwargs, out_dir, part_bytes))
    return out


def _encrypt_uploads(
    chat: Chat,
    payload: Any,
    images: list[tuple[dict[str, Any], bytes]],
    enc_kwargs: dict[str, Any],
    out_dir: str,
    part_bytes: int,
) -> dict[str, Any]:
    """Encrypt each image from the message that carries it, into chat_media_upload_append parts.

    chat-xdk derives each file's key from the message (under a per-message key, v1) or uses the
    conversation key (v0), so a file can only be encrypted once its message is built. Each part is a
    mode-600 file holding the base64 media for one append, in a new mode-700 directory under out_dir.
    """
    key_kwargs = {
        name: enc_kwargs[name]
        for name in ("conversation_key", "conversation_key_version")
        if "conversation_key" in enc_kwargs and "conversation_key_version" in enc_kwargs
    }
    step = part_bytes or _MAX_PART_BYTES
    upload_dir = Path(tempfile.mkdtemp(prefix="upload-", dir=_media_dir(out_dir)))
    media: list[dict[str, Any]] = []
    for i, (attachment, image) in enumerate(images):
        media_hash_key = attachment["media_hash_key"]
        params = EncryptFileParams(image, payload.event_b64, media_hash_key, **key_kwargs)
        encrypted = chat.encrypt_file(params)
        if len(encrypted) != attachment["filesize_bytes"]:
            raise SystemExit(f"media {media_hash_key}: encrypted to {len(encrypted)} bytes, not the "
                             f"{attachment['filesize_bytes']} prepare-media gave as total_bytes")
        parts = []
        for segment_index, start in enumerate(range(0, len(encrypted), step)):
            part = upload_dir / f"image{i}-part{segment_index}.b64"
            _write_private(part, base64.b64encode(encrypted[start : start + step]))
            parts.append({"segment_index": segment_index, "path": str(part)})
        media.append(
            {
                "media_hash_key": media_hash_key,
                "filename": attachment["filename"],
                "total_bytes": len(encrypted),
                "num_parts": len(parts),
                "parts": parts,
            }
        )
    return {"upload_dir": str(upload_dir), "media": media}


def _scalar(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace").strip()
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return str(value).strip()
    return ""


def _key_entries(raw: Any, owner: str = "") -> list[tuple[Any, str]]:
    """Flatten signing-key input into (entry, owner user id) pairs.

    Accepts a flat list of entries, the get_users_public_keys response
    ({"data": [...]}), per-user containers ({"user_id": ..., "public_keys": [...]})
    and maps of user id to entries.
    """
    if isinstance(raw, list):
        return [pair for item in raw for pair in _key_entries(item, owner)]
    if not isinstance(raw, dict):
        return [(raw, owner)]
    owner = _scalar(raw.get("user_id")) or _scalar(raw.get("id")) or owner
    for name in ("data", "public_keys"):
        if isinstance(raw.get(name), (list, dict)):
            return _key_entries(raw[name], owner)
    if raw and all(str(k).isdigit() and isinstance(v, (list, dict)) for k, v in raw.items()):
        return [pair for user_id, keys in raw.items() for pair in _key_entries(keys, str(user_id))]
    return [(raw, owner)]


def _signing_key_entry(entry: Any, owner: str) -> tuple[dict[str, Any] | None, str, str]:
    """Map one key entry to the SDK signing-key shape: (key or None, user id, skip reason).

    MCP entries name the identity key `public_key` and the signing key
    `signing_public_key`; SDK entries name them `identity_public_key` and
    `public_key`. Backend entries nest both under `public_key_with_metadata`.
    """
    if not isinstance(entry, dict):
        return None, owner, "not an object"
    metadata = entry.get("public_key_with_metadata")
    if isinstance(metadata, dict):
        entry = {
            **entry,
            "public_key": metadata.get("public_key"),
            "public_key_version": entry.get("public_key_version") or metadata.get("version"),
        }
    if isinstance(entry.get("public_key"), dict):
        entry = {**entry, **entry["public_key"]}
    if "identity_public_key" in entry:
        identity, signing = entry.get("identity_public_key"), entry.get("public_key")
    else:
        identity, signing = entry.get("public_key"), entry.get("signing_public_key")
    user_id = _scalar(entry.get("user_id")) or owner
    key = {
        "user_id": user_id,
        "public_key_version": _scalar(entry.get("public_key_version")),
        "public_key": _scalar(signing),
        "identity_public_key": _scalar(identity),
        "identity_public_key_signature": _scalar(entry.get("identity_public_key_signature")),
    }
    labels = {"public_key": "signing key", "identity_public_key": "identity key"}
    missing = [labels.get(name, name) for name, value in key.items() if not value]
    if missing:
        return None, user_id, "missing " + ", ".join(missing)
    # chat-xdk checks an event a connected app signed for the user against that app's keys.
    if isinstance(entry.get("connected_apps"), list):
        key["connected_apps"] = entry["connected_apps"]
    return key, user_id, ""


def _binding_verifies(chat: Chat, key: dict[str, Any]) -> bool:
    try:
        return bool(
            chat.verify_key_binding(
                key["identity_public_key"], key["public_key"], key["identity_public_key_signature"]
            )
        )
    except Exception:
        return False


def _signing_keys(chat: Chat, raw: Any) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Normalize signing keys, skipping incomplete entries and ones whose identity binding fails."""
    keys: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for entry, owner in _key_entries(raw or []):
        key, user_id, reason = _signing_key_entry(entry, owner)
        if key is not None and not _binding_verifies(chat, key):
            key, reason = None, "identity binding does not verify"
        if key is None:
            skipped.append({"user_id": user_id, "reason": reason})
        elif key not in keys:
            keys.append(key)
    return keys, skipped


def _public_key_inputs(raw: Any) -> list[dict[str, Any]]:
    """prepare's public_keys in chat-xdk's shape: user_id, identity_public_key, public_key_version, connected_apps.

    Takes get_users_public_keys entries as returned (identity key as public_key), in a list or as the
    whole response, and chat-xdk's own names; key_version also names public_key_version. An entry's
    connected_apps stays: chat-xdk encrypts a copy of the conversation key to each app's owner.
    """
    inputs = []
    for entry, owner in _key_entries(raw or []):
        if not isinstance(entry, dict):
            raise SystemExit("each public_keys entry needs user_id, public_key and public_key_version")
        key: dict[str, Any] = {
            "user_id": _scalar(entry.get("user_id")) or owner,
            "identity_public_key": _scalar(entry.get("identity_public_key") or entry.get("public_key")),
            "public_key_version": _scalar(entry.get("public_key_version") or entry.get("key_version")),
        }
        if isinstance(entry.get("connected_apps"), list):
            key["connected_apps"] = entry["connected_apps"]
        inputs.append(key)
    return inputs


def _key_version_number(version: str) -> int:
    return int(version) if version.isdigit() else -1


def _connected_app_key_versions(chat: Chat, keys: list[dict[str, Any]]) -> dict[str, str]:
    """App owner id to key version, for the conversation key copies chat-xdk makes from these users' entries.

    As chat-xdk's prepare_conversation_key_change picks them: per owner, the newest connected app key
    whose own key binding verifies.
    """
    versions: dict[str, str] = {}
    for app in (app for key in keys for app in key.get("connected_apps") or [] if isinstance(app, dict)):
        owner, version = _scalar(app.get("owner_id")), _scalar(app.get("public_key_version"))
        binding = {
            "identity_public_key": _scalar(app.get("public_key")),
            "public_key": _scalar(app.get("signing_public_key")),
            "identity_public_key_signature": _scalar(app.get("identity_public_key_signature")),
        }
        if not (owner.isdigit() and version.isdigit() and all(binding.values()) and _binding_verifies(chat, binding)):
            continue
        if owner not in versions or int(version) > int(versions[owner]):
            versions[owner] = version
    return versions


def _connected_app_rotation(
    chat: Chat, user_id: str, conversation_id: Any, decrypted: dict[str, Any], signing_keys: Any
) -> list[dict[str, Any]] | None:
    """Public keys to rotate a 1:1 conversation's key with, when its connected app copies are out of date.

    X refuses a send (400, problem recipient-key-changed) while the latest conversation key lacks a
    copy for the owner of a participant's connected app, or still has one for an app that is gone or
    has a newer key. This compares the latest verified key change with both users' newest entries in
    signing_keys, and gives None when the copies match or when there is too little to tell.
    """
    pair = re.fullmatch(r"([0-9]+):([0-9]+)", _canonical_conversation_id(_scalar(conversation_id), user_id))
    latest = decrypted["conversation_keys"].get("latest_version")
    key_change = next(
        (
            message["event"]
            for message in decrypted["messages"]
            if message["event"].get("type") == "KeyChange"
            and message.get("status") == "verified"
            and message["event"].get("conversation_key_version") == latest
        ),
        None,
    )
    if not pair or pair[1] == pair[2] or not latest or key_change is None:
        return None
    newest: dict[str, dict[str, Any]] = {}
    for key in _signing_keys(chat, signing_keys)[0]:
        current = newest.get(key["user_id"])
        if current is None or _key_version_number(key["public_key_version"]) > _key_version_number(
            current["public_key_version"]
        ):
            newest[key["user_id"]] = key
    known = [newest[participant] for participant in pair.groups() if participant in newest]
    expected = _connected_app_key_versions(chat, known)
    stored = {
        _scalar(copy.get("user_id")): _scalar(copy.get("public_key_version"))
        for copy in key_change.get("connected_app_conversation_keys") or []
    }
    if len(known) < 2:
        if all(stored.get(owner) == version for owner, version in expected.items()):
            return None
        raise SystemExit(
            "the conversation key has no current copy for a participant's connected app, so X would refuse this "
            "send. Pass the get_users_public_keys entries of both users in the conversation, as returned, in "
            "signing_keys; session-encrypt then makes a new conversation key."
        )
    if stored == expected:
        return None
    return [
        {
            "user_id": key["user_id"],
            "identity_public_key": key["identity_public_key"],
            "public_key_version": key["public_key_version"],
            "connected_apps": key.get("connected_apps") or [],
        }
        for key in known
    ]


_THRIFT_FIXED_FORMATS = {2: ">?", 3: ">b", 4: ">d", 6: ">h", 8: ">i", 10: ">q"}
_THRIFT_STRING, _THRIFT_STRUCT, _THRIFT_MAP, _THRIFT_SET, _THRIFT_LIST = 11, 12, 13, 14, 15


def _thrift_value(buf: bytes, pos: int, ttype: int, depth: int = 0) -> tuple[Any, int]:
    """Read one Thrift binary value at `pos`.

    Structs come back as {field id: value} and strings as bytes.
    """
    if depth > 32:
        raise ValueError("Thrift value nested too deeply")
    if ttype == _THRIFT_STRUCT:
        fields: dict[int, Any] = {}
        while buf[pos] != 0:
            field_type = buf[pos]
            field_id = int.from_bytes(buf[pos + 1 : pos + 3], "big", signed=True)
            fields[field_id], pos = _thrift_value(buf, pos + 3, field_type, depth + 1)
        return fields, pos + 1
    if ttype in (_THRIFT_LIST, _THRIFT_SET):
        item_type, count = buf[pos], int.from_bytes(buf[pos + 1 : pos + 5], "big", signed=True)
        items, pos = [], pos + 5
        for _ in range(count):
            item, pos = _thrift_value(buf, pos, item_type, depth + 1)
            items.append(item)
        return items, pos
    if ttype == _THRIFT_MAP:
        key_type, value_type = buf[pos], buf[pos + 1]
        count = int.from_bytes(buf[pos + 2 : pos + 6], "big", signed=True)
        pos += 6
        for _ in range(count):
            _, pos = _thrift_value(buf, pos, key_type, depth + 1)
            _, pos = _thrift_value(buf, pos, value_type, depth + 1)
        return None, pos
    if ttype in _THRIFT_FIXED_FORMATS:
        fmt = _THRIFT_FIXED_FORMATS[ttype]
        return struct.unpack_from(fmt, buf, pos)[0], pos + struct.calcsize(fmt)
    if ttype != _THRIFT_STRING:
        raise ValueError(f"unknown Thrift type {ttype}")
    size = int.from_bytes(buf[pos : pos + 4], "big", signed=True)
    start, end = pos + 4, pos + 4 + size
    if end < start or end > len(buf):
        raise ValueError("truncated Thrift value")
    return buf[start:end], end


# conversation_key_version field id for each MessageEventDetail variant that
# carries one: message create, key change, Grok message, pin.
_DETAIL_KEY_VERSION_FIELDS = {1: 101, 3: 1, 15: 5, 17: 3}
# conversation_key_version field id for each GroupChange variant, under a group
# change event (detail variant 4), that carries one: create, title, avatar,
# member add, description.
_GROUP_CHANGE_KEY_VERSION_FIELDS = {1: 5, 2: 2, 3: 2, 5: 6, 14: 2}
_DETAIL_TYPES = {
    1: "Message",
    3: "KeyChange",
    4: "GroupChange",
    5: "Failure",
    6: "Typing",
    7: "MessageDeleted",
    8: "ConversationDeleted",
    9: "SettingsChange",
    10: "GrokSearchResponse",
    11: "EncryptedResendRequest",
    12: "ReadReceipt",
    13: "MarkedUnread",
    14: "MemberDeleted",
    15: "GrokMessage",
    16: "GrokResponse",
    17: "PinMessage",
    18: "UnpinMessage",
    19: "PinKeysUpdate",
}


def _union_variant(union: Any) -> tuple[int | None, dict[int, Any]]:
    """Field id and value of a union's first field, when that field is a struct."""
    if isinstance(union, dict) and union:
        field_id, value = next(iter(union.items()))
        if isinstance(value, dict):
            return field_id, value
    return None, {}


def _detail_key_version(detail: Any) -> str | None:
    """conversation_key_version carried by a MessageEventDetail, or None.

    Only a string field counts, and an empty version still counts as present,
    matching how the X API decides whether an event is encrypted.
    """
    variant, event = _union_variant(detail)
    if variant == 4:
        variant, event = _union_variant(event.get(1))
        field = _GROUP_CHANGE_KEY_VERSION_FIELDS.get(variant)
    else:
        field = _DETAIL_KEY_VERSION_FIELDS.get(variant)
    version = event.get(field)
    return version.decode("utf-8", "replace") if isinstance(version, bytes) else None


def _event_info(event_b64: str) -> dict[str, Any] | None:
    """Ids, sender, type, parsed detail and conversation key version of a base64 message event.

    None when the payload doesn't decode.
    """
    try:
        raw = base64.b64decode(event_b64 + "=" * (-len(event_b64) % 4), validate=True)
        event, _ = _thrift_value(raw, 0, _THRIFT_STRUCT)
    except (ValueError, IndexError, struct.error, binascii.Error):
        return None
    created_at = _scalar(event.get(6))
    variant, _ = _union_variant(event.get(7))
    return {
        "sequence_id": _scalar(event.get(1)),
        "id": _scalar(event.get(2)),
        "sender_id": _scalar(event.get(3)),
        "conversation_id": _scalar(event.get(4)),
        "created_at_msec": int(created_at) if created_at.isdigit() else None,
        "type": _DETAIL_TYPES.get(variant, "Unknown"),
        "detail": event.get(7),
        "key_version": _detail_key_version(event.get(7)),
    }


def _event_b64(item: Any) -> str:
    if isinstance(item, dict):
        item = item.get("encoded_event")
    return item if isinstance(item, str) else ""


def _dedupe_events(items: list[Any]) -> list[Any]:
    """Keep the first item for each sequence id.

    An event with no sequence id is kept once per exact encoded string.
    """
    seen: set[tuple[str, str]] = set()
    kept: list[Any] = []
    for item in items:
        event_b64 = _event_b64(item)
        info = _event_info(event_b64) if event_b64 else None
        sequence_id = info["sequence_id"] if info else ""
        key = ("sequence", sequence_id) if sequence_id else ("event", event_b64)
        if key in seen:
            continue
        seen.add(key)
        kept.append(item)
    return kept


def _rotl32(value: int, shift: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _salsa20_rounds(state: list[int]) -> list[int]:
    x = list(state)
    for _ in range(10):
        # A column round, then a row round.
        for a, b, c, d in (
            (0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11),
            (0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14),
        ):
            x[b] ^= _rotl32(x[a] + x[d], 7)
            x[c] ^= _rotl32(x[b] + x[a], 9)
            x[d] ^= _rotl32(x[c] + x[b], 13)
            x[a] ^= _rotl32(x[d] + x[c], 18)
    return x


def _salsa20_state(key: bytes, block: bytes) -> list[int]:
    k, n = struct.unpack("<8I", key), struct.unpack("<4I", block)
    return [0x61707865, *k[:4], 0x3320646E, *n, 0x79622D32, *k[4:], 0x6B206574]


def _xsalsa20_stream(key: bytes, nonce: bytes, length: int) -> bytes:
    # HSalsa20 turns the key and the first 16 nonce bytes into the Salsa20 key.
    x = _salsa20_rounds(_salsa20_state(key, nonce[:16]))
    subkey = struct.pack("<8I", *(x[i] for i in (0, 5, 10, 15, 6, 7, 8, 9)))
    stream = bytearray()
    for counter in range((length + 63) // 64):
        state = _salsa20_state(subkey, nonce[16:] + struct.pack("<Q", counter))
        rounds = _salsa20_rounds(state)
        stream += struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(rounds, state)))
    return bytes(stream[:length])


def _poly1305(key: bytes, message: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    h, p = 0, (1 << 130) - 5
    for i in range(0, len(message), 16):
        h = (h + int.from_bytes(message[i : i + 16] + b"\x01", "little")) * r % p
    return ((h + int.from_bytes(key[16:], "little")) % (1 << 128)).to_bytes(16, "little")


def _open_box(key: bytes, box: bytes) -> bytes | None:
    """Open an XSalsa20-Poly1305 box laid out as nonce (24), tag (16), ciphertext.

    Message contents are binary Thrift, which Chat.decrypt() can't return
    because it decodes the plaintext as UTF-8. None when the tag doesn't verify.
    """
    if len(key) != 32 or len(box) < 40:
        return None
    nonce, tag, ciphertext = box[:24], box[24:40], box[40:]
    stream = _xsalsa20_stream(key, nonce, 32 + len(ciphertext))
    if not hmac.compare_digest(_poly1305(stream[:32], ciphertext), tag):
        return None
    return bytes(c ^ k for c, k in zip(ciphertext, stream[32:]))


_MEDIA_TYPES = {1: "image", 2: "gif", 3: "video", 4: "audio", 5: "file", 6: "svg"}
_MEDIA_LABELS = {"image": "photo", "gif": "GIF", "video": "video", "audio": "audio", "svg": "image"}
_ATTACHMENT_TYPES = {
    1: "Media",
    2: "Post",
    3: "Url",
    4: "UnifiedCard",
    5: "Money",
    6: "Jetfuel",
    7: "PaymentReceipt",
    8: "BotMessage",
}
# Field ids of the labeled MessageAttachment variants, keyed by attachment field name.
_ATTACHMENT_FIELDS = {
    1: {"media_hash_key": 1, "filename": 6},
    2: {"rest_id": 1, "post_url": 2},
    3: {"url": 1},
    4: {"url": 1},
    5: {"fallback_text": 1},
}
_ATTACHMENT_LABELS = {
    "Jetfuel": "[interactive card]",
    "PaymentReceipt": "[payment receipt]",
    "BotMessage": "[bot message]",
}


def _attachment_from_thrift(attachment: Any) -> dict[str, Any]:
    """A MessageAttachment union in the SDK's flattened attachment shape."""
    variant, fields = _union_variant(attachment)
    names = _ATTACHMENT_FIELDS.get(variant, {})
    info: dict[str, Any] = {name: _scalar(fields.get(field_id)) for name, field_id in names.items()}
    info["attachment_type"] = _ATTACHMENT_TYPES.get(variant, "Unknown")
    if variant == 1:
        info["media_type"] = _MEDIA_TYPES.get(fields.get(3))
    return info


def _attachment_label(attachment: dict[str, Any], text: str) -> str:
    """Label such as "[photo]" for one attachment, or "" for a link the text already shows."""
    kind = attachment.get("attachment_type")
    if kind == "Media":
        media = attachment.get("media_type")
        if media == "file":
            return f"[file: {attachment['filename']}]" if attachment.get("filename") else "[file]"
        return f"[{_MEDIA_LABELS.get(media, 'media')}]"
    if kind == "Post":
        post = attachment.get("post_url") or attachment.get("rest_id")
        return f"[post: {post}]" if post else "[post]"
    if kind in ("Url", "UnifiedCard"):
        url = attachment.get("url") or ""
        if url and url in text:
            return ""
        return f"[link: {url}]" if url else "[link]"
    if kind == "Money":
        return f"[payment: {attachment['fallback_text']}]" if attachment.get("fallback_text") else "[payment]"
    return _ATTACHMENT_LABELS.get(kind, "[attachment]")


def _with_labels(text: str, attachments: list[dict[str, Any]]) -> str:
    """Text after one label per attachment, such as "[photo] caption"."""
    labels = [label for label in (_attachment_label(a, text) for a in attachments) if label]
    return " ".join([*labels, text]) if text.strip() else " ".join(labels)


# content_type for each MessageEntryContents variant the SDK returns as Unknown.
_ENTRY_TYPES = {
    7: "ConversationPinned",
    8: "ConversationUnpinned",
    9: "ScreenCapture",
    10: "CallEnded",
    11: "CallMissed",
    12: "Draft",
    13: "MessageRequestAccepted",
    14: "Nickname",
    15: "VerifiedStatus",
    16: "CallStarted",
    17: "XNumberUsed",
}
# is_audio_only field id of each call variant.
_AUDIO_ONLY_FIELDS = {10: 3, 11: 2, 16: 1}


def _entry_content(holder: dict[int, Any]) -> dict[str, Any]:
    """Content dict for a MessageEntryHolder, for entry types the SDK returns as Unknown."""
    variant, fields = _union_variant(holder.get(1))
    content: dict[str, Any] = {"content_type": _ENTRY_TYPES.get(variant, "Unknown")}
    if variant in _AUDIO_ONLY_FIELDS:
        content["audio_only"] = fields.get(_AUDIO_ONLY_FIELDS[variant]) is True
    if variant == 10 and isinstance(fields.get(2), int):
        content["duration_seconds"] = fields[2]
    elif variant == 9:
        content["recording"] = fields.get(1) == 2
    elif variant == 12:
        content["text"] = _scalar(fields.get(2))
    elif variant == 14:
        content.update(user_id=_scalar(fields.get(1)), nickname=_scalar(fields.get(2)))
    elif variant == 15:
        content.update(user_id=_scalar(fields.get(1)), verified=fields.get(2) is True)
    elif variant not in _ENTRY_TYPES:
        content["type_id"] = variant
    return content


def _fallback_content(info: dict[str, Any], keys: dict[str, Any]) -> dict[str, Any] | None:
    """Content of a message whose entry type the SDK returns as Unknown, or None.

    Encrypted contents are opened again with the conversation key named by the event.
    """
    _, create = _union_variant(info.get("detail"))
    contents = create.get(100)
    version = info.get("key_version")
    if isinstance(contents, bytes) and version is not None:
        key = keys.get(version)
        contents = _open_box(key, contents) if isinstance(key, bytes) else None
    if not isinstance(contents, bytes):
        return None
    try:
        holder, _ = _thrift_value(contents, 0, _THRIFT_STRUCT)
    except (ValueError, IndexError, struct.error):
        return None
    return _entry_content(holder)


def _duration(seconds: int) -> str:
    minutes, seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    parts = [f"{n}{unit}" for n, unit in ((hours, "h"), (minutes, "m"), (seconds, "s")) if n]
    return " ".join(parts) or "0s"


_CONTENT_TEXT = {
    "MarkRead": "[marked as read]",
    "MarkUnread": "[marked as unread]",
    "ConversationPinned": "[pinned the conversation]",
    "ConversationUnpinned": "[unpinned the conversation]",
    "MessageRequestAccepted": "[accepted the message request]",
    "XNumberUsed": "[used an X Number]",
}


def _content_text(content: dict[str, Any], attachments: list[dict[str, Any]]) -> str:
    """Display text for a message's content. Never empty."""
    kind = content.get("content_type")
    target = content.get("target_message_sequence_id") or "a message"
    if kind == "Text":
        text = str(content.get("text") or "")
        forwarded = str((content.get("forwarded_message") or {}).get("message_text") or "")
        if forwarded and not text.strip():
            text = f"[forwarded] {forwarded}"
        return _with_labels(text, attachments) or "[empty message]"
    if kind == "Reaction":
        return f"reacted {content.get('emoji') or ''} to {target}"
    if kind == "ReactionRemoved":
        return f"removed reaction {content.get('emoji') or ''} from {target}"
    if kind == "Edit":
        return f"edited {target}: {content.get('updated_text') or ''}"
    if kind in ("CallStarted", "CallEnded", "CallMissed"):
        call = "audio call" if content.get("audio_only") else "call"
        if kind == "CallStarted":
            return f"[{call} started]"
        if kind == "CallMissed":
            return f"[missed {call}]"
        duration = content.get("duration_seconds")
        return f"[{call} ended, {_duration(duration)}]" if duration else f"[{call} ended]"
    if kind == "ScreenCapture":
        return "[recorded the screen]" if content.get("recording") else "[took a screenshot]"
    if kind == "Draft":
        return f"[draft] {content.get('text') or ''}".strip()
    if kind == "Nickname":
        return f"[set a nickname for {content.get('user_id')}: {content.get('nickname')}]"
    if kind == "VerifiedStatus":
        return f"[changed the verified status of {content.get('user_id')}]"
    return _CONTENT_TEXT.get(kind, "[unsupported message]")


_EVENT_TEXT = {
    "GrokSearchResponse": "[Grok search results]",
    "EncryptedResendRequest": "[asked to resend messages encrypted]",
    "GrokMessage": "[message to Grok]",
    "PinKeysUpdate": "[pinned message keys updated]",
}


def _grok_attachments(encoded: Any) -> list[dict[str, Any]]:
    if not isinstance(encoded, bytes):
        return []
    try:
        holder, _ = _thrift_value(encoded, 0, _THRIFT_STRUCT)
    except (ValueError, IndexError, struct.error):
        return []
    items = holder.get(1)
    return [_attachment_from_thrift(item) for item in items] if isinstance(items, list) else []


def _fallback_event(info: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Fields and display text for an event whose detail type the SDK returns as Unknown."""
    variant, fields = _union_variant(info.get("detail"))
    kind = info.get("type")
    if kind not in (*_EVENT_TEXT, "GrokResponse", "PinMessage", "UnpinMessage"):
        return {"type": "Unknown", "event_type_id": variant}, "[unsupported event]"
    event: dict[str, Any] = {"type": kind, "event_type_id": variant}
    if kind == "GrokResponse":
        reply = fields.get(6)
        text = reply.decode("utf-8", "replace") if isinstance(reply, bytes) else ""
        attachments = _grok_attachments(fields.get(7))
        event.update(attachments=attachments, replying_to_sequence_id=_scalar(fields.get(10)) or None)
        return event, _with_labels(text, attachments) or "[encrypted Grok reply]"
    if kind == "PinMessage":
        pinned = _scalar(fields.get(4))
        event["message_sequence_id"] = pinned or None
        return event, f"pinned message {pinned}" if pinned else "pinned a message"
    if kind == "UnpinMessage":
        entries = fields.get(3) if isinstance(fields.get(3), list) else [fields]
        ids = [_scalar(entry.get(2)) for entry in entries if isinstance(entry, dict)]
        event["message_sequence_ids"] = [i for i in ids if i]
        unpinned = ", ".join(event["message_sequence_ids"])
        return event, f"unpinned message {unpinned}" if unpinned else "unpinned a message"
    return event, _EVENT_TEXT[kind]


def _metadata_text(value: Any, key: Any) -> str | None:
    """A group title, avatar url or description encrypted under the conversation key, opened."""
    if not isinstance(key, bytes) or not isinstance(value, (str, bytes)):
        return None
    try:
        box = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None
    opened = _open_box(key, box)
    return opened.decode("utf-8", "replace") if opened is not None else None


# GroupText fields of each GroupChange the SDK returns, which it decrypts, and the field each text goes in.
_GROUP_TEXT_FIELDS = {
    "Created": {"title": "decrypted_title"},
    "TitleChanged": {"new_title": "decrypted_title"},
    "DescriptionChanged": {"new_description": "description"},
}
# Avatar URLs are signed as plaintext, but may have been sent encrypted under the conversation key.
_AVATAR_FIELDS = {"Created": "avatar_url", "AvatarChanged": "new_avatar_url"}


def _group_change(event: dict[str, Any], info: dict[str, Any], keys: dict[str, Any]) -> dict[str, Any]:
    """The change with its title or description text, and an encrypted avatar URL opened, added as new fields."""
    change = dict(event.get("change") or {})
    kind = change.get("change_type")
    for name, text_name in _GROUP_TEXT_FIELDS.get(kind, {}).items():
        value = change.get(name)
        if isinstance(value, dict) and value.get("kind") == "Text":
            change[text_name] = value.get("text")
    avatar = _metadata_text(change.get(_AVATAR_FIELDS.get(kind, "")), keys.get(info.get("key_version") or ""))
    if avatar is not None:
        change["decrypted_avatar_url"] = avatar
    return change


def _ids(values: Any) -> str:
    return ", ".join(str(v) for v in values) if isinstance(values, list) else ""


def _group_notice(change: dict[str, Any]) -> str:
    kind = change.get("change_type")
    title = change.get("decrypted_title")
    if kind == "Created":
        return f"[created the group {title}]" if title else "[created the group]"
    if kind == "TitleChanged":
        return f"[renamed the group to {title}]" if title else "[renamed the group]"
    if kind == "DescriptionChanged":
        description = change.get("description")
        return f"[changed the group description: {description}]" if description else "[changed the group description]"
    labels = {
        "AvatarChanged": "[changed the group photo]",
        "AdminsAdded": f"[made {_ids(change.get('admin_ids'))} admin]",
        "AdminsRemoved": f"[removed {_ids(change.get('admin_ids'))} as admin]",
        "MembersAdded": f"[added {_ids(change.get('member_ids'))}]",
        "MembersRemoved": f"[removed {_ids(change.get('member_ids'))}]",
        "InviteEnabled": "[turned on the invite link]",
        "InviteDisabled": "[turned off the invite link]",
        "JoinRequested": f"[{change.get('user_id')} asked to join]",
        "JoinRejected": f"[declined join requests from {_ids(change.get('user_ids'))}]",
    }
    return labels.get(kind, "[changed the group]")


_SETTING_NOTICES = {
    "MessageDurationRemoved": "[turned off disappearing messages]",
    "Muted": "[muted the conversation]",
    "Unmuted": "[unmuted the conversation]",
    "ScreenCaptureDetectionEnabled": "[turned on screenshot alerts]",
    "ScreenCaptureDetectionDisabled": "[turned off screenshot alerts]",
    "ScreenCaptureBlockingEnabled": "[turned on screenshot blocking]",
    "ScreenCaptureBlockingDisabled": "[turned off screenshot blocking]",
}


def _notice(event: dict[str, Any]) -> str | None:
    """One-line description of a system event (group, settings, deletes, key changes), or None."""
    kind = event.get("type")
    if kind == "GroupChange":
        return _group_notice(event.get("change") or {})
    if kind == "SettingsChange":
        change = event.get("change") or {}
        if change.get("setting") == "MessageDuration" and isinstance(change.get("ttl_msec"), int):
            return f"[set disappearing messages to {_duration(change['ttl_msec'] // 1000)}]"
        return _SETTING_NOTICES.get(change.get("setting"), "[changed a conversation setting]")
    if kind == "MessageDeleted":
        count = len(event.get("sequence_ids") or [])
        scope = " for everyone" if event.get("delete_for_all") else ""
        return f"[deleted {count} message{'s' if count != 1 else ''}{scope}]"
    if kind == "ConversationDeleted":
        return "[deleted the conversation]"
    if kind == "MemberDeleted":
        return f"[the account of {event.get('member_id')} was deleted]"
    if kind == "KeyChange":
        return "[conversation key changed]"
    if kind == "Failure":
        return f"[message failed: {event.get('failure')}]"
    return None


def _readable_event(
    event: dict[str, Any], info: dict[str, Any], keys: dict[str, Any]
) -> tuple[dict[str, Any], str]:
    """The event with what the SDK left Unknown filled in, and its display text.

    Text is empty only for decoded events that aren't messages, such as key
    changes and read receipts.
    """
    if event.get("type") == "Message":
        content = event.get("content") or {}
        if content.get("content_type") == "Unknown":
            content = _fallback_content(info, keys) or content
            event = {**event, "content": content}
        return event, _content_text(content, event.get("attachments") or [])
    if event.get("type") == "Unknown":
        fields, text = _fallback_event(info)
        return {**event, **fields}, text
    if event.get("type") == "GroupChange":
        return {**event, "change": _group_change(event, info, keys)}, ""
    return event, ""


def _placeholder(event_b64: str, info: dict[str, Any], error: str) -> dict[str, Any]:
    """Row for an event that couldn't be decoded."""
    kind = info.get("type", "Unknown")
    meta = ("sequence_id", "id", "sender_id", "conversation_id", "created_at_msec")
    return {
        "event": {"type": kind, **{name: info.get(name) for name in meta}},
        "text": "[could not decrypt this message]" if kind == "Message" else "[could not read this event]",
        "original_b64": event_b64,
        "status": "unverified",
        "error": error,
    }


def _is_key_rotation_reencryption(info: dict[str, Any]) -> bool:
    """A member removal's re-encryption of the group title or description under the new key.

    It repeats the text rather than changing it, and chatxdk drops it from decrypt.
    """
    variant, group_event = _union_variant(info.get("detail"))
    change, _ = _union_variant(group_event.get(1))
    return variant == 4 and group_event.get(2) is True and change in (2, 14)


def _message_status(event: dict[str, Any], info: dict[str, Any] | None) -> str:
    if info is not None:
        unencrypted = info["key_version"] is None
    else:
        unencrypted = event.get("type") == "Message" and event.get("conversation_key_version") is None
    if unencrypted:
        return "unencrypted"
    return "verified" if event.get("verified") else "unverified"


def _decrypt(chat: Chat, payload: Any) -> dict[str, Any]:
    """Decrypt every event, whether or not its signature can be verified.

    Each item has a status: verified, unencrypted (an event with no
    conversation key version), or unverified, and display text that is never
    empty for a message. Event and entry types the SDK returns as Unknown,
    such as Grok replies, pins and calls, are decoded here. Every event that
    can't be decoded still gets a row, with placeholder text and an error.
    A member removal's title or description re-encryption, which chatxdk
    drops, gets a row with empty text and the reason in skipped.
    Each sequence id is kept once, the first copy, for key events and for
    messages. An event with no sequence id is kept once per exact encoded string.
    """
    if isinstance(payload, list):
        payload = {"events": payload}
    for name in ("conversation_key_events", "events", "encoded_events"):
        if payload.get(name) and not isinstance(payload[name], list):
            raise SystemExit(f"{name} must be a list of encoded events")
    raw_events = _dedupe_events(list(payload.get("conversation_key_events") or [])) + _dedupe_events(
        list(payload.get("events") or payload.get("encoded_events") or [])
    )
    signing_keys, skipped = _signing_keys(chat, payload.get("signing_keys"))
    if signing_keys:
        chat.set_signing_keys(signing_keys)

    events = [_event_b64(item) for item in raw_events]
    infos = [_event_info(event) if event else None for event in events]
    errors = {str(i): "not a base64 event" for i, event in enumerate(events) if not event}
    indices = [i for i, event in enumerate(events) if event]
    decoded: dict[int, dict[str, Any]] = {}
    conversation_keys: Any = {}
    if indices:
        chat.set_reject_unverified(False)
        try:
            result = chat.decrypt_events(DecryptEventsParams([events[i] for i in indices], signing_keys=signing_keys))
        finally:
            chat.set_reject_unverified(True)
        conversation_keys = result.get("conversation_keys")
        batch_errors = result.get("errors") or {}
        by_event: dict[str, list[dict[str, Any]]] = {}
        for item in result.get("events") or []:
            by_event.setdefault(item.get("original_b64"), []).append(_as_dict(item.get("event")))
        for position, i in enumerate(indices):
            if str(position) in batch_errors:
                errors[str(i)] = batch_errors[str(position)]
            elif by_event.get(events[i]):
                decoded[i] = by_event[events[i]].pop(0)
            else:
                errors[str(i)] = "no decrypt result"

    keys = conversation_keys.get("keys") if isinstance(conversation_keys, dict) else None
    messages: list[dict[str, Any]] = []
    unverified_senders: set[str] = set()
    for i, event_b64 in enumerate(events):
        if i not in decoded and _is_key_rotation_reencryption(infos[i] or {}):
            row = _placeholder(event_b64, infos[i] or {}, "")
            del row["error"]
            messages.append({**row, "text": "", "skipped": errors.pop(str(i), "")})
            continue
        if i not in decoded:
            messages.append(_placeholder(event_b64, infos[i] or {}, errors.get(str(i), "")))
            continue
        event, text = _readable_event(decoded[i], infos[i] or {}, keys or {})
        status = _message_status(event, infos[i])
        sender = str(event.get("sender_id") or "")
        if status == "unverified" and sender:
            unverified_senders.add(sender)
        row = {"event": event, "text": text, "original_b64": event_b64, "status": status}
        notice = _notice(event)
        if notice:
            row["notice"] = notice
        messages.append(row)
    texts = {
        m["event"].get("sequence_id"): m["text"] for m in messages if m["event"].get("type") == "Message"
    }
    for message in messages:
        event = message["event"]
        pinned = event.get("type") == "PinMessage" and texts.get(event.get("message_sequence_id"))
        if pinned:
            message["text"] += f": {pinned}"
    return {
        "messages": messages,
        "conversation_keys": _normalize_conversation_keys(conversation_keys),
        "errors": dict(sorted(errors.items(), key=lambda item: int(item[0]))),
        "unverified_senders": sorted(unverified_senders),
        "skipped_signing_keys": skipped,
    }


_MEDIA_EXTENSIONS = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "video/mp4": ".mp4",
}


def _media_from_result(doc: Any) -> bytes:
    """Downloaded bytes from a chat_media_download result.

    Takes the tool's text ({"encoding": "base64", "data": ...}) or the MCP tool
    result or JSON-RPC response around it. A failed download raises with the
    tool's error.
    """
    if isinstance(doc, dict) and isinstance(doc.get("result"), dict):
        return _media_from_result(doc["result"])
    if isinstance(doc, dict) and isinstance(doc.get("error"), dict):
        raise ValueError(f"download failed: {doc['error'].get('message')}")
    if isinstance(doc, dict) and isinstance(doc.get("content"), list):
        texts = [i.get("text") for i in doc["content"] if isinstance(i, dict) and i.get("type") == "text"]
        if texts and isinstance(texts[0], str):
            try:
                inner = json.loads(texts[0])
            except ValueError:
                if doc.get("isError"):
                    raise ValueError(f"download failed: {texts[0][:200]}") from None
                raise ValueError("not a chat_media_download result") from None
            return _media_from_result(inner)
    if isinstance(doc, dict) and doc.get("encoding") == "base64" and isinstance(doc.get("data"), str):
        data = base64.b64decode(doc["data"], validate=True)
        if doc.get("size_bytes") not in (None, len(data)):
            raise ValueError(f"download holds {len(data)} bytes, not {doc['size_bytes']}")
        return data
    if isinstance(doc, dict) and (doc.get("detail") or doc.get("title")):
        raise ValueError(f"download failed: {doc.get('detail') or doc.get('title')}")
    raise ValueError("not a chat_media_download result")


def _downloaded_media(path: str) -> bytes:
    """Bytes from a file holding a chat_media_download result, or the raw bytes themselves."""
    raw = Path(path).read_bytes()
    try:
        doc = json.loads(raw)
    except ValueError:
        return raw
    return _media_from_result(doc)


def _media_message(
    messages: list[dict[str, Any]], media_hash_key: str
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The decrypted row whose event references this media, with its media attachment ({} for a link image)."""
    if not media_hash_key:
        return None
    for message in messages:
        event = message.get("event") or {}
        attachment = next(
            (
                a
                for a in event.get("attachments") or []
                if isinstance(a, dict) and a.get("media_hash_key") == media_hash_key
            ),
            None,
        )
        referenced = any(
            isinstance(h, dict) and h.get("media_hash_key") == media_hash_key
            for h in event.get("media_hashes") or []
        )
        if attachment is not None or referenced:
            return message, attachment or {}
    return None


def _media_extension(attachment: dict[str, Any], plaintext: bytes) -> str:
    """The attachment's filename extension, else one for the detected type, else .bin."""
    suffix = Path(str(attachment.get("filename") or "")).suffix.lower()
    if 1 < len(suffix) <= 6 and suffix[1:].isalnum():
        return suffix
    extension = _MEDIA_EXTENSIONS.get(detect_mime_type(plaintext) or "")
    if extension:
        return extension
    return ".gif" if attachment.get("media_type") == "gif" else ".bin"


def _media_dir(out_dir: str) -> Path:
    """The --out-dir as given, or the default cache directory with mode 700."""
    if out_dir:
        path = Path(out_dir)
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        return path
    cache = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    path = Path(cache) / _SAVED_KEY_SERVICE / "media"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def _write_private(path: Path, data: bytes) -> None:
    # mkstemp creates the file with mode 600.
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _media_requests(payload: dict[str, Any]) -> list[Any]:
    requests = payload.get("media") or []
    if not isinstance(requests, list):
        raise SystemExit('"media" must be a list of objects, one per media')
    return requests


def _decrypt_media(chat: Chat, payload: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """Decrypt each downloaded media with the conversation key of the message that references it.

    Media of a message without a conversation key version is stored unencrypted
    and is written as downloaded.
    """
    requests = _media_requests(payload)
    decrypted = _decrypt(chat, payload)
    keys = decrypted["conversation_keys"]
    if "keys" in keys:
        keys = keys.get("keys") or {}
    raw_keys = {version: base64.b64decode(key) for version, key in keys.items()}
    media: list[dict[str, Any]] = []
    errors: dict[str, str] = {}
    for i, request in enumerate(requests):
        if not isinstance(request, dict):
            errors[str(i)] = "each media entry must be an object with media_hash_key and input"
            continue
        media_hash_key = str(request.get("media_hash_key") or "")
        try:
            found = _media_message(decrypted["messages"], media_hash_key)
            if found is None:
                failed = len(decrypted["errors"])
                hint = f" ({failed} event(s) could not be decrypted)" if failed else ""
                raise ValueError(f"no decrypted message references this media_hash_key; include its event{hint}")
            message, attachment = found
            event = message["event"]
            downloaded = _downloaded_media(str(request.get("input") or ""))
            version = event.get("conversation_key_version")
            if version is None:
                plaintext = downloaded
            elif version in raw_keys:
                params = DecryptFileParams(downloaded, message["original_b64"], raw_keys, media_hash_key)
                plaintext = chat.decrypt_file(params)
            else:
                raise ValueError(f"no conversation key {version}; include meta.conversation_key_events")
            name = "".join(c for c in media_hash_key if c.isalnum()) or f"media-{i}"
            path = out_dir / f"{name}{_media_extension(attachment, plaintext)}"
            _write_private(path, plaintext)
        except (OSError, ValueError) as e:
            errors[str(i)] = str(e)
            continue
        media.append(
            {
                "media_hash_key": media_hash_key,
                "path": str(path),
                "mime_type": detect_mime_type(plaintext),
                "size_bytes": len(plaintext),
                "media_type": attachment.get("media_type"),
                "sequence_id": event.get("sequence_id"),
                "sender_id": event.get("sender_id"),
            }
        )
    return {"media": media, "errors": errors}


_IMAGE_TYPES = ("image/png", "image/jpeg", "image/gif", "image/webp")
_MAX_IMAGE_BYTES = 5 * 1024 * 1024
_MAX_PART_BYTES = 4 * 1024 * 1024
# chat_media_upload_append takes segment_index 0-999; parts this big keep the largest image under that.
_MIN_PART_BYTES = 64 * 1024


def _read_image(path: str) -> tuple[bytes, str, int, int]:
    """An image's bytes, MIME type, width and height.

    Raises ValueError for anything but a PNG, JPEG, GIF or WebP image of at most 5 MiB.
    """
    if not path:
        raise ValueError("needs input, the image's path")
    size = Path(path).stat().st_size
    if size > _MAX_IMAGE_BYTES:
        raise ValueError(f"image is {size} bytes, over the {_MAX_IMAGE_BYTES}-byte limit")
    image = Path(path).read_bytes()
    mime_type = detect_mime_type(image)
    if mime_type not in _IMAGE_TYPES:
        raise ValueError(f"not a PNG, JPEG, GIF or WebP image ({mime_type or 'unknown type'})")
    dimensions = detect_image_dimensions(image)
    if not dimensions:
        raise ValueError(f"can't read the width and height of this {mime_type} image")
    return image, mime_type, *dimensions


def _media_attachment(entry: Any) -> tuple[dict[str, Any], bytes]:
    """chat-xdk attachment for a session-encrypt media entry, an image uploaded under its media_hash_key,
    and the image's bytes."""
    if not isinstance(entry, dict):
        raise SystemExit("each media entry needs media_hash_key and input")
    media_hash_key = _scalar(entry.get("media_hash_key"))
    if not media_hash_key:
        raise SystemExit("each media entry needs the media_hash_key from chat_media_upload_initialize")
    path = str(entry.get("input") or "")
    try:
        image, _, width, height = _read_image(path)
    except (OSError, ValueError) as e:
        raise SystemExit(f"media {media_hash_key}: {e}") from e
    return {
        "attachment_type": "media",
        "media_hash_key": media_hash_key,
        "width": width,
        "height": height,
        # Receivers take filesize_bytes as the size of the encrypted download.
        "filesize_bytes": encrypted_file_size(len(image)),
        "filename": str(entry.get("filename") or Path(path).name),
        "media_type": 1,  # image
        # Signed with the message, as X clients send it.
        "plaintext_sha256": base64.b64encode(hashlib.sha256(image).digest()).decode(),
    }, image


def _prepare_media(chat: Chat, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Check each image and give what chat_media_upload_initialize takes, before any encryption.

    total_bytes is the size the image encrypts to. session-encrypt encrypts it once the
    message that carries it is built, under the verified conversation key named here.
    """
    conversation_id = _scalar(payload.get("conversation_id") or payload.get("id"))
    requests = _media_requests(payload)
    if not conversation_id or not requests:
        raise SystemExit('stdin needs conversation_id and "media": [{"input": PATH}]')
    version = _decrypt(chat, payload)["conversation_keys"].get("latest_version")
    if not version:
        raise SystemExit(
            "prepare-media needs a verified conversation key. Include the conversation's latest key change "
            "(page events until one page has it in data or meta.conversation_key_events) and its sender's "
            "signing_keys. A new conversation needs its first message (session-encrypt with prepare, then "
            "add_conversation_keys) before an image."
        )
    media: list[dict[str, Any]] = []
    errors: dict[str, str] = {}
    for i, request in enumerate(requests):
        if not isinstance(request, dict):
            errors[str(i)] = 'each media entry must be an object such as {"input": PATH}'
            continue
        path = str(request.get("input") or "")
        try:
            image, mime_type, width, height = _read_image(path)
        except (OSError, ValueError) as e:
            errors[str(i)] = str(e)
            continue
        media.append(
            {
                "input": path,
                "filename": str(request.get("filename") or Path(path).name),
                "mime_type": mime_type,
                "width": width,
                "height": height,
                "size_bytes": len(image),
                "total_bytes": encrypted_file_size(len(image)),
                "conversation_key_version": version,
            }
        )
    return {
        # The chat media upload tools take a 1:1 id in the colon form events carry.
        "upload_conversation_id": _canonical_conversation_id(conversation_id, user_id),
        "media": media,
        "errors": errors,
    }


def _part_bytes(value: str) -> int:
    size = int(value)
    if not _MIN_PART_BYTES <= size <= _MAX_PART_BYTES:
        raise argparse.ArgumentTypeError(f"must be {_MIN_PART_BYTES} to {_MAX_PART_BYTES}")
    return size


def _stdin_json(allow_list: bool = False) -> Any:
    """stdin's JSON object (or, with allow_list, a list); exits with a short message otherwise."""
    try:
        body = json.load(sys.stdin)
    except ValueError as e:
        raise SystemExit(f"stdin is not valid JSON ({e})") from None
    if isinstance(body, dict) or (allow_list and isinstance(body, list)):
        return body
    raise SystemExit("stdin must be a JSON object" + (" or a list of events" if allow_list else ""))


def cmd_unlock_check(args: argparse.Namespace) -> None:
    chat, user_id, key_status = _open_session(args)
    print(
        json.dumps(
            {
                "ok": True,
                "unlocked": bool(chat.is_unlocked()),
                "user_id": user_id,
                "has_identity_key": bool(chat.has_identity_key()),
                **key_status,
            }
        )
    )


def cmd_forget(args: argparse.Namespace) -> None:
    print(json.dumps({"ok": True, "forgotten": _forget_saved_key()}))


def cmd_decrypt(args: argparse.Namespace) -> None:
    payload = _stdin_json(allow_list=True)
    chat, _ = _session_from_env(args)
    print(json.dumps(_decrypt(chat, payload), ensure_ascii=False))


def cmd_decrypt_media(args: argparse.Namespace) -> None:
    payload = _stdin_json()
    chat, _ = _session_from_env(args)
    result = _decrypt_media(chat, payload, _media_dir(args.out_dir))
    print(json.dumps(result, ensure_ascii=False))


def cmd_prepare_media(args: argparse.Namespace) -> None:
    payload = _stdin_json()
    chat, user_id = _session_from_env(args)
    print(json.dumps(_prepare_media(chat, user_id, payload), ensure_ascii=False))


def cmd_encrypt_media(args: argparse.Namespace) -> None:
    raise SystemExit(
        "encrypt-media was removed with chatxdk 0.7: run prepare-media, then session-encrypt with the media "
        "field (see \"Send an image\" in the README)"
    )


def cmd_encrypt(args: argparse.Namespace) -> None:
    _reject_raw_unicode_escapes(args.text, _allows_raw_unicode(args))
    chat, _ = _session_from_env(args)
    kwargs: dict[str, Any] = {}
    if args.conversation_key_b64:
        kwargs["conversation_key"] = base64.b64decode(args.conversation_key_b64)
    if args.conversation_key_version:
        kwargs["conversation_key_version"] = str(args.conversation_key_version)
    try:
        print(json.dumps(_encrypt_payload(chat, args.conversation_id, args.text, **kwargs)))
    except Exception as e:
        raise SystemExit(
            f"encrypt failed: {e}. Warm keys first: decrypt recent events in the same "
            f"process (session-encrypt), or pass --conversation-key-b64 + --conversation-key-version "
            f"from prepare-keys / extract_conversation_keys."
        ) from e


def cmd_prepare_keys(args: argparse.Namespace) -> None:
    body = _stdin_json()
    chat, _ = _session_from_env(args)
    add_keys, _ = _prepare_key_change(chat, _public_key_inputs(body.get("public_keys")), body.get("conversation_id"))
    print(json.dumps(add_keys))


def cmd_session_encrypt(args: argparse.Namespace) -> None:
    """Warm conversation keys then encrypt in one Chat session (preferred for send)."""
    body = _stdin_json()
    conversation_id = body.get("conversation_id") or body.get("id")
    text = body.get("text")
    if not conversation_id or (text is None and not body.get("reaction") and not body.get("media")):
        raise SystemExit("stdin needs conversation_id and text")
    if body.get("prepare") and not isinstance(body["prepare"], dict):
        raise SystemExit('prepare must be an object such as {"public_keys": [...]}')
    chat, user_id = _session_from_env(args)

    # Optional: first-contact / empty thread key init (local only until MCP add_conversation_keys)
    prepare_body = body.get("prepare")
    prepared_add = None
    enc_kwargs: dict[str, Any] = {}
    if prepare_body:
        prepared_add, enc_kwargs = _prepare_key_change(
            chat,
            _public_key_inputs(prepare_body.get("public_keys")),
            prepare_body.get("conversation_id") or conversation_id,
        )

    # Optional: decrypt to warm set_cache_keys for existing threads
    decrypt_summary = None
    result = None
    if body.get("events") or body.get("encoded_events") or body.get("conversation_key_events"):
        result = _decrypt(chat, body)
        decrypt_summary = {
            "message_count": len(result["messages"]),
            "types": [m["event"].get("type") for m in result["messages"][:20]],
            "error_count": len(result["errors"]),
        }
        if prepared_add is None:
            rotation = _connected_app_rotation(chat, user_id, conversation_id, result, body.get("signing_keys"))
            if rotation:
                prepared_add, enc_kwargs = _prepare_key_change(chat, rotation, conversation_id)

    allow_raw_unicode = _allows_raw_unicode(args, body)
    try:
        send_fields = _encrypt_action(
            chat, body, conversation_id, result, enc_kwargs, args.out_dir, args.part_bytes, allow_raw_unicode
        )
    except SystemExit:
        raise
    except Exception as e:
        raise SystemExit(
            f"session-encrypt failed: {e}. For empty threads, or threads with only "
            f"unencrypted messages, use prepare + MCP add_conversation_keys first. For "
            f"encrypted threads include conversation_key_events + encoded_event list and the "
            f"senders' signing_keys so decrypt can warm keys."
        ) from e

    out: dict[str, Any] = {
        # MCP conversation calls such as send_chat_message take a 1:1 id only in its hyphen form.
        "id": _canonical_conversation_id(_scalar(conversation_id), user_id).replace(":", "-"),
        **send_fields,
    }
    if prepared_add is not None:
        # Caller must POST add_conversation_keys BEFORE send_chat_message: first contact, or a rotated key
        add_for_mcp = {
            k: v for k, v in prepared_add.items() if not k.startswith("_local_")
        }
        out["add_conversation_keys"] = add_for_mcp
        out["needs_add_conversation_keys_before_send"] = True
        if prepared_add.get("_local_skipped_connected_apps"):
            out["skipped_connected_apps"] = prepared_add["_local_skipped_connected_apps"]
    if decrypt_summary is not None:
        out["decrypt_summary"] = decrypt_summary
    print(json.dumps(out, ensure_ascii=False))


def main() -> None:
    parser = argparse.ArgumentParser(description="XChat local crypto helper")
    parser.add_argument("--user-id", default="")
    parser.add_argument("--key-version", default="")
    parser.add_argument(
        "--juicebox",
        default="",
        help="Path to juicebox_config JSON, or inline JSON",
    )
    parser.add_argument(
        "--remember-key",
        action="store_true",
        help="After a PIN unlock, save the private keys on this computer so later runs skip the PIN",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("unlock-check", help="Verify the saved key or PIN unlocks the keys")
    sub.add_parser("forget", help="Delete the key saved by --remember-key")
    sub.add_parser("decrypt", help="Decrypt event blobs from stdin JSON")
    p_media = sub.add_parser(
        "decrypt-media",
        help="Decrypt saved chat_media_download results into files",
    )
    p_media.add_argument("--out-dir", default="")
    sub.add_parser(
        "prepare-media",
        help="Check images and give chat_media_upload_initialize's total_bytes",
    )
    # Hidden: kept so callers of the removed command get a message instead of "invalid choice".
    p_old_upload = sub.add_parser("encrypt-media")
    p_old_upload.add_argument("--out-dir", default="")
    p_old_upload.add_argument("--part-bytes", default="")
    p_enc = sub.add_parser(
        "encrypt",
        help="Encrypt text for send_chat_message (keys must already be warm)",
    )
    p_enc.add_argument("conversation_id")
    p_enc.add_argument("text")
    p_enc.add_argument("--conversation-key-b64", default="")
    p_enc.add_argument("--conversation-key-version", default="")
    p_enc.add_argument(
        "--allow-raw-unicode",
        action="store_true",
        help="Allow literal Unicode escape sequences such as U0001F384 in text",
    )
    sub.add_parser(
        "prepare-keys",
        help="Build add_conversation_keys payload from stdin public_keys",
    )
    p_session = sub.add_parser(
        "session-encrypt",
        help="Decrypt/prepare then encrypt in one process (preferred for send)",
    )
    p_session.add_argument("--out-dir", default="", help="Where media upload parts go")
    p_session.add_argument("--part-bytes", type=_part_bytes, default=_MAX_PART_BYTES)
    p_session.add_argument(
        "--allow-raw-unicode",
        action="store_true",
        help="Allow literal Unicode escape sequences such as U0001F384 in text",
    )
    sub.metavar = "{" + ",".join(name for name in sub.choices if name != "encrypt-media") + "}"

    args = parser.parse_args()
    if args.cmd == "unlock-check":
        cmd_unlock_check(args)
    elif args.cmd == "forget":
        cmd_forget(args)
    elif args.cmd == "decrypt":
        cmd_decrypt(args)
    elif args.cmd == "decrypt-media":
        cmd_decrypt_media(args)
    elif args.cmd == "prepare-media":
        cmd_prepare_media(args)
    elif args.cmd == "encrypt-media":
        cmd_encrypt_media(args)
    elif args.cmd == "encrypt":
        cmd_encrypt(args)
    elif args.cmd == "prepare-keys":
        cmd_prepare_keys(args)
    elif args.cmd == "session-encrypt":
        cmd_session_encrypt(args)
    else:
        raise SystemExit(f"unknown command: {args.cmd}")


if __name__ == "__main__":
    main()
