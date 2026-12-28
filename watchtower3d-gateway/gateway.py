#!/usr/bin/env python3
"""Lets a SpoolmanScale work with Watchtower 3D.

The scale speaks a subset of the Spoolman REST API (SpoolmanScale-Integration,
Part 1). Watchtower 3D has its own Public API v1. This server stands between
the two: Watchtower stays the owner of every spool, and what it has no field
for is kept in a small JSON file (Store). Python standard library only.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hmac
import json
import logging
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

VERSION = "1.0.0"
SERVER_NAME = "Watchtower 3D"      # shown on the scale, spec 4.1
API_PATH = "/api/public/v1"
UPSTREAM_TIMEOUT_S = 4.0           # the scale gives a write 5 s
LIST_CACHE_S = 3.0                 # spares Watchtower's 120 reads a minute
HEALTH_CACHE_S = 20.0
MAX_BODY_BYTES = 64 * 1024
MAX_TAG_LENGTH = 64
DEFAULT_WEIGHT_G = 1000
# Watchtower's own words for a spool that is no longer in stock.
ARCHIVED_STATUSES = ("empty", "scrapped")
BAMBU_CHIP_RECORD_LEN = 16         # its first 8 digits are the UID a reader sees
BAMBU_CHIP_UID_LEN = 8

log = logging.getLogger("gateway")
Json = Dict[str, Any]


class ApiError(Exception):
    """An answer other than 2xx, for the scale."""

    def __init__(self, status: int, message: str, headers: Optional[Dict[str, str]] = None, **extra: Any):
        super().__init__(message)
        self.status = status
        self.body = {"message": message, **extra}
        self.headers = headers or {}


# -- small helpers -----------------------------------------------------------

def normalise_uid(text: Any) -> str:
    return re.sub(r"[^0-9A-Fa-f]", "", str(text or "")).upper()


def uid_or_none(text: Any) -> Optional[str]:
    """A stored identifier as a UID, None when it is something else."""
    plain = re.sub(r"[\s:-]", "", str(text or ""))
    return plain.upper() if re.fullmatch(r"[0-9A-Fa-f]+", plain) else None


def number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def weight_in(body: Json, key: str) -> Optional[float]:
    """A weight from a request: None when absent or null, 422 when unusable."""
    if body.get(key) is None:
        return None
    value = number(body[key])
    if value is None or not 0 <= value <= 100000:
        raise ApiError(422, f"{key} must be a number from 0 to 100000")
    return value


def text_in(body: Json, key: str) -> str:
    return str(body.get(key) or "").strip()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_date(text: str) -> datetime:
    try:
        when = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ApiError(422, f"not an ISO 8601 date: {text[:40]}") from None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def local_day(when: datetime) -> str:
    """Watchtower keeps a calendar day and refuses one in the future, so the
    day is the one of the time zone this server runs in (TZ), not UTC's."""
    return when.astimezone().strftime("%Y-%m-%d")


def decode_extra(value: Any) -> str:
    """Extra field values travel as JSON-encoded strings (spec 7.1)."""
    if value is None:
        return ""
    try:
        plain = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        plain = value
    return "" if plain is None else str(plain)


def rgb(color: Any) -> str:
    """RRGGBB without the '#', or empty."""
    text = str(color or "").lstrip("#").upper()
    return text[:6] if re.fullmatch(r"[0-9A-F]{6}([0-9A-F]{2})?", text) else ""


# -- what Watchtower has no field for ----------------------------------------

class Store:
    """Second and third tags, last use, exact drying time, archive flags, extra
    fields, and the numeric filament and maker ids the scale needs."""

    EMPTY: Json = {"next_id": 1, "vendors": {}, "filaments": {}, "spools": {}}

    def __init__(self, path: str):
        self.path = path
        self.data = copy.deepcopy(self.EMPTY)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                self.data.update(json.load(handle))
        self._saved = json.dumps(self.data, sort_keys=True)

    def save(self) -> None:
        """Atomic, and only when something changed."""
        text = json.dumps(self.data, sort_keys=True)
        if text == self._saved:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        temp = self.path + ".tmp"
        with open(temp, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self.path)
        self._saved = text

    def new_id(self) -> int:
        value = self.data["next_id"]
        self.data["next_id"] = value + 1
        return value

    def peek(self, spool_id: int) -> Json:
        return self.data["spools"].get(str(spool_id), {})

    def spool(self, spool_id: int) -> Json:
        return self.data["spools"].setdefault(str(spool_id), {})

    def vendor(self, name: str) -> Json:
        for vendor in self.data["vendors"].values():
            if vendor["name"].casefold() == name.casefold():
                return vendor
        vendor = {"id": self.new_id(), "name": name}
        self.data["vendors"][str(vendor["id"])] = vendor
        return vendor


# -- Watchtower --------------------------------------------------------------

class Watchtower:
    def __init__(self, url: str, key: str, verify_tls: bool = True):
        self.base = url.rstrip("/") + API_PATH
        self.key = key
        self.context = None
        if url.lower().startswith("https://"):
            self.context = ssl.create_default_context()
            if not verify_tls:
                self.context.check_hostname = False
                self.context.verify_mode = ssl.CERT_NONE
        self._list_lock = threading.Lock()
        self._list: Optional[List[Json]] = None
        self._list_until = 0.0
        self._health_lock = threading.Lock()
        self._healthy = False
        self._health_until = 0.0

    def call(self, method: str, path: str, body: Optional[Json] = None) -> Any:
        request = urllib.request.Request(
            self.base + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"X-API-Key": self.key, "Accept": "application/json",
                     "Content-Type": "application/json",
                     "User-Agent": f"spoolmanscale-watchtower3d/{VERSION}"})
        try:
            with urllib.request.urlopen(request, timeout=UPSTREAM_TIMEOUT_S, context=self.context) as answer:
                return json.loads(answer.read())["data"]
        except urllib.error.HTTPError as err:
            raise self._refusal(err, method, path) from None
        except (OSError, ValueError, KeyError, TypeError) as err:
            log.error("Watchtower %s %s: %s", method, path, err)
            raise ApiError(503, "Watchtower does not answer") from None

    @staticmethod
    def _refusal(err: urllib.error.HTTPError, method: str, path: str) -> ApiError:
        try:
            answer = json.loads(err.read())
        except (OSError, ValueError):
            answer = {}
        if not isinstance(answer, dict):
            answer = {}
        code, text = str(answer.get("error_code", "")), str(answer.get("error", err.reason))
        log.warning("Watchtower %s %s -> %s %s %s", method, path, err.code, code, text)
        if err.code == 429:
            return ApiError(429, "Watchtower's rate limit", {"Retry-After": err.headers.get("Retry-After", "5")})
        if err.code in (401, 403):
            # Not 401 for the scale: its own key is fine, WATCHTOWER_API_KEY is not.
            return ApiError(502, f"Watchtower refuses WATCHTOWER_API_KEY: {code} {text}", code=code)
        status = {400: 422, 404: 404, 409: 409, 503: 503}.get(err.code, 502)
        return ApiError(status, text, code=code)

    def spools(self) -> List[Json]:
        with self._list_lock:
            if self._list is None or time.monotonic() >= self._list_until:
                self._list = self.call("GET", "/spools")["spools"]
                self._list_until = time.monotonic() + LIST_CACHE_S
            return self._list

    def forget_list(self) -> None:
        with self._list_lock:
            self._list = None

    def spool(self, spool_id: int) -> Json:
        return self.call("GET", f"/spools/{spool_id}")

    def patch(self, spool_id: int, body: Json) -> Json:
        try:
            changed = self.call("PATCH", f"/spools/{spool_id}", body)
        finally:
            self.forget_list()
        return changed.get("spool") or self.spool(spool_id)

    def add(self, body: Json) -> Json:
        try:
            spool_id = self.call("POST", "/spools", body)["spool_ids"][0]
        finally:
            self.forget_list()
        return self.spool(spool_id)

    def check_health(self) -> None:
        with self._health_lock:
            if time.monotonic() >= self._health_until:
                try:
                    self.call("GET", "/ping")
                    self._healthy = True
                except ApiError as err:
                    self._healthy = err.status == 429     # busy is not down
                self._health_until = time.monotonic() + HEALTH_CACHE_S
            if not self._healthy:
                raise ApiError(503, "Watchtower is unreachable or refuses the key, see the gateway's log")


# -- translation -------------------------------------------------------------

def identity_of(raw: Json) -> List[Any]:
    """What makes two Watchtower spools the same filament for the scale."""
    return [raw.get(key) for key in ("manufacturer", "material_type", "variant", "color", "color_hex", "diameter")]


class Inventory:
    """The Spoolman view of Watchtower's spools."""

    def __init__(self, watchtower: Watchtower, store: Store):
        self.wt = watchtower
        self.store = store
        self.lock = threading.RLock()

    # filaments and makers

    def filament_of(self, raw: Json) -> Json:
        identity = identity_of(raw)
        bound = self.store.peek(raw["id"]).get("filament")
        # The filament the scale booked the spool under, until somebody edits
        # the spool in Watchtower into something else.
        if bound and bound["identity"] == identity and str(bound["id"]) in self.store.data["filaments"]:
            return self.store.data["filaments"][str(bound["id"])]
        for filament in self.store.data["filaments"].values():
            if filament.get("identity") == identity:
                return filament
        name = " ".join(str(raw[key]) for key in ("variant", "color") if raw.get(key))
        filament = {"id": self.store.new_id(), "identity": identity, "name": name or raw.get("material_type") or "",
                    "material": raw.get("material_type") or "", "color_hex": rgb(raw.get("color_hex")),
                    "diameter": raw.get("diameter") or 1.75, "density": raw.get("density"), "extra": {}}
        if raw.get("manufacturer"):
            filament["vendor_id"] = self.store.vendor(str(raw["manufacturer"]))["id"]
        if raw.get("sku"):
            filament["article_number"] = raw["sku"]
        if number(raw.get("initial_weight")):
            filament["weight"] = raw["initial_weight"]
        self.store.data["filaments"][str(filament["id"])] = filament
        return filament

    def filament_view(self, filament: Json) -> Json:
        view = {key: value for key, value in filament.items()
                if key not in ("identity", "vendor_id") and value not in (None, "")}
        vendor = self.store.data["vendors"].get(str(filament.get("vendor_id")))
        if vendor:
            view["vendor"] = vendor
        return view

    def index_filaments(self) -> None:
        for raw in self.wt.spools():
            self.filament_of(raw)

    # spools

    def tags_of(self, raw: Json) -> List[str]:
        found = [uid_or_none(raw.get("integration_tag_uid"))]
        found += self.store.peek(raw["id"]).get("tags", [])
        return [tag for tag in dict.fromkeys(found + self.printer_tags(raw)) if tag]

    @staticmethod
    def printer_tags(raw: Json) -> List[Optional[str]]:
        """What a printer's own reader stored; read-only in Watchtower."""
        found = [uid_or_none(str(raw.get("rfid_uid") or "").split(":", 1)[-1])]
        for chip in raw.get("rfid_chip_uids") or []:
            found.append(uid_or_none(chip))
            if len(str(chip)) == BAMBU_CHIP_RECORD_LEN:
                found.append(uid_or_none(str(chip)[:BAMBU_CHIP_UID_LEN]))
        return found

    def is_archived(self, raw: Json) -> bool:
        """Watchtower's API cannot set a status, so the scale's archive is a flag
        here. It holds until the status changes in Watchtower."""
        empty = raw.get("status") in ARCHIVED_STATUSES
        flag = self.store.peek(raw["id"]).get("archive")
        if flag and flag["status"] == raw.get("status"):
            return flag["archived"]
        return empty

    def last_dried(self, raw: Json) -> Optional[str]:
        day = raw.get("last_dried")
        if not day:
            return None
        exact = self.store.peek(raw["id"]).get("last_dried")
        if exact and local_day(parse_date(exact)) == day:
            return exact
        return f"{day}T00:00:00Z"

    def tare(self, raw: Json) -> Optional[float]:
        """The same order the scale uses, spec 4.4."""
        filament = self.filament_of(raw)
        vendor = self.store.data["vendors"].get(str(filament.get("vendor_id")), {})
        for value in (raw.get("tare_weight"), filament.get("spool_weight"), vendor.get("empty_spool_weight")):
            if number(value) is not None:
                return value
        return None

    def view(self, raw: Json) -> Json:
        kept = self.store.peek(raw["id"])
        extra = {key: json.dumps(value, ensure_ascii=False) for key, value in kept.get("extra", {}).items()}
        dried = self.last_dried(raw)
        if dried:
            extra["last_dried"] = json.dumps(dried)
        view = {
            "id": raw["id"], "archived": self.is_archived(raw), "extra": extra,
            "tags": [{"uid": uid} for uid in self.tags_of(raw)],
            "filament": self.filament_view(self.filament_of(raw)),
            "remaining_weight": number(raw.get("remaining_weight")),
            "initial_weight": number(raw.get("initial_weight")),
            "spool_weight": number(raw.get("tare_weight")),
            "price": number(raw.get("cost")), "location": raw.get("location") or None,
            "last_used": kept.get("last_used"),
        }
        return {key: value for key, value in view.items() if value is not None}

    def find_tag(self, uid: str, active_only: bool = False) -> Optional[Json]:
        hits = [raw for raw in self.wt.spools() if uid and uid in self.tags_of(raw)]
        if active_only:
            hits = [raw for raw in hits if not self.is_archived(raw)]
        # Two spools can record one chip: the one in use, then in stock, wins.
        hits.sort(key=lambda raw: (self.is_archived(raw), raw.get("status") != "in_use", -raw["id"]))
        return hits[0] if hits else None

    @staticmethod
    def refuse_pool(raw: Json) -> None:
        if (raw.get("quantity") or 1) > 1:
            raise ApiError(422, "This is a sealed stock of several spools: open one in Watchtower first")

    # writes

    def patch(self, spool_id: int, body: Json) -> Json:
        raw = self.wt.spool(spool_id)
        change = self._weights(raw, body)
        if "location" in body:
            change["location"] = text_in(body, "location")   # null keeps the value in Watchtower
        if body.get("price") is not None:
            change["cost"] = weight_in(body, "price")
        extra = body.get("extra") or {}
        if not isinstance(extra, dict):
            raise ApiError(422, "extra must be an object")
        extra = {str(key): decode_extra(value) for key, value in extra.items()}
        dried = extra.pop("last_dried", None)
        if dried is not None:
            change["last_dried"] = local_day(parse_date(dried)) if dried else ""
        last_used = body.get("last_used")
        if last_used:
            last_used = parse_date(str(last_used)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if change:
            self.refuse_pool(raw)
            raw = self.wt.patch(spool_id, change)
        # Only after Watchtower took its part.
        kept = self.store.spool(spool_id)
        if dried is not None:
            kept["last_dried"] = dried
        if "last_used" in body:
            kept["last_used"] = last_used
        if isinstance(body.get("archived"), bool):
            kept["archive"] = {"archived": body["archived"], "status": raw.get("status")}
        for key, value in extra.items():
            if value:
                kept.setdefault("extra", {})[key] = value
            else:
                kept.get("extra", {}).pop(key, None)
        return self.view(raw)

    @staticmethod
    def _weights(raw: Json, body: Json) -> Json:
        change: Json = {}
        initial = weight_in(body, "initial_weight")
        if initial:
            change["initial_weight"] = initial
        if "spool_weight" in body:
            change["tare_weight"] = weight_in(body, "spool_weight") or None    # Watchtower takes no 0
        remaining = weight_in(body, "remaining_weight")
        if remaining is not None:
            full = initial or number(raw.get("initial_weight"))
            change["remaining_weight"] = min(remaining, full) if full else remaining
        return change

    def measure(self, spool_id: int, body: Json) -> Json:
        gross = weight_in(body, "weight")
        if gross is None:
            raise ApiError(422, "weight is missing")
        raw = self.wt.spool(spool_id)
        self.refuse_pool(raw)
        tare = self.tare(raw)
        if tare is None:
            raise ApiError(409, "The empty weight of this spool is not known")
        net = max(0, gross - tare)
        change: Json = {"remaining_weight": net}
        if net > (number(raw.get("initial_weight")) or 0):
            change["initial_weight"] = net
        raw = self.wt.patch(spool_id, change)
        self.store.spool(spool_id)["last_used"] = utc_now()
        return self.view(raw)

    def link_tag(self, spool_id: int, uid: str) -> Json:
        if not uid or len(uid) > MAX_TAG_LENGTH:
            raise ApiError(422, "uid is missing or too long")
        self.wt.forget_list()
        owner = self.find_tag(uid)
        if owner and owner["id"] != spool_id:
            raise ApiError(409, f"Tag {uid} is already linked to spool {owner['id']}.", spool_id=owner["id"])
        raw = self.wt.spool(spool_id)
        if uid in self.tags_of(raw):
            return self.view(raw)
        self.refuse_pool(raw)
        # Watchtower holds one tag per spool. A Bambu spool has three: two chips
        # and the tray UUID. The further ones are kept here.
        if not raw.get("integration_tag_uid"):
            raw = self.wt.patch(spool_id, {"integration_tag_uid": uid})
        else:
            self.store.spool(spool_id).setdefault("tags", []).append(uid)
        return self.view(raw)

    def unlink_tag(self, spool_id: int, uid: str) -> Json:
        raw = self.wt.spool(spool_id)
        if uid not in self.tags_of(raw):
            raise ApiError(404, f"Tag {uid} is not on spool {spool_id}")
        others = [tag for tag in self.store.peek(spool_id).get("tags", []) if tag != uid]
        if uid_or_none(raw.get("integration_tag_uid")) == uid:
            raw = self.wt.patch(spool_id, {"integration_tag_uid": others.pop(0) if others else None})
        self.store.spool(spool_id)["tags"] = others
        if uid in self.tags_of(raw):
            raise ApiError(409, "This tag was read by a printer; Watchtower does not let it be removed")
        return self.view(raw)

    # creating, spec 6.5

    def create_vendor(self, body: Json) -> Json:
        name = text_in(body, "name")
        if not name:
            raise ApiError(422, "name is missing")
        vendor = self.store.vendor(name)
        if weight_in(body, "empty_spool_weight") is not None:
            vendor["empty_spool_weight"] = body["empty_spool_weight"]
        return vendor

    def create_filament(self, body: Json) -> Json:
        if not text_in(body, "material"):
            raise ApiError(422, "material is missing")
        if body.get("vendor_id") is not None and str(body["vendor_id"]) not in self.store.data["vendors"]:
            raise ApiError(404, "No such vendor")
        taken = ("name", "vendor_id", "material", "density", "diameter", "color_hex", "multi_color_hexes",
                 "multi_color_direction", "weight", "spool_weight", "article_number", "external_id",
                 "settings_extruder_temp", "settings_bed_temp")
        filament = {key: body[key] for key in taken if body.get(key) is not None}
        filament.update(id=self.store.new_id(), extra=body.get("extra") or {})
        self.store.data["filaments"][str(filament["id"])] = filament
        return self.filament_view(filament)

    def patch_filament(self, filament_id: str, body: Json) -> Json:
        filament = self.store.data["filaments"].get(filament_id)
        if not filament:
            raise ApiError(404, "No such filament")
        if "spool_weight" in body:
            filament["spool_weight"] = weight_in(body, "spool_weight")
        if isinstance(body.get("extra"), dict):
            filament.setdefault("extra", {}).update(body["extra"])
        return self.filament_view(filament)

    def patch_vendor(self, vendor_id: str, body: Json) -> Json:
        vendor = self.store.data["vendors"].get(vendor_id)
        if not vendor:
            raise ApiError(404, "No such vendor")
        if "empty_spool_weight" in body:
            vendor["empty_spool_weight"] = weight_in(body, "empty_spool_weight")
        return vendor

    def create_spool(self, body: Json) -> Json:
        filament = self.store.data["filaments"].get(str(body.get("filament_id")))
        if not filament:
            raise ApiError(404, "No such filament")
        order = self._spool_order(filament)
        for ours, theirs in (("initial_weight", "initial_weight"), ("spool_weight", "tare_weight")):
            if weight_in(body, ours):
                order[theirs] = body[ours]
        remaining = weight_in(body, "remaining_weight")
        if remaining is not None:
            order["remaining_weight"] = min(remaining, order["initial_weight"])
        if text_in(body, "location"):
            order["location"] = text_in(body, "location")
        if weight_in(body, "price") is not None:
            order["cost"] = body["price"]
        raw = self.wt.add(order)
        self.store.spool(raw["id"])["filament"] = {"id": filament["id"], "identity": identity_of(raw)}
        return self.view(raw)

    def _spool_order(self, filament: Json) -> Json:
        """A filament as Watchtower's POST /spools wants it."""
        identity = filament.get("identity")
        color = rgb(filament.get("color_hex") or str(filament.get("multi_color_hexes") or "").split(",")[0])
        order: Json = {"material_type": filament["material"],
                       "initial_weight": number(filament.get("weight")) or DEFAULT_WEIGHT_G}
        if identity:     # known from a spool in Watchtower: the same words again
            order["variant"], order["color"] = identity[2], identity[3]
        order["color"] = order.get("color") or filament.get("name") or (f"#{color}" if color else "Unknown")
        diameter = number(filament.get("diameter")) or 1.75
        order["diameter"] = 1.75 if diameter < 2.3 else 2.85
        vendor = self.store.data["vendors"].get(str(filament.get("vendor_id")), {})
        optional = {"manufacturer": vendor.get("name"), "sku": filament.get("article_number"),
                    "tare_weight": number(filament.get("spool_weight")) or None,
                    "color_hex": f"#{color}" if color else None}
        density = number(filament.get("density"))
        if density and 0.5 <= density <= 5.0:
            optional["density"] = density
        order.update({key: value for key, value in optional.items() if value})
        return {key: value for key, value in order.items() if value is not None}


# -- HTTP --------------------------------------------------------------------

Query = Dict[str, str]
Answer = Tuple[Any, Dict[str, str]]


def unquoted(value: str) -> str:
    return value[1:-1] if len(value) > 1 and value[0] == value[-1] == '"' else value


class Routes:
    """One method per endpoint; TABLE maps method and path to it."""

    def __init__(self, inventory: Inventory):
        self.inv = inventory

    def health(self, _q: Query, _b: Json) -> Any:
        self.inv.wt.check_health()
        return {"status": "healthy"}

    def info(self, _q: Query, _b: Json) -> Any:
        return {"version": VERSION, "server": {"name": SERVER_NAME}}

    def empty(self, _q: Query, _b: Json) -> Any:
        return []

    def spools(self, q: Query, _b: Json) -> Any:
        raws = self.inv.wt.spools()
        if q.get("allow_archived", "false").lower() != "true":
            raws = [raw for raw in raws if not self.inv.is_archived(raw)]
        if "tag" in q:
            hit = self.inv.find_tag(normalise_uid(q["tag"]), active_only=True)
            raws = [raw for raw in raws if hit and raw["id"] == hit["id"]]
        for key, wanted in q.items():
            if key.startswith("extra."):
                raws = [raw for raw in raws
                        if wanted.lower() in str(self.inv.store.peek(raw["id"]).get("extra", {})
                                                 .get(key[len("extra."):], "")).lower()]
        raws = sorted(raws, key=lambda raw: raw["id"], reverse=q.get("sort") == "id:desc")
        total = len(raws)
        start = int(q["offset"]) if q.get("offset", "").isdigit() else 0
        stop = start + int(q["limit"]) if q.get("limit", "").isdigit() else None
        return [self.inv.view(raw) for raw in raws[start:stop]], {"x-total-count": str(total)}

    def spool(self, _q: Query, _b: Json, spool_id: str) -> Any:
        return self.inv.view(self.inv.wt.spool(int(spool_id)))

    def patch_spool(self, _q: Query, body: Json, spool_id: str) -> Any:
        return self.inv.patch(int(spool_id), body)

    def create_spool(self, _q: Query, body: Json) -> Any:
        return self.inv.create_spool(body)

    def measure(self, _q: Query, body: Json, spool_id: str) -> Any:
        return self.inv.measure(int(spool_id), body)

    def scan(self, _q: Query, body: Json) -> Any:
        hit = self.inv.find_tag(normalise_uid(body.get("uid")))
        return {"matched_spool_id": hit["id"], "spool": self.inv.view(hit)} if hit else {"matched_spool_id": None}

    def link(self, _q: Query, body: Json, spool_id: str) -> Any:
        return self.inv.link_tag(int(spool_id), normalise_uid(body.get("uid")))

    def unlink(self, _q: Query, _b: Json, spool_id: str, uid: str) -> Any:
        return self.inv.unlink_tag(int(spool_id), normalise_uid(uid))

    def fields(self, _q: Query, _b: Json) -> Any:
        keys = {"last_dried"} | set(self.inv.store.data.get("fields", []))
        for kept in self.inv.store.data["spools"].values():
            keys |= set(kept.get("extra", {}))
        return [{"key": key, "name": key, "field_type": "text"} for key in sorted(keys)]

    def filament_fields(self, _q: Query, _b: Json) -> Any:
        return [{"key": "drying", "name": "Drying", "field_type": "text"}]

    def create_field(self, q: Query, _b: Json, key: str) -> Any:
        fields = self.inv.store.data.setdefault("fields", [])
        if key not in fields:
            fields.append(key)
        return self.fields(q, {})

    def create_filament_field(self, q: Query, _b: Json, _key: str) -> Any:
        return self.filament_fields(q, {})     # any key is taken as it comes

    def locations(self, _q: Query, _b: Json) -> Any:
        return sorted({raw["location"].strip() for raw in self.inv.wt.spools() if (raw.get("location") or "").strip()})

    def vendors(self, q: Query, _b: Json) -> Any:
        self.inv.index_filaments()
        name = unquoted(q.get("name", "")).casefold()
        return [v for v in self.inv.store.data["vendors"].values() if name in ("", v["name"].casefold())]

    def create_vendor(self, _q: Query, body: Json) -> Any:
        return self.inv.create_vendor(body)

    def patch_vendor(self, _q: Query, body: Json, vendor_id: str) -> Any:
        return self.inv.patch_vendor(vendor_id, body)

    def filaments(self, q: Query, _b: Json) -> Any:
        self.inv.index_filaments()
        found = [self.inv.filament_view(f) for f in self.inv.store.data["filaments"].values()]
        wanted = {key: unquoted(value).casefold() for key, value in q.items()}
        for key in ("article_number", "external_id", "material", "name"):
            if key in wanted:
                found = [f for f in found if str(f.get(key, "")).casefold() == wanted[key]]
        if "vendor.name" in wanted:
            found = [f for f in found if f.get("vendor", {}).get("name", "").casefold() == wanted["vendor.name"]]
        if "color_hex" in wanted:
            found = [f for f in found if rgb(f.get("color_hex")) == rgb(wanted["color_hex"])]
        return found

    def create_filament(self, _q: Query, body: Json) -> Any:
        return self.inv.create_filament(body)

    def patch_filament(self, _q: Query, body: Json, filament_id: str) -> Any:
        return self.inv.patch_filament(filament_id, body)

    TABLE: List[Tuple[str, str, Callable[..., Any]]] = [
        ("GET", r"info", info),
        ("GET", r"tag/reader", empty),
        ("POST", r"tag/scan", scan),
        ("GET", r"spool", spools),
        ("POST", r"spool", create_spool),
        ("GET", r"spool/(\d{1,10})", spool),
        ("PATCH", r"spool/(\d{1,10})", patch_spool),
        ("PUT", r"spool/(\d{1,10})/measure", measure),
        ("POST", r"spool/(\d{1,10})/tag", link),
        ("DELETE", r"spool/(\d{1,10})/tag/([^/]+)", unlink),
        ("GET", r"field/spool", fields),
        ("POST", r"field/spool/([a-z0-9_]{1,64})", create_field),
        ("GET", r"field/filament", filament_fields),
        ("POST", r"field/filament/([a-z0-9_]{1,64})", create_filament_field),
        ("GET", r"location", locations),
        ("GET", r"vendor", vendors),
        ("POST", r"vendor", create_vendor),
        ("PATCH", r"vendor/(\d{1,10})", patch_vendor),
        ("GET", r"filament", filaments),
        ("POST", r"filament", create_filament),
        ("PATCH", r"filament/(\d{1,10})", patch_filament),
    ]

    def answer(self, method: str, path: str, query: Query, body: Json) -> Answer:
        for verb, pattern, handler in self.TABLE:
            match = re.fullmatch(pattern, path) if verb == method else None
            if not match:
                continue
            args = [urllib.parse.unquote(part) for part in match.groups()]
            with self.inv.lock:
                try:
                    result = handler(self, query, body, *args)
                finally:
                    self.inv.store.save()
            return result if isinstance(result, tuple) else (result, {})
        raise ApiError(404, "Not part of this gateway")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"SpoolmanScaleWatchtower3D/{VERSION}"
    timeout = 120                  # the scale keeps its connection for the 30 s poll
    routes: Routes
    key: str
    page_url: str

    def log_message(self, fmt: str, *args: Any) -> None:
        log.debug("%s " + fmt, self.address_string(), *args)

    def _authorised(self) -> bool:
        given = self.headers.get("X-API-Key", "")
        kind, _, value = self.headers.get("Authorization", "").partition(" ")
        if kind.lower() == "bearer":
            given = value.strip()
        elif kind.lower() == "basic":
            try:
                given = base64.b64decode(value).decode().partition(":")[2]
            except (binascii.Error, UnicodeDecodeError):
                given = ""
        return hmac.compare_digest(given.encode(), self.key.encode())

    def _body(self) -> Json:
        length = self.headers.get("Content-Length", "0")
        if not length.isdigit() or int(length) > MAX_BODY_BYTES:
            self.close_connection = True
            raise ApiError(413, "Body too large")
        text = self.rfile.read(int(length))
        if not text:
            return {}
        try:
            body = json.loads(text)
        except ValueError:
            raise ApiError(400, "Body is not JSON") from None
        if not isinstance(body, dict):
            raise ApiError(400, "Body is not a JSON object")
        return body

    def _send(self, status: int, body: Any, headers: Dict[str, str]) -> None:
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self) -> None:
        url = urllib.parse.urlsplit(self.path)
        try:
            body = self._body()
            if self.command == "GET" and re.fullmatch(r"/(spool|filament)/show/\d+", url.path):
                self._send(302, {}, {"Location": self.page_url})      # QR codes on labels
                return
            if not url.path.startswith("/api/v1/"):
                raise ApiError(404, "SpoolmanScale gateway for Watchtower 3D")
            path = url.path[len("/api/v1/"):]
            if self.command == "GET" and path == "health":     # no key, no lock
                self._send(200, self.routes.health({}, {}), {})
                return
            if not self._authorised():
                raise ApiError(401, "Wrong or missing GATEWAY_KEY")
            query = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
            result, headers = self.routes.answer(self.command, path, query, body)
            self._send(200, result, headers)
        except ApiError as err:
            self._send(err.status, err.body, err.headers)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            log.exception("%s %s", self.command, url.path)
            self._send(500, {"message": "Error in the gateway, see its log"}, {})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle


class Server(ThreadingHTTPServer):
    daemon_threads = True


def make_server(address: Tuple[str, int], inventory: Inventory, key: str, page_url: str) -> Server:
    handler = type("BoundHandler", (Handler,), {"routes": Routes(inventory), "key": key, "page_url": page_url})
    return Server(address, handler)


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(), format="%(asctime)s %(levelname)s %(message)s")
    env = {name: os.environ.get(name, "").strip() for name in ("WATCHTOWER_URL", "WATCHTOWER_API_KEY", "GATEWAY_KEY")}
    missing = [name for name, value in env.items() if not value]
    if missing:
        log.error("Not set: %s", ", ".join(missing))
        return 2
    if not env["WATCHTOWER_URL"].startswith(("http://", "https://")):
        log.error("WATCHTOWER_URL must start with http:// or https://")
        return 2
    verify = os.environ.get("WATCHTOWER_VERIFY_TLS", "true").lower() != "false"
    watchtower = Watchtower(env["WATCHTOWER_URL"], env["WATCHTOWER_API_KEY"], verify)
    inventory = Inventory(watchtower, Store(os.environ.get("DATA_FILE", "/data/gateway.json")))
    page_url = os.environ.get("WATCHTOWER_PAGE_URL", "").strip() or env["WATCHTOWER_URL"]
    port = int(os.environ.get("PORT", "7913"))
    server = make_server(("0.0.0.0", port), inventory, env["GATEWAY_KEY"], page_url)
    try:
        watchtower.check_health()
        log.info("Watchtower answers at %s", env["WATCHTOWER_URL"])
    except ApiError as err:
        log.warning("%s (the gateway keeps trying)", err)
    log.info("Gateway %s listens on port %s", VERSION, port)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
