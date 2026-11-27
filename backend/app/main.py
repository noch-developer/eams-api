from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import io
import json
import math
import os
import secrets
import threading
import uuid
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo
from urllib.parse import parse_qsl, urlencode

import qrcode
from fastapi import Cookie, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

# Load the repository-root .env for local runs; Vercel supplies env vars directly.
if not os.getenv("VERCEL"):
    try:
        from dotenv import load_dotenv
        load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    except ImportError:
        pass

UTC = timezone.utc
PHNOM_PENH = ZoneInfo("Asia/Phnom_Penh")
DATA_DIR = Path(__file__).resolve().parents[1] / "data"
if os.getenv("VERCEL"):
    # Vercel functions can only write to /tmp. It is scratch storage, not durable.
    DATA_DIR = Path(os.getenv("EAMS_DATA_DIR", "/tmp/eams-data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
LOCK = threading.RLock()
FILES = {
    "employees": "employees.json", "locations": "locations.json",
    "qr_stations": "qr_stations.json", "qr_sessions": "qr_sessions.json",
    "attendance": "attendance.json", "user_sessions": "user_sessions.json",
}

SEEDS: dict[str, list[dict[str, Any]]] = {
    "employees": [{"employee_id":"EMP001","employee_name":"Sokha Chan","telegram_user_id":"","department":"Operations","location_code":"OMR-TK","status":"ACTIVE"}],
    "locations": [{"location_code":"OMR-TK","location_name":"Techno Park Office","latitude":11.5564,"longitude":104.9282,"geofence_radius_m":100}],
    "qr_stations": [
        {"station_code":"OMR-TK-MAIN","location_code":"OMR-TK","station_name":"Main Entrance","status":"ACTIVE","allowed_modes":["OFFICE"]},
        {"station_code":"OMR-BK-MAIN","location_code":"OMR-TK","station_name":"Outside Attendance","status":"ACTIVE","allowed_modes":["OUTSIDE"]},
        {"station_code":"OMR-CK-MAIN","location_code":"OMR-TK","station_name":"Office / Outside","status":"ACTIVE","allowed_modes":["OFFICE","OUTSIDE"]},
    ],
}


def read_records(table: str) -> list[dict[str, Any]]:
    path = DATA_DIR / FILES[table]
    with LOCK:
        if not path.exists():
            bundled_seed = Path(__file__).resolve().parents[1] / "data" / FILES[table]
            records = SEEDS.get(table, [])
            if bundled_seed != path and bundled_seed.exists():
                try:
                    loaded = json.loads(bundled_seed.read_text(encoding="utf-8"))
                    if isinstance(loaded, list) and all(isinstance(x, dict) for x in loaded):
                        records = loaded
                except (json.JSONDecodeError, OSError):
                    pass
            write_records(table, records)
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
                raise ValueError("JSON file must contain a list of records")
            return value
        except (json.JSONDecodeError, OSError, ValueError) as exc:
            # Keep a damaged file for inspection and restore from a clean seed.
            if path.exists():
                damaged = path.with_name(path.name + ".corrupt")
                try:
                    os.replace(path, damaged)
                except OSError:
                    pass
            value = SEEDS.get(table, [])
            write_records(table, value)
            return value


def write_records(table: str, records: list[dict[str, Any]]) -> None:
    path = DATA_DIR / FILES[table]
    with LOCK:
        temp = path.with_name(path.name + f".{uuid.uuid4().hex}.tmp")
        temp.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(temp, path)


def now_utc() -> datetime:
    return datetime.now(UTC)


def iso_utc(value: datetime | None = None) -> str:
    return (value or now_utc()).isoformat().replace("+00:00", "Z")


def configured_url(name: str, local_default: str) -> str:
    value = os.getenv(name)
    if value:
        return value.rstrip("/")
    if os.getenv("APP_ENV") == "production" or os.getenv("VERCEL"):
        raise HTTPException(503, f"{name} must be set for this deployment.")
    return local_default.rstrip("/")


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius = 6_371_000
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2-lat1), math.radians(lon2-lon1)
    a = math.sin(dp/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return radius * 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))


def get_station(code: str) -> dict[str, Any]:
    station = next((x for x in read_records("qr_stations") if x["station_code"] == code), None)
    if not station or station.get("status") != "ACTIVE":
        raise HTTPException(404, "This attendance station is unavailable.")
    return station


def new_qr(station: dict[str, Any]) -> dict[str, Any]:
    secret = os.getenv("QR_SIGNING_SECRET")
    if not secret:
        if os.getenv("APP_ENV") == "production":
            raise HTTPException(503, "Static QR signing is not configured.")
        secret = "eams-local-static-qr-key-change-before-deploy"
    message = f"{station['station_code']}|{station['location_code']}".encode()
    raw = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return {"token":raw,"station_code":station["station_code"],"location_code":station["location_code"],"expires_at":None,"static":True}


def validate_qr(token: str, station_code: str | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    if not token or len(token) > 256:
        raise HTTPException(400, "Scan the company attendance QR code to continue.")
    candidates = [get_station(station_code)] if station_code else [s for s in read_records("qr_stations") if s.get("status") == "ACTIVE"]
    for station in candidates:
        expected = new_qr(station)["token"]
        if hmac.compare_digest(token, expected):
            match = {"station_code":station["station_code"],"location_code":station["location_code"],"expires_at":None,"static":True}
            return match, station
    raise HTTPException(400, "This station QR code is invalid.")


def verify_geo(location_code: str, latitude: float | None, longitude: float | None, accuracy: float | None) -> dict[str, Any]:
    location = next((x for x in read_records("locations") if x["location_code"] == location_code), None)
    if not location:
        raise HTTPException(404, "Location is not registered.")
    if latitude is None or longitude is None:
        raise HTTPException(422, "Location permission is required. Please allow location access and try again.")
    if accuracy is not None and accuracy > 100:
        raise HTTPException(422, "GPS accuracy is too low. Please move outdoors and try again.")
    distance = haversine_m(latitude, longitude, location["latitude"], location["longitude"])
    result = {"verified": distance <= location["geofence_radius_m"], "distance_m": round(distance), "accuracy_m": accuracy, "location_code": location_code}
    if not result["verified"]:
        raise HTTPException(403, "You are outside the allowed location. Move closer to the attendance station.")
    return result


def session_employee(session_id: str | None) -> dict[str, Any]:
    if not session_id:
        raise HTTPException(401, "Please sign in with Telegram to continue.")
    sessions = read_records("user_sessions")
    session_digest = hashlib.sha256(session_id.encode()).hexdigest()
    session = next((s for s in sessions if hmac.compare_digest(s["session_hash"], session_digest)), None)
    if not session or datetime.fromisoformat(session["expires_at"].replace("Z","+00:00")) <= now_utc():
        raise HTTPException(401, "Your session expired. Please sign in again.")
    employee = next((e for e in read_records("employees") if e["employee_id"] == session["employee_id"] and e["status"] == "ACTIVE"), None)
    if not employee:
        raise HTTPException(401, "Employee account is unavailable.")
    return employee


def telegram_id_from_payload(payload: TelegramData, fields_present: set[str] | None = None) -> str:
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    if bot_token:
        values = payload.model_dump()
        allowed = {"id", "first_name", "last_name", "username", "photo_url", "auth_date"}
        fields = {k: str(v) for k, v in values.items() if k in allowed and (fields_present is None or k in fields_present) and v is not None}
        data_check = "\n".join(f"{k}={v}" for k, v in sorted(fields.items()))
        secret_key = hashlib.sha256(bot_token.encode()).digest()
        calculated = hmac.new(secret_key, data_check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calculated, payload.hash):
            raise HTTPException(401, "Telegram sign-in could not be verified.")
        if abs(now_utc().timestamp()-payload.auth_date) > 86400:
            raise HTTPException(401, "Telegram sign-in expired. Please try again.")
        return str(payload.id)
    raise HTTPException(503, "Telegram sign-in is not configured. Add the Telegram bot token and username.")


def today_record(employee_id: str) -> dict[str, Any] | None:
    local_today = now_utc().astimezone(PHNOM_PENH).date().isoformat()
    return next((a for a in read_records("attendance") if a["employee_id"] == employee_id and a["attendance_date"] == local_today), None)


class TelegramData(BaseModel):
    id: int
    first_name: str = ""
    last_name: str = ""
    username: str | None = None
    photo_url: str | None = None
    auth_date: int
    hash: str
    qr_token: str | None = None
    station_code: str | None = None


class TelegramMiniAppData(BaseModel):
    init_data: str = Field(min_length=1, max_length=8192)


class QrValidate(BaseModel):
    token: str
    station_code: str | None = None
    latitude: float | None = Field(default=None, ge=-90, le=90)
    longitude: float | None = Field(default=None, ge=-180, le=180)
    accuracy: float | None = Field(default=None, ge=0)


class AttendanceRequest(BaseModel):
    request_id: str = Field(min_length=8, max_length=100)
    qr_token: str
    station_code: str
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    accuracy: float | None = Field(default=None, ge=0)
    attendance_mode: Literal["OFFICE", "OUTSIDE"]


def get_mode_qr(payload: AttendanceRequest) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    qr, station = validate_qr(payload.qr_token, payload.station_code)
    if payload.attendance_mode not in station.get("allowed_modes", []):
        raise HTTPException(403, "This station does not allow the selected attendance mode.")
    location = verify_geo(qr["location_code"], payload.latitude, payload.longitude, payload.accuracy)
    return qr, station, location


@asynccontextmanager
async def lifespan(_: FastAPI):
    for name in FILES:
        read_records(name)
    yield


app = FastAPI(title="EAMS Attendance MVP", version="0.1.0", lifespan=lifespan)
origins = [x.strip() for x in os.getenv("FRONTEND_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["GET","POST"], allow_headers=["Content-Type","X-Request-ID"])


@app.get("/health")
def health():
    return {"status":"ok","storage":"json-demo"}


@app.get("/api/v1/qr/current/{station_code}")
def current_qr(station_code: str):
    station = get_station(station_code)
    payload = new_qr(station)
    return {**payload, "allowed_modes":station["allowed_modes"], "station_name":station["station_name"]}


@app.post("/api/v1/qr/validate")
def qr_validate(body: QrValidate):
    qr, station = validate_qr(body.token, body.station_code)
    verification = verify_geo(qr["location_code"], body.latitude, body.longitude, body.accuracy)
    location = next(x for x in read_records("locations") if x["location_code"] == qr["location_code"])
    return {"valid":True,"station_code":station["station_code"],"location_code":qr["location_code"],"location_name":location["location_name"],"allowed_modes":station["allowed_modes"],"verification":verification,"expires_at":qr["expires_at"]}


@app.post("/api/v1/auth/telegram")
def telegram_auth(body: TelegramData, response: Response):
    telegram_id = telegram_id_from_payload(body, body.model_fields_set)
    employee = next((e for e in read_records("employees") if e["telegram_user_id"] == telegram_id and e["status"] == "ACTIVE"), None)
    if not employee:
        raise HTTPException(403, "This Telegram account is not linked to an active employee.")
    session_id = secrets.token_urlsafe(36)
    sessions = read_records("user_sessions")
    sessions.append({"session_hash":hashlib.sha256(session_id.encode()).hexdigest(),"employee_id":employee["employee_id"],"created_at":iso_utc(),"expires_at":iso_utc(now_utc()+timedelta(days=30))})
    write_records("user_sessions", sessions)
    production = os.getenv("APP_ENV") == "production"
    response.set_cookie("eams_session", session_id, httponly=True, secure=production, samesite="none" if production else "lax", max_age=30*86400, path="/")
    original_qr = {"station_code":body.station_code} if body.station_code else None
    return {"employee":{"employee_id":employee["employee_id"],"employee_name":employee["employee_name"]},"qr_context":original_qr}


@app.post("/api/v1/auth/telegram/miniapp")
def telegram_miniapp_auth(body: TelegramMiniAppData, response: Response):
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    if not bot_token:
        raise HTTPException(503, "Telegram sign-in is not configured. Add the Telegram bot token.")
    fields = dict(parse_qsl(body.init_data, keep_blank_values=True))
    supplied_hash = fields.pop("hash", "")
    fields.pop("signature", None)
    if not supplied_hash:
        raise HTTPException(401, "Telegram Mini App data is incomplete.")
    check_string = "\n".join(f"{key}={value}" for key, value in sorted(fields.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    expected_hash = hmac.new(secret_key, check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_hash, supplied_hash):
        raise HTTPException(401, "Telegram Mini App sign-in could not be verified.")
    try:
        auth_date = int(fields.get("auth_date", "0"))
        telegram_user = json.loads(fields["user"])
        telegram_id = str(telegram_user["id"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        raise HTTPException(401, "Telegram Mini App user data is invalid.")
    if abs(now_utc().timestamp() - auth_date) > 3600:
        raise HTTPException(401, "Telegram sign-in expired. Open the app from the QR code again.")
    employee = next((e for e in read_records("employees") if e["telegram_user_id"] == telegram_id and e["status"] == "ACTIVE"), None)
    if not employee:
        raise HTTPException(403, "This Telegram account is not linked to an active employee.")
    qr_context = None
    start_param = fields.get("start_param", "")
    if start_param and start_param != "attendance":
        try:
            encoded = start_param + "=" * (-len(start_param) % 4)
            context = json.loads(base64.urlsafe_b64decode(encoded).decode("utf-8"))
            qr, station = validate_qr(context["token"], context["station_code"])
            location = next(x for x in read_records("locations") if x["location_code"] == qr["location_code"])
            qr_context = {"token":context["token"],"station_code":station["station_code"],"location_code":qr["location_code"],"allowed_modes":station["allowed_modes"],"expires_at":None,"location_name":location["location_name"]}
        except (KeyError, ValueError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error):
            raise HTTPException(400, "The scanned attendance station could not be restored. Scan its QR code again.")
    session_id = secrets.token_urlsafe(36)
    sessions = read_records("user_sessions")
    sessions.append({"session_hash":hashlib.sha256(session_id.encode()).hexdigest(),"employee_id":employee["employee_id"],"created_at":iso_utc(),"expires_at":iso_utc(now_utc()+timedelta(days=30))})
    write_records("user_sessions", sessions)
    production = os.getenv("APP_ENV") == "production"
    response.set_cookie("eams_session", session_id, httponly=True, secure=production, samesite="none" if production else "lax", max_age=30*86400, path="/")
    return {"employee":{"employee_id":employee["employee_id"],"employee_name":employee["employee_name"]},"qr_context":qr_context}


@app.get("/api/v1/auth/telegram/callback")
def telegram_callback(request: Request, response: Response, qr_token: str = "", station_code: str = ""):
    if "id" not in request.query_params or "auth_date" not in request.query_params or "hash" not in request.query_params:
        raise HTTPException(400, "Telegram sign-in data is incomplete.")
    values = dict(request.query_params)
    try:
        payload = TelegramData(**values)
    except Exception:
        raise HTTPException(400, "Telegram sign-in data is invalid.")
    telegram_id = telegram_id_from_payload(payload, set(request.query_params.keys()))
    employee = next((e for e in read_records("employees") if e["telegram_user_id"] == telegram_id and e["status"] == "ACTIVE"), None)
    if not employee:
        raise HTTPException(403, "This Telegram account is not linked to an active employee.")
    session_id = secrets.token_urlsafe(36)
    sessions = read_records("user_sessions")
    sessions.append({"session_hash":hashlib.sha256(session_id.encode()).hexdigest(),"employee_id":employee["employee_id"],"created_at":iso_utc(),"expires_at":iso_utc(now_utc()+timedelta(days=30))})
    write_records("user_sessions", sessions)
    from fastapi.responses import RedirectResponse
    web_url = configured_url("PUBLIC_WEB_URL", "http://localhost:5173")
    query = {"station":station_code,"token":qr_token} if qr_token else {"signed_in":"1"}
    redirect = RedirectResponse(web_url + "/?" + urlencode(query), status_code=303)
    production = os.getenv("APP_ENV") == "production"
    redirect.set_cookie("eams_session", session_id, httponly=True, secure=production, samesite="none" if production else "lax", max_age=30*86400, path="/")
    return redirect


@app.get("/api/v1/auth/me")
def auth_me(eams_session: str | None = Cookie(default=None)):
    employee = session_employee(eams_session)
    return {"authenticated":True,"employee":{"employee_id":employee["employee_id"],"employee_name":employee["employee_name"]}}


@app.post("/api/v1/auth/logout")
def logout(response: Response, eams_session: str | None = Cookie(default=None)):
    if eams_session:
        session_digest = hashlib.sha256(eams_session.encode()).hexdigest()
        write_records("user_sessions", [s for s in read_records("user_sessions") if not hmac.compare_digest(s["session_hash"], session_digest)])
    production = os.getenv("APP_ENV") == "production"
    response.delete_cookie("eams_session", path="/", httponly=True, secure=production, samesite="none" if production else "lax")
    return {"ok":True}


@app.get("/api/v1/employee/me")
def employee_me(eams_session: str | None = Cookie(default=None)):
    employee = session_employee(eams_session)
    return {"employee_id":employee["employee_id"],"employee_name":employee["employee_name"],"department":employee["department"]}


@app.get("/api/v1/attendance/me/today")
def attendance_today(eams_session: str | None = Cookie(default=None)):
    employee = session_employee(eams_session)
    record = today_record(employee["employee_id"])
    return {"record":record,"next_action":"CHECK_IN" if not record else ("CHECK_OUT" if record["status"] == "WORKING" else "COMPLETED")}


@app.post("/api/v1/attendance/preview")
def attendance_preview(body: AttendanceRequest, eams_session: str | None = Cookie(default=None)):
    employee = session_employee(eams_session)
    _, station, location = get_mode_qr(body)
    record = today_record(employee["employee_id"])
    action = "CHECK_IN" if not record else "CHECK_OUT" if record["status"] == "WORKING" else "COMPLETED"
    if action == "COMPLETED":
        raise HTTPException(409, "Attendance is already completed for today.")
    return {"action":action,"employee_name":employee["employee_name"],"location_name":next(x["location_name"] for x in read_records("locations") if x["location_code"] == station["location_code"]),"attendance_mode":body.attendance_mode,"time":iso_utc(),"verification":location}


@app.post("/api/v1/attendance/confirm")
def attendance_confirm(body: AttendanceRequest, response: Response, eams_session: str | None = Cookie(default=None), x_request_id: str | None = Header(default=None)):
    if x_request_id and not hmac.compare_digest(x_request_id, body.request_id):
        raise HTTPException(400, "Request ID mismatch.")
    employee = session_employee(eams_session)
    with LOCK:
        attendance = read_records("attendance")
        duplicate = next((a for a in attendance if a["employee_id"] == employee["employee_id"] and body.request_id in a.get("request_ids", [])), None)
        if duplicate:
            return {"record":duplicate,"next_action":"CHECK_OUT" if duplicate["status"] == "WORKING" else "COMPLETED","duplicate":True}
        qr, station, location = get_mode_qr(body)
        local_date = now_utc().astimezone(PHNOM_PENH).date().isoformat()
        current = next((a for a in attendance if a["employee_id"] == employee["employee_id"] and a["attendance_date"] == local_date), None)
        at = iso_utc()
        if current is None:
            current = {"attendance_id":"ATT-"+uuid.uuid4().hex[:12].upper(),"employee_id":employee["employee_id"],"attendance_date":local_date,"check_in":at,"check_out":None,"location_code":qr["location_code"],"attendance_mode":body.attendance_mode,"status":"WORKING","location_verification":location,"request_ids":[body.request_id]}
            attendance.append(current)
        elif current["status"] == "WORKING":
            current["check_out"] = at
            current["status"] = "COMPLETED"
            current["checkout_location_code"] = qr["location_code"]
            current["checkout_attendance_mode"] = body.attendance_mode
            current["checkout_location_verification"] = location
            current.setdefault("request_ids", []).append(body.request_id)
        else:
            raise HTTPException(409, "Attendance is already completed for today.")
        write_records("attendance", attendance)
        return {"record":current,"next_action":"CHECK_OUT" if current["status"] == "WORKING" else "COMPLETED","duplicate":False}


@app.get("/api/v1/attendance/me/history")
def attendance_history(eams_session: str | None = Cookie(default=None)):
    employee = session_employee(eams_session)
    return {"records":sorted((a for a in read_records("attendance") if a["employee_id"] == employee["employee_id"]), key=lambda x:x["attendance_date"], reverse=True)}


@app.get("/api/v1/qr/image/{station_code}")
def qr_image(station_code: str):
    data = current_qr(station_code)
    web_origin = configured_url("PUBLIC_WEB_URL", "http://localhost:5173")
    url = f"{web_origin}/?station={station_code}&token={data['token']}"
    image = qrcode.make(url)
    buffer = io.BytesIO(); image.save(buffer, format="PNG")
    return Response(buffer.getvalue(), media_type="image/png", headers={"Cache-Control":"no-store"})


@app.get("/api/v1/auth/telegram/widget", response_class=HTMLResponse)
def telegram_widget(qr_token: str = "", station_code: str = ""):
    bot_name = os.getenv("TELEGRAM_BOT_USERNAME", "")
    if not bot_name:
        raise HTTPException(503, "Set TELEGRAM_BOT_USERNAME in the backend environment, then restart or redeploy the API.")
    callback = configured_url('PUBLIC_API_URL', 'http://localhost:8000') + '/api/v1/auth/telegram/callback?' + urlencode({'qr_token':qr_token,'station_code':station_code})
    return HTMLResponse(f'''<!doctype html><meta name="viewport" content="width=device-width"><h3>Sign in with Telegram</h3><div id="tg"></div><script async src="https://telegram.org/js/telegram-widget.js?22" data-telegram-login="{html.escape(bot_name, quote=True)}" data-size="large" data-auth-url="{html.escape(callback, quote=True)}" data-request-access="write"></script>''')
