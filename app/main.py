"""
Step 1: Webhook listener for new barbershop bookings.

Flow (Step 1 scope):
    Booking platform --POST JSON--> /webhooks/booking --> validate --> dedupe --> 202 Accepted

Later steps plug in where the TODOs are: Supabase CRM upsert (Step 2), Twilio SMS (Step 3).
"""

import hashlib
import hmac
import logging
import os
from datetime import datetime, timezone
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field, field_validator

# --- Configuration -----------------------------------------------------------
# Config comes from the environment, never from source code. Same code runs in
# dev / staging / prod; only the .env (or the host's secret store) changes.
load_dotenv()

WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
APP_ENV = os.getenv("APP_ENV", "development")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("booking-webhook")

app = FastAPI(title="Barbershop Booking Webhook", version="0.1.0")


# --- Payload contract --------------------------------------------------------
# The Pydantic model IS the API contract. Anything that doesn't match is
# rejected with 422 before it can reach the database.
class Customer(BaseModel):
    first_name: str = Field(min_length=1, max_length=50)
    last_name: str = Field(min_length=1, max_length=50)
    phone: str = Field(description="E.164 format, e.g. +14165551234")
    email: Optional[EmailStr] = None

    @field_validator("phone")
    @classmethod
    def phone_must_be_e164(cls, v: str) -> str:
        v = v.strip().replace(" ", "").replace("-", "")
        if not (v.startswith("+") and v[1:].isdigit() and 8 <= len(v) <= 16):
            raise ValueError("phone must be E.164, e.g. +14165551234")
        return v


class Appointment(BaseModel):
    service: str = Field(examples=["Skin Fade"])
    barber: str
    start_time: datetime
    duration_minutes: int = Field(gt=0, le=480)
    price: float = Field(ge=0)


class Preferences(BaseModel):
    clipper_guard: Optional[str] = None
    style_notes: Optional[str] = None
    beard_trim: bool = False


class BookingWebhook(BaseModel):
    event_type: str = Field(pattern=r"^booking\.(created|updated|cancelled)$")
    booking_id: str = Field(min_length=1, description="Source system's unique ID; used for idempotency")
    customer: Customer
    appointment: Appointment
    preferences: Preferences = Preferences()


# --- Idempotency store -------------------------------------------------------
# Webhook senders retry on timeouts, so the same event WILL arrive more than once.
# We remember which (booking_id, event_type) pairs we've processed.
# POC: in-memory set (resets on restart). Step 2 replaces this with a UNIQUE
# constraint in Postgres so it survives restarts and multiple server instances.
_processed_events: set[str] = set()


def _idempotency_key(payload: BookingWebhook, header_key: Optional[str]) -> str:
    return header_key or f"{payload.booking_id}:{payload.event_type}"


# --- Signature verification --------------------------------------------------
def _verify_signature(raw_body: bytes, signature: Optional[str]) -> None:
    """HMAC-SHA256 of the raw body using a shared secret (same pattern Stripe/Shopify use).
    Skipped when WEBHOOK_SECRET is empty so local curl testing stays easy."""
    if not WEBHOOK_SECRET:
        return
    if not signature:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing X-Signature header")
    expected = hmac.new(WEBHOOK_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    # compare_digest prevents timing attacks
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid signature")


# --- Routes ------------------------------------------------------------------
@app.get("/health")
def health():
    """Liveness probe: lets ngrok, uptime monitors, or a load balancer confirm we're up."""
    return {"status": "ok", "env": APP_ENV, "time": datetime.now(timezone.utc).isoformat()}


@app.post("/webhooks/booking", status_code=status.HTTP_202_ACCEPTED)
async def receive_booking(
    request: Request,
    payload: BookingWebhook,
    x_signature: Optional[str] = Header(default=None),
    idempotency_key: Optional[str] = Header(default=None),
):
    # 1. Authenticate: is this really from our booking platform?
    _verify_signature(await request.body(), x_signature)

    # 2. Idempotency: have we already handled this exact event?
    key = _idempotency_key(payload, idempotency_key)
    if key in _processed_events:
        log.info("Duplicate event ignored: %s", key)
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "duplicate", "idempotency_key": key},
        )

    # 3. Process (Step 1: log only)
    log.info(
        "Received %s | booking=%s | %s %s | %s with %s at %s",
        payload.event_type,
        payload.booking_id,
        payload.customer.first_name,
        payload.customer.last_name,
        payload.appointment.service,
        payload.appointment.barber,
        payload.appointment.start_time.isoformat(),
    )
    # TODO Step 2: upsert customer + appointment into Supabase
    # TODO Step 3: send SMS confirmation via Twilio (or mock)

    _processed_events.add(key)

    # 4. Acknowledge fast. 202 = "received and accepted, processing is ours now".
    return {"status": "accepted", "idempotency_key": key, "booking_id": payload.booking_id}
