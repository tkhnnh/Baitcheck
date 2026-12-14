from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware 
from app.schemas import (EmailIn, AnalyzeResponse)
from app.heuristics import (check_brand_impersonation, check_urgency, check_domain_mismatch, check_lookalike, check_ip_url, check_reply_to, check_url_entropy)
from app.scoring import score_signal
from app.reputation import (check_safe_browsing, check_domain_age, check_redirects)
from app.feeds import (check_blocklist, load_feeds)
from app.ml_url import check_ml_url
from app.ml_email import check_ml_email
from app.asks import check_requested_action
from app.schemas import Signal
from contextlib import asynccontextmanager
import asyncio
import logging

@asynccontextmanager
async def lifespan(app: FastAPI):
    await load_feeds()
    yield

app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # dev only — tighten before production
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

RULES = [check_brand_impersonation, check_urgency, check_domain_mismatch, check_lookalike, check_ip_url, check_reply_to, check_url_entropy, check_blocklist, check_ml_url, check_ml_email, check_requested_action]
NETWORK_CHECKS = [check_safe_browsing, check_domain_age, check_redirects]

logger = logging.getLogger("baitcheck")

# On-device signals the extension may send: max weight and the fixed message the
# server uses. Unknown codes are dropped, each code counts at most once, and the
# client's own message is ignored, so a tampered client can't inflate a score or
# inject text, and no personal detail (names, contacts) is needed server-side.
CLIENT_SIGNAL_CODES = {
    "sender_name_impersonation": (40, "Sender uses the name of someone you know, from an address they don't normally use"),
    "sender_first_contact": (10, "First email you've received from this address"),
}


def _accepted_client_signals(payload: EmailIn) -> list[Signal]:
    best: dict[str, Signal] = {}
    for s in payload.client_signals:
        spec = CLIENT_SIGNAL_CODES.get(s.code)
        if spec is None:
            continue
        cap, message = spec
        sig = s.model_copy(update={"weight": max(0, min(s.weight, cap)), "message": message})
        if s.code not in best or sig.weight > best[s.code].weight:
            best[s.code] = sig
    return list(best.values())


@app.get("/health")
async def health():
    """Cheap liveness probe for the extension popup (and Render)."""
    return {"status": "ok"}


@app.post("/analyze", response_model = AnalyzeResponse)
async def analyze(payload: EmailIn):
    # A bug in one check must not take down the whole verdict: skip the
    # failing check, log it, and score on the remaining signals.
    signals = _accepted_client_signals(payload)
    skipped = []
    for rule in RULES:
        try:
            signals += rule(payload)
        except Exception:  # noqa: BLE001
            logger.exception("Check %s failed; skipping", rule.__name__)
            skipped.append(rule.__name__.removeprefix("check_"))
    # Run the network-bound checks concurrently instead of one after
    # another, so response time is the slowest one, not their sum.
    results = await asyncio.gather(
        *(check(payload) for check in NETWORK_CHECKS), return_exceptions=True
    )
    for check, result in zip(NETWORK_CHECKS, results):
        if isinstance(result, BaseException):
            logger.error("Check %s failed; skipping", check.__name__, exc_info=result)
            skipped.append(check.__name__.removeprefix("check_"))
        else:
            signals += result
    result = score_signal(signals)
    result.skipped_checks = skipped
    return result
