import asyncio
from typing import Dict
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from validator import validate_event, ValidationError
from compiler import compile_ruleset, CompilationFailed
from session import SessionState, canonical_payload
from features import evaluate_fact

app = FastAPI()
sessions: Dict[str, SessionState] = {}
sessions_lock = asyncio.Lock()

@app.head("/health")
@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/decide")
async def decide(request: Request):
    try:
        event = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    try:
        validate_event(event, sessions)
    except ValidationError as ve:
        return JSONResponse(status_code=400, content={"error": ve.code})

    sid = event["session_id"]
    etype = event["type"]

    if etype == "SESSION_START":
        async with sessions_lock:
            if sid not in sessions:
                cfg = event["config"]
                try:
                    compiled = compile_ruleset(cfg["rules"])
                    compile_ok = True
                except CompilationFailed:
                    compiled = {
                        "version": cfg["rules"]["version"],
                        "default": cfg["rules"]["default"],
                        "rules": [],
                    }
                    compile_ok = False

                sess = SessionState(sid, cfg, compiled)
                sessions[sid] = sess
                if not compile_ok:
                    err_body = {"error": "COMPILATION_FAILED"}
                    sess.processed[1] = (canonical_payload(event), 422, err_body)
                    sess.next_expected_seq = 2
                    sess.history.append(event)
                    return JSONResponse(status_code=422, content=err_body)

        status, body = await sessions[sid].handle_event(event, evaluate_fact)
        return JSONResponse(status_code=status, content=body)

    compiled_update = None
    if etype == "RULES_UPDATE":
        try:
            compiled_update = compile_ruleset(event["rules"])
        except CompilationFailed:
            compiled_update = None

    status, body = await sessions[sid].handle_event(
        event, evaluate_fact, compiled_ruleset=compiled_update
    )
    return JSONResponse(status_code=status, content=body)
